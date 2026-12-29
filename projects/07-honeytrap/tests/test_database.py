import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from live import Live

from honeytrap import database
from honeytrap.database import WrongFile, open_database, store
from honeytrap.httptrap import http

NOON = datetime(2026, 12, 29, 12, tzinfo=UTC)
FIRST = "0" * 16  # the id of a connection


def line(event="connect", minute=0.0, id=FIRST, source="192.0.2.1", **fields):
    time = (NOON + timedelta(minutes=minute)).isoformat(timespec="milliseconds")
    about = {"id": id, "source": source} if id else {}
    return json.dumps({"time": time, "event": event, **about, **fields}) + "\n"


START = line("started", id=None, minute=-1)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "events.jsonl"


@pytest.fixture
def db(tmp_path):
    db = open_database(tmp_path / "test.sqlite3", create=True)
    yield db
    db.close()


def everything(db):
    return [
        db.execute(f"SELECT * FROM {table} ORDER BY 1, 2").fetchall()  # noqa: S608 - fixed names
        for table in ("events", "connections", "tags", "logs")
    ]


def lines(db):
    return [row[0] + "\n" for row in db.execute("SELECT line FROM events ORDER BY id")]


def sessions(db, columns="id, connections"):
    return db.execute(f"SELECT {columns} FROM sessions ORDER BY started").fetchall()  # noqa: S608


# --- what is stored


def test_the_log_of_a_real_honeypot(tmp_path, path, db):
    with Live(path, trap=http) as live:
        for address, password in (("127.0.0.2", "one"), ("127.0.0.3", "two"), ("127.0.0.2", "x")):
            with live.connect(address) as client:
                body = f"username=admin&password={password}"
                client.sendall(
                    b"POST /login HTTP/1.1\r\nUser-Agent: Mozilla/5.0 (Hydra)\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n{body}".encode()
                )
                assert client.recv(100).startswith(b"HTTP/1.1 403")
        live.wait_for("disconnect", 3)
    assert store(db, path).events == len(live.events())
    assert "".join(lines(db)) == path.read_text()  # nothing is lost or changed
    assert sorted(sessions(db, "client, connections, logins, commands, traps, tools")) == [
        ("127.0.0.2", 2, 2, 0, "http", "hydra"),
        ("127.0.0.3", 1, 1, 0, "http", "hydra"),
    ]


def test_what_is_known_about_a_session(path, db):
    other = "1" * 16
    path.write_text(
        START
        + line(trap="ssh")
        + line("login", 1, username="root", password="1", accepted=False)
        + line("login", 1, username="root", key="SHA256:x", accepted=False)
        + line("command", 2, kind="exec", command="id")
        + line("data", 3, data="SSH-2.0-Go\r\n")
        + line("disconnect", 3)
        + line(minute=4, id=other, trap="http")
        + line("request", 4, id=other, username=None, password=None)
        + line("request", 4, id=other, username=None, password="")
        + line("data", 5, id=other, data="GET / HTTP/1.1\r\nUser-Agent: curl/8.5.0\r\n\r\n")
    )
    store(db, path)
    [row] = sessions(db, "id, client, started, ended, connections, logins, commands")
    assert row[:2] == (FIRST, "192.0.2.1")
    assert row[2:4] == ("2026-12-29T12:00:00.000+00:00", "2026-12-29T12:05:00.000+00:00")
    assert row[4:] == (2, 3, 1)  # an empty password is a login too, but null is none
    [(traps, tools)] = sessions(db, "traps, tools")
    assert set(traps.split(",")) == {"ssh", "http"}
    assert set(tools.split(",")) == {"go", "curl"}


def test_a_client_without_tools(path, db):
    path.write_text(START + line() + line("data", data="hello"))
    store(db, path)
    assert sessions(db, "traps, tools") == [(None, None)]


def test_an_ipv6_network_is_one_client(path, db):
    # As for the limits of the honeypot: one customer has all these addresses.
    path.write_text(
        START
        + line(id="a" * 16, source="2001:db8::1")
        + line(id="b" * 16, source="2001:db8::ffff:2")
        + line(id="c" * 16, source="2001:db8:0:1::1", minute=1)
    )
    store(db, path)
    assert sessions(db, "client, connections") == [
        ("2001:db8::/64", 2),
        ("2001:db8:0:1::/64", 1),
    ]


def test_all_times_have_the_same_form(path, db):
    # Or sorting the text would not be sorting the time.
    path.write_text(
        '{"time": "2026-12-29T17:00:00+05:00", "event": "started"}\n'
        '{"time": "2026-12-29T12:00:00.5Z", "event": "stopped"}\n'
    )
    store(db, path)
    assert [row[0] for row in db.execute("SELECT time FROM events")] == [
        "2026-12-29T12:00:00.000+00:00",
        "2026-12-29T12:00:00.500+00:00",
    ]


# --- again and again


def test_only_new_events_are_stored(path, db):
    path.write_text(START + line())
    assert store(db, path).events == 2
    before = everything(db)
    assert store(db, path).events == 0
    assert everything(db) == before

    with path.open("a") as log:
        log.write(line("command", 1, kind="exec", command="id") + line("disconnect", 2))
    assert store(db, path).events == 2
    assert "".join(lines(db)) == path.read_text()
    assert sessions(db, "connections, commands") == [(1, 1)]


def test_the_same_line_twice_is_two_events(path, db):
    # "id" and "id" in the same millisecond. So a line cannot be its own name.
    path.write_text(
        START + line("command", command="id") * 2 + line("data", data="SSH-2.0-Go\n") * 2
    )
    assert store(db, path).events == 5
    assert sessions(db, "commands, tools") == [(2, "go")]


def test_a_line_without_its_newline_has_to_wait(path, db):
    whole = START + line("data", data="SSH-2.0-Go\r\n")
    for length in range(len(whole)):
        path.write_text(whole[:length])
        stored = store(db, path)
        assert stored.unreadable == 0
    assert len(lines(db)) == 1
    path.write_text(whole)
    assert store(db, path).events == 1
    assert lines(db) == whole.splitlines(keepends=True)


def test_an_empty_log(path, db):
    path.touch()
    assert store(db, path).events == 0
    assert db.execute("SELECT count(*) FROM logs").fetchone() == (0,)


def test_a_log_that_was_moved_is_the_same_log(tmp_path, path, db):
    path.write_text(START + line())
    store(db, path)
    moved = path.rename(tmp_path / "old.jsonl")
    assert store(db, moved).events == 0
    path.write_text(START.replace("11:59", "12:59") + line(id="1" * 16, minute=61))
    assert store(db, path).events == 2
    assert len(sessions(db)) == 2


def test_an_older_log_can_join_two_sessions(tmp_path, path, db):
    path.write_text(START + line(id="a" * 16, minute=0) + line(id="c" * 16, minute=50))
    store(db, path)
    assert sessions(db) == [("a" * 16, 1), ("c" * 16, 1)]
    other = tmp_path / "other.jsonl"
    other.write_text(line("started", id=None, minute=-2) + line(id="b" * 16, minute=25))
    store(db, other)
    assert sessions(db) == [("a" * 16, 3)]


def test_a_connection_that_was_still_open_can_join_two_sessions(path, db):
    path.write_text(START + line(id="a" * 16, minute=0) + line(id="b" * 16, minute=50))
    store(db, path)
    assert len(sessions(db)) == 2
    with path.open("a") as log:
        log.write(line("disconnect", 51, id="a" * 16))  # so it was there the whole time
    store(db, path)
    assert sessions(db) == [("a" * 16, 2)]


def test_other_clients_keep_their_sessions(path, db):
    path.write_text(START + line() + line(id="b" * 16, source="192.0.2.2", minute=1))
    store(db, path)
    assert sessions(db, "id, client") == [(FIRST, "192.0.2.1"), ("b" * 16, "192.0.2.2")]


# --- a log that is not what it should be


@pytest.mark.parametrize(
    "change",
    [
        lambda text: text[:-1],
        lambda text: text[: len(START)],
        lambda text: START + "x" + text[len(START) :],
    ],
)
def test_a_log_that_was_cut_or_changed_is_refused(path, db, change):
    path.write_text(START + line() + line("disconnect", 1))
    store(db, path)
    before = everything(db)
    path.write_text(change(path.read_text()))
    with pytest.raises(WrongFile, match="cut or changed"):
        store(db, path)
    assert everything(db) == before


BAD_LINES = {
    "half an event": line()[:40],
    "empty": "",
    "no JSON": "hello",
    "zeros after a power cut": "\0" * 50,
    "a list": "[1, 2]",
    "a number": "5",
    "no time": '{"event": "started"}',
    "no event": '{"time": "2026-12-29T12:00:00+00:00"}',
    "a time that is none": line().replace("2026-12-29", "2026-13-29"),
    "a time that is a number": '{"time": 5, "event": "started"}',
    "a time without a zone": line().replace("+00:00", ""),
    "a time before all times": START.replace(
        "2026-12-29T11:59:00.000+00:00", "0001-01-01T00+14:00"
    ),
    "an event that is no word": line("\x1b[2J"),
    "an event that is a list": line().replace('"connect"', '["connect"]'),
    "a trap that is no word": line(trap="ssh\x1b[2J"),
    "a trap that is null": line(trap=None),
    "a trap with a comma": line(trap="ssh,http"),
    "no source": line().replace("source", "sauce"),
    "a source that is a name": line(source="example.com"),
    "an id that is too short": line(id="abc"),
    "an id that is too long": line(id=FIRST + "\x1b"),
    "an id that is a number": line(id=5),
    "data that is a number": line("data", data=5),
    "not ASCII": line().replace("connect", "c\u00f6nnect"),
    "a number that SQLite does not know": line(port=float("nan")),
    "10,000 brackets": line().replace(
        '"192.0.2.1"', '"192.0.2.1", "x": ' + "[" * 10_000 + "]" * 10_000
    ),
    "1,000,000 brackets": "[" * 1_000_000,
}


@pytest.mark.parametrize("bad", BAD_LINES.values(), ids=BAD_LINES)
def test_a_bad_line_is_counted_and_the_others_are_stored(path, db, bad):
    good = START + line("login", password="1") + line("disconnect", 1)
    path.write_text(
        START + bad.rstrip("\n") + "\n" + line("login", password="1") + line("disconnect", 1)
    )
    stored = store(db, path)
    assert (stored.events, stored.unreadable, stored.first_unreadable) == (3, 1, len(START))
    assert "".join(lines(db)) == good
    assert sessions(db, "connections, logins") == [(1, 1)]
    assert store(db, path).unreadable == 0  # it is behind us


def test_the_place_of_the_first_bad_line(path, db):
    path.write_text(START + "one\ntwo\n" + line())
    stored = store(db, path)
    assert (stored.unreadable, stored.first_unreadable) == (2, len(START))
    assert path.read_bytes()[stored.first_unreadable :].startswith(b"one\n")


def test_a_file_that_is_no_log(path, db):
    path.write_text("root:x:0:0:root:/root:/bin/bash\n" * 5)
    for _ in range(2):  # also the second time, or it would look like success
        with pytest.raises(WrongFile, match="right file"):
            store(db, path)
    assert everything(db) == [[], [], [], []]


def test_only_a_bad_line_is_new_in_a_log_that_we_know(path, db):
    # After a kill -9 there can be half an event at the end. This is no wrong file.
    path.write_text(START)
    store(db, path)
    with path.open("a") as log:
        log.write("half\n")
    assert store(db, path).unreadable == 1


def test_a_line_that_is_too_long(path, db, monkeypatch):
    # It could need all of the memory. And it can never be stored, so waiting would be for ever.
    monkeypatch.setattr(database, "LONGEST_LINE", 1000)
    longest = line("data", data="")
    longest = line("data", data="x" * (1000 - len(longest)))
    assert len(longest) == 1000
    path.write_text(START + longest)
    assert store(db, path).events == 2
    with path.open("a") as log:
        log.write("x" * 1000)
    before = everything(db)
    with pytest.raises(WrongFile, match="more than 1000 bytes"):
        store(db, path)
    assert everything(db) == before


def test_the_honeypot_cannot_write_a_line_that_is_too_long():
    # The worst case: --max-bytes at its maximum, and 12 characters for each one in the log.
    worst = line("login", username="\U0001f600" * 1_048_576, password=None)
    assert 12 * 1_048_576 < len(worst) < database.LONGEST_LINE


def test_a_missing_log(tmp_path, db):
    with pytest.raises(FileNotFoundError):
        store(db, tmp_path / "missing.jsonl")


# --- attackers


def test_sql_in_a_password_is_only_text(path, db):
    attack = "'); DROP TABLE events; --"
    path.write_text(START + line("login", username=attack, password=attack, agent=attack))
    store(db, path)
    query = "SELECT json_extract(line, '$.password') FROM events WHERE event = 'login'"
    assert db.execute(query).fetchall() == [(attack,)]


def test_no_column_has_text_that_controls_a_terminal(path, db):
    strange = "".join(map(chr, range(256))) + "\u202e\U0001f600\ud800"
    path.write_text(
        START
        + line(trap="ssh", source="fe80::1%\x1b[2J")  # Python takes this for an address
        + line("login", username=strange, password=strange, agent=strange)
        + line("command", kind="shell", command=strange)
        + line("data", data=strange)
    )
    assert store(db, path).unreadable == 0
    text = json.dumps([everything(db), sessions(db, "*")], ensure_ascii=False)
    assert text.isascii() and text.isprintable()
    assert json.loads(lines(db)[2])["password"] == strange  # and nothing is lost


# --- crashes, and more than one program


def test_after_an_error_nothing_is_stored(path, db, monkeypatch):
    path.write_text(START + line())
    store(db, path)
    before = everything(db)
    with path.open("a") as log:
        log.write(line("disconnect", 1))

    def crash(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(database, "group", crash)
    with pytest.raises(KeyboardInterrupt):
        store(db, path)
    assert everything(db) == before
    monkeypatch.undo()
    assert store(db, path).events == 1


def test_a_full_disk(path, db):
    path.write_text(START + line())
    store(db, path)
    before = everything(db)
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    db.execute(f"PRAGMA max_page_count = {pages}")
    with path.open("a") as log:
        log.write(line("data", 1, data="x" * 100_000))
    with pytest.raises(sqlite3.OperationalError, match="full"):
        store(db, path)
    assert everything(db) == before


def test_two_programs_at_the_same_time(tmp_path, path):
    # Both see the same new lines, but only one of them may store them.
    path.write_text(START + line() * 2000)
    results = []

    def work():
        db = open_database(tmp_path / "test.sqlite3", create=True)
        results.append(store(db, path).events)
        db.close()

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [0, 0, 0, 2001]


def test_it_waits_for_another_program_and_reads_the_position_after_that(tmp_path, path, db):
    path.write_text(START + line())
    db.execute("BEGIN IMMEDIATE")  # the other program is in the middle of its work
    results = []

    def work():
        mine = open_database(tmp_path / "test.sqlite3", create=True)
        results.append(store(mine, path).events)
        mine.close()

    thread = threading.Thread(target=work)
    thread.start()
    time.sleep(0.3)
    name = hashlib.sha256(START.encode()).hexdigest()
    db.execute("INSERT INTO logs VALUES (?, ?)", (name, path.stat().st_size))
    db.execute("COMMIT")
    thread.join()
    assert results == [0]


def test_reading_while_another_program_stores(tmp_path, path, db):
    path.write_text(START + line())
    store(db, path)
    writer = open_database(tmp_path / "test.sqlite3", create=True)
    writer.execute("BEGIN IMMEDIATE")
    assert sessions(db) == [(FIRST, 1)]
    writer.close()


# --- the file of the database


def test_only_the_owner_can_read_it(tmp_path):
    old = os.umask(0)
    try:
        open_database(tmp_path / "new.sqlite3", create=True).close()
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "new.sqlite3").stat().st_mode) == 0o600


def test_a_strange_name(tmp_path):
    # In a URI, all of these characters have a meaning.
    path = tmp_path / "a?mode=memory&x=%41#b.sqlite3"
    open_database(path, create=True).close()
    assert [file.name for file in tmp_path.iterdir()] == [path.name]
    assert path.stat().st_size > 0
    open_database(path).close()


def test_a_reader_repairs_it_after_a_crash(tmp_path, path, db):
    path.write_text(START + line())
    store(db, path)
    before = everything(db)
    # With a cache of one page, SQLite writes into the file before the end of the transaction. What
    # was there before is in the journal. Then the program is gone, as after a kill -9.
    crash = """if True:
        import os, sqlite3, sys
        db = sqlite3.connect(sys.argv[1])
        db.execute("PRAGMA cache_size = 1")
        db.execute("DELETE FROM connections")
        rows = [("t", "e", "{}")] * 5000
        db.executemany("INSERT INTO events (time, event, line) VALUES (?, ?, ?)", rows)
        os._exit(0)
    """
    file = tmp_path / "test.sqlite3"
    size = file.stat().st_size
    subprocess.run([sys.executable, "-c", crash, str(file)], check=True)  # noqa: S603
    assert file.stat().st_size > size
    assert (tmp_path / "test.sqlite3-journal").exists()

    # It must do this, although it is not allowed to change anything itself.
    reader = open_database(file)
    assert everything(reader) == before
    reader.close()
    assert not (tmp_path / "test.sqlite3-journal").exists()


def test_only_store_can_change_something(tmp_path, path, db):
    path.write_text(START + line())
    reader = open_database(tmp_path / "test.sqlite3")
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        store(reader, path)
    reader.close()
    assert everything(db) == [[], [], [], []]


def test_reading_does_not_create_a_file(tmp_path):
    with pytest.raises(sqlite3.OperationalError, match="unable to open"):
        open_database(tmp_path / "missing.sqlite3")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("number", [0, 1, database.FORMAT + 1])
@pytest.mark.parametrize("create", [True, False])
def test_the_database_of_another_program_is_not_changed(tmp_path, number, create):
    path = tmp_path / "other.sqlite3"
    with sqlite3.connect(path) as other:
        other.execute("CREATE TABLE events (id)")
        other.execute(f"PRAGMA application_id = {number}")
    other.close()
    before = path.read_bytes()
    with pytest.raises(WrongFile, match="not a database of this version"):
        open_database(path, create)
    assert path.read_bytes() == before


@pytest.mark.parametrize("create", [True, False])
def test_a_file_that_is_no_database(path, create):
    # Somebody mixes up the two names. The log must survive this.
    path.write_text(START + line() * 100)
    before = path.read_bytes()
    with pytest.raises(sqlite3.DatabaseError, match="not a database"):
        open_database(path, create)
    assert path.read_bytes() == before
