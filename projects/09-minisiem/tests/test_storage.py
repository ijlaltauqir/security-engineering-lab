import os
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import timedelta

import pytest
from samples import NOON, raw

from minisiem import storage
from minisiem.schema import format_time, parse_event
from minisiem.storage import FORMAT, WrongFile, add, open_database, prune, stored_events

BIG = 1_000_000_000


def event(minute=0, arrived=NOON, **fields):
    return parse_event(raw(minute, **fields), arrived)


def count(db, word=None):
    if word is None:
        return db.execute("SELECT count(*) FROM events").fetchone()[0]
    return db.execute("SELECT count(*) FROM words WHERE words MATCH ?", (word,)).fetchone()[0]


def check(db):
    """Compare every word in the index with a new index that is made from the events."""
    db.execute("INSERT INTO words (words) VALUES ('integrity-check')")
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    db.execute("CREATE VIRTUAL TABLE temp.fresh USING fts5 (text)")
    db.execute("INSERT INTO temp.fresh (rowid, text) SELECT id, text FROM texts")
    places = []
    for schema, table in (("main", "words"), ("temp", "fresh")):
        db.execute(
            f"CREATE VIRTUAL TABLE temp.places USING fts5vocab ({schema}, {table}, instance)"
        )
        places.append(db.execute("SELECT * FROM temp.places ORDER BY 1, 2, 3, 4").fetchall())
        db.execute("DROP TABLE temp.places")
    db.execute("DROP TABLE temp.fresh")
    assert places[0] == places[1]


@pytest.fixture
def path(tmp_path):
    return tmp_path / "test.sqlite3"


@pytest.fixture
def db(path):
    db = open_database(path, create=True)
    yield db
    db.close()


# --- the file


def test_only_the_owner_can_read_the_files(path):
    old = os.umask(0)
    try:
        db = open_database(path, create=True)
        add(db, [event()], BIG)
    finally:
        os.umask(old)
    files = sorted(path.parent.iterdir())
    assert [file.name for file in files] == [path.name, path.name + "-shm", path.name + "-wal"]
    assert {stat.S_IMODE(file.stat().st_mode) for file in files} == {0o600}
    db.close()


def test_a_wrong_name_does_not_create_an_empty_database(path):
    with pytest.raises(sqlite3.OperationalError, match="unable to open"):
        open_database(path)
    assert not path.exists()


@pytest.mark.parametrize("number", [0, FORMAT + 1, FORMAT - 1])
@pytest.mark.parametrize("create", [True, False])
def test_the_database_of_another_program_is_not_changed(path, number, create):
    with sqlite3.connect(path) as other:
        other.execute("CREATE TABLE events (theirs)")
        other.execute(f"PRAGMA application_id = {number}")
    other.close()
    before = path.read_bytes()
    with pytest.raises(WrongFile):
        open_database(path, create=create)
    assert path.read_bytes() == before


def test_a_file_that_is_no_database(path):
    path.write_bytes(b"important text " * 1000)
    with pytest.raises(sqlite3.DatabaseError):
        open_database(path, create=True)
    assert path.read_bytes() == b"important text " * 1000


def test_an_empty_file(path):
    # Only "add" may make a database of it.
    path.touch()
    with pytest.raises(WrongFile):
        open_database(path)
    assert path.stat().st_size == 0
    open_database(path, create=True).close()
    open_database(path).close()


def test_half_a_database_is_never_left(path, monkeypatch):
    with monkeypatch.context() as broken:
        broken.setattr(storage, "SCHEMA", (*storage.SCHEMA[:5], "this is no SQL"))
        with pytest.raises(sqlite3.OperationalError, match="syntax error"):
            open_database(path, create=True)
    db = open_database(path, create=True)
    add(db, [event(message="works")], BIG)
    assert count(db, "works") == 1
    db.close()


def test_open_it_again(path, db):
    add(db, [event(message="first")], BIG)
    again = open_database(path, create=True)
    add(again, [event(message="second")], BIG)
    assert (count(db), count(db, "first"), count(db, "second")) == (2, 1, 1)
    again.close()


# --- add


def test_all_or_nothing(db):
    def events():
        yield event(message="first")
        raise OSError("the disk with the log is gone")

    add(db, [event(message="before")], BIG)
    with pytest.raises(OSError, match="is gone"):
        add(db, events(), BIG)
    assert (count(db), count(db, "before"), count(db, "first")) == (1, 1, 0)
    check(db)


def test_an_event_is_never_changed(db):
    add(db, [event(message="evidence")], BIG)
    with pytest.raises(sqlite3.IntegrityError, match="never changed"):
        db.execute("UPDATE events SET fields = '{}'")
    assert count(db, "evidence") == 1


def test_only_json_can_be_stored(db):
    # One line that SQLite cannot read would break every later search.
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        db.execute("INSERT INTO events (fields) VALUES ('{')")


def test_a_full_database_keeps_the_old_events(db):
    add(db, [event(message="evidence", arrived=NOON - timedelta(days=9))], BIG)
    flood = [event(message=f"flood{i} " + "x" * 1000) for i in range(2000)]
    with pytest.raises(sqlite3.OperationalError, match="full"):
        add(db, flood, 1_000_000)
    assert (count(db), count(db, "evidence"), count(db, "flood1")) == (1, 1, 0)
    check(db)
    # And it can be repaired: with less old data, there is room again.
    assert add(db, flood[:200], 1_000_000) == 200
    with pytest.raises(sqlite3.OperationalError, match="full"):
        while True:
            add(db, flood[:200], 1_000_000)
    prune(db, NOON + timedelta(seconds=1))
    assert add(db, flood[:200], 1_000_000) == 200
    assert count(db) == 200
    check(db)


def test_search_while_somebody_writes(path, db):
    add(db, [event(message="old")], BIG)
    reader = open_database(path)

    def events():
        for i in range(5000):  # more than SQLite keeps in memory
            yield event(message=f"new{i} " + "x" * 1000)
        # Still in the middle of the transaction.
        assert (count(reader), count(reader, "old"), count(reader, "new1")) == (1, 1, 0)

    add(db, events(), BIG)
    assert count(reader, "new1") == 1
    reader.close()


def test_two_programs_can_write(path, db):
    def write(name):
        mine = open_database(path)
        for i in range(20):
            add(mine, [event(message=f"{name}{i}")], BIG)
        mine.close()

    threads = [threading.Thread(target=write, args=(name,)) for name in "ab"]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert (count(db), count(db, "a19"), count(db, "b19")) == (40, 1, 1)
    check(db)


ENDLESS = """
import sys
from pathlib import Path
from samples import NOON, raw
from minisiem.schema import parse_event
from minisiem.storage import add, open_database

def events():
    number = 0
    while True:
        number += 1
        yield parse_event(raw(message=f"half{number} " + "x" * 1000), NOON)
        if number == 5000:
            print("now", flush=True)

add(open_database(Path(sys.argv[1])), events(), 10**12)
"""


def test_kill_it_in_the_middle(path, db):
    add(db, [event(message="before")], BIG)
    db.close()
    writer = subprocess.Popen(  # noqa: S603 - our own program
        [sys.executable, "-c", ENDLESS, str(path)],
        stdout=subprocess.PIPE,
        env={**os.environ, "PYTHONPATH": os.path.dirname(__file__)},
    )
    assert writer.stdout.readline() == b"now\n"
    writer.send_signal(signal.SIGKILL)
    writer.wait()
    writer.stdout.close()
    again = open_database(path)
    assert (count(again), count(again, "before"), count(again, "half1")) == (1, 1, 0)
    assert add(again, [event(message="after")], BIG) == 1
    check(again)
    again.close()


# --- prune


def test_only_old_events_are_deleted(db):
    limit = NOON
    for seconds, name in ((-1, "older"), (0, "same"), (1, "newer")):
        add(db, [event(message=name, arrived=limit + timedelta(seconds=seconds))], BIG)
    pruned = prune(db, limit)
    assert (pruned.events, pruned.gone) == (1, True)
    assert [count(db, name) for name in ("older", "same", "newer")] == [0, 1, 1]
    check(db)
    assert prune(db, limit).events == 0


def test_the_sender_cannot_choose_when_his_event_is_deleted(db):
    # From 1970: he wants that it is deleted at once. From 2099: it should stay for ever.
    for moment in ("1970-01-01T00:00:00Z", "2099-01-01T00:00:00Z"):
        add(db, [parse_event({"@timestamp": moment}, NOON)], BIG)
    assert prune(db, NOON - timedelta(days=30)).events == 0
    assert prune(db, NOON + timedelta(days=30)).events == 2


def test_the_bytes_are_gone_too(path, db):
    # The word is in the event, in the index of all words, and in the index of the users.
    secret = [
        event(user_name="qzsecretname", message="login of qzsecretname", source_ip="192.0.2.77")
    ]
    others = [event(minute=i, message=f"harmless {i}", user_name=f"user{i}") for i in range(500)]
    late = NOON + timedelta(days=1)
    add(db, secret + others, BIG)
    add(db, [event(message=f"new {i}", arrived=late) for i in range(500)], BIG)

    def places():
        return [
            word
            for word in (b"qzsecretname", b"192.0.2.77")
            for file in path.parent.iterdir()
            if word in file.read_bytes()
        ]

    assert places()
    assert prune(db, late).events == 501
    assert places() == []
    assert count(db, "new") == 500
    check(db)


def test_many_events_are_deleted_in_parts(db, monkeypatch):
    monkeypatch.setattr(storage, "DELETE_AT_ONCE", 3)
    add(db, [event(message=f"n{i}") for i in range(10)], BIG)
    add(db, [event(message="new", arrived=NOON + timedelta(days=1))], BIG)
    assert prune(db, NOON + timedelta(hours=1)).events == 10
    assert (count(db), count(db, "new")) == (1, 1)
    check(db)


def test_the_number_of_an_event_is_never_used_again(db):
    add(db, [event(), event()], BIG)
    prune(db, NOON + timedelta(days=1))
    add(db, [event()], BIG)
    assert db.execute("SELECT id FROM events").fetchall() == [(3,)]


def test_it_says_so_if_somebody_is_still_reading(path, db, monkeypatch):
    add(db, [event(message="old")], BIG)
    monkeypatch.setattr(storage, "WAIT_SECONDS", 0.1)
    mine = open_database(path)
    reader = open_database(path)
    reader.execute("BEGIN")
    assert count(reader, "old") == 1
    start = time.monotonic()
    pruned = prune(mine, NOON + timedelta(days=1))
    assert time.monotonic() - start < 30
    assert (pruned.events, pruned.gone) == (1, False)
    assert count(reader, "old") == 1  # the reader has its own, older view
    reader.execute("COMMIT")
    assert prune(mine, NOON).gone
    reader.close()
    mine.close()


def test_an_event_without_any_word(db):
    add(db, [event(), event(message="")], BIG)
    check(db)
    assert prune(db, NOON + timedelta(days=1)).events == 2
    check(db)


# --- all events for the rules


def test_stored_events(db):
    # The time in the events goes backwards, but they arrive one after the other.
    events = [event(-each, NOON + timedelta(minutes=each)) for each in range(3)]
    add(db, events, BIG)
    assert list(stored_events(db)) == [(1, events[0]), (2, events[1]), (3, events[2])]
    since = format_time(NOON + timedelta(minutes=1))
    assert [number for number, _ in stored_events(db, since)] == [2, 3]
    add(db, [event(0, NOON)], BIG)  # the clock was set back
    assert [number for number, _ in stored_events(db, since)] == [2, 3]
