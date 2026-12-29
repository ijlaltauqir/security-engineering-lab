import json
import sqlite3

import pytest
from test_database import FIRST, START, line

from honeytrap import questions
from honeytrap.database import open_database, store
from honeytrap.questions import (
    BARS,
    IN_A_LIST,
    ROWS,
    Count,
    activity,
    events_of,
    find_session,
    in_order,
    newest_sessions,
    overview,
)


@pytest.fixture
def ask(tmp_path):
    """Store these lines and give the database, as the dashboard opens it."""
    opened = []

    def ask_about(*lines):
        log, path = tmp_path / "events.jsonl", tmp_path / "test.sqlite3"
        log.write_text(START + "".join(lines))
        db = open_database(path, create=True)
        assert store(db, log).unreadable == 0
        db.close()
        opened.append(open_database(path))
        return opened[-1]

    yield ask_about
    for db in opened:
        db.close()


def client(number, event="login", times=1, **fields):
    """One client with one connection, and the same event a few times."""
    about = {"id": f"{number:016x}", "source": f"192.0.2.{number}"}
    return line(**about) + line(event, **about, **fields) * times


# --- the overview


def test_the_totals(ask):
    data = overview(
        ask(
            client(1, password="a", times=2),
            client(2, "command", command="id"),
            line(id="a" * 16, source="192.0.2.2", minute=5),
            line("disconnect", id="b" * 16, source="192.0.2.2", minute=90),
        )
    )
    assert data.totals == {
        "clients": 2,
        "sessions": 3,
        "connections": 4,
        "logins": 2,
        "commands": 1,
    }
    assert data.first == "2026-12-29T12:00:00.000+00:00"
    assert data.last == "2026-12-29T13:30:00.000+00:00"


def test_nobody_was_here(ask):
    data = overview(ask())
    assert (data.first, data.last) == (None, None)
    assert set(data.totals.values()) == {0}
    assert data.activity == data.reused == data.passwords == data.tools == data.sessions == []


def test_one_client_alone_cannot_be_at_the_top(ask):
    db = ask(
        client(1, username="flood", password="flood", times=500),
        client(2, username="root", password="123456"),
        client(3, username="root", password="123456"),
        client(4, username="root", password="letmein"),
        client(4, username="root", password="letmein"),
    )
    data = overview(db)
    assert data.passwords == [
        Count("123456", clients=2, times=2),
        Count("flood", clients=1, times=500),
        Count("letmein", clients=1, times=2),
    ]
    assert data.usernames[0] == Count("root", clients=3, times=4)


def test_an_ipv6_network_counts_as_one_client(ask):
    about = {"id": FIRST, "password": "x"}
    db = ask(
        line(source="2001:db8::1", **about),
        line("login", source="2001:db8::1", **about),
        line(id="1" * 16, source="2001:db8::2"),
        line("login", id="1" * 16, source="2001:db8::2", password="x"),
    )
    assert overview(db).passwords == [Count("x", clients=1, times=2)]


def test_each_list_has_its_own_field(ask):
    data = overview(
        ask(
            client(1, username="u", password="p"),
            client(2, "request", target="/.env", username=None, password=None, bait=None),
            client(3, "request", target="/login", username="web", password="form", bait=None),
            client(4, "command", command="id"),
            client(5, "forward", kind="connect", host="mail.example.com", port=25),
            client(6, "data", data="GET / HTTP/1.1\r\nUser-Agent: curl/8.5.0\r\n\r\n"),
            client(7, key="SHA256:x", username="git"),
        )
    )
    assert [count.value for count in data.passwords] == ["form", "p"]
    assert [count.value for count in data.usernames] == ["git", "u", "web"]
    assert [count.value for count in data.targets] == ["/.env", "/login"]
    assert [count.value for count in data.commands] == ["id"]
    assert data.tools == [Count("curl", clients=1, times=1)]


def test_the_tools_that_most_clients_have_are_first(ask):
    def tool(number, connection, name):
        about = {"id": f"{number:08x}{connection:08x}", "source": f"192.0.2.{number}"}
        return line(**about) + line("data", data=f"SSH-2.0-{name}", **about)

    db = ask(
        *(tool(1, connection, "libssh_0.10.6") for connection in range(1, 6)),
        *(tool(number, 0, "OpenSSH_9.6p1") for number in (1, 2, 3)),
        *(tool(4, connection, "PuTTY_Release_0.81") for connection in range(1, 7)),
        tool(5, 0, "Go\r\n"),
    )
    assert overview(db).tools == [
        Count("openssh", clients=3, times=3),
        Count("putty", clients=1, times=6),
        Count("libssh", clients=1, times=5),
        Count("go", clients=1, times=1),
    ]


def test_the_word_null_and_nothing_are_passwords_too(ask):
    data = overview(ask(client(1, password="null"), client(2, password=""), client(3)))
    assert [count.value for count in data.passwords] == ["", "null"]


def test_a_list_has_an_end(ask):
    db = ask(*(client(n, username=f"u{n:02}", password=f"p{n:02}") for n in range(1, 30)))
    data = overview(db)
    assert [count.value for count in data.passwords] == [f"p{n:02}" for n in range(1, 11)]
    assert len(data.usernames) == IN_A_LIST


@pytest.mark.parametrize(
    "password",
    [
        "\ud800",
        "a\0hidden",
        "\x1b[2J",
        "\u202eabc",
        "💥",
        '"',
        "\\u0041",
        "'; DROP TABLE events;--",
    ],
)
def test_strange_text_comes_back_as_it_was(ask, password):
    # sqlite3 raises an error for "\ud800" if it has to decode it. One such line would be enough
    # to switch the dashboard off.
    db = ask(client(1, password=password), client(2, "request", password=None, bait=password))
    data = overview(db)
    assert data.passwords == [Count(password, 1, 1)]
    assert data.reused == [("192.0.2.2", "192.0.2.1", password)]


@pytest.mark.parametrize("password", [5, True, ["x"], {"a": {"b": 1}}])
def test_a_value_that_is_no_text(ask, password):
    # The honeypot does not write this, but a log can come from somewhere else.
    [count] = overview(ask(client(1, password=password))).passwords
    assert json.loads(count.value) == password


# --- the false password


def test_who_had_the_false_password_and_who_used_it(ask):
    data = overview(
        ask(
            client(1, "request", target="/.env", password=None, bait="secret1", times=3),
            client(2, "request", target="/.env", password=None, bait="secret2"),
            client(3, password="secret1", times=2),
            client(4, "request", target="/login", password="secret1", bait=None),
            client(5, password="something else"),
            client(6, "request", target="/", password=None, bait=None),
        )
    )
    assert data.reused == [
        ("192.0.2.1", "192.0.2.3", "secret1"),
        ("192.0.2.1", "192.0.2.4", "secret1"),
    ]


def test_the_list_of_false_passwords_has_an_end(ask):
    db = ask(
        client(1, "request", password=None, bait="secret"),
        *(client(n, password="secret") for n in range(2, 30)),
    )
    assert len(overview(db).reused) == IN_A_LIST


# --- the picture


@pytest.mark.parametrize(
    ("first", "last", "step", "from_bar", "to_bar"),
    [
        ("2026-12-29T12:59:30", "2026-12-29T12:59:30", "minute", "12:00", "12:59"),
        ("2026-12-29T12:00:59", "2026-12-29T12:59:00", "minute", "12:00", "12:59"),
        ("2026-12-29T12:00:59", "2026-12-29T13:00:00", "hour", "2026-12-27T02", "2026-12-29T13"),
        ("2026-12-27T01:59:59", "2026-12-29T12:00:00", "hour", "2026-12-27T01", "2026-12-29T12"),
        ("2026-12-27T00:59:59", "2026-12-29T12:00:00", "day", "2026-10-31", "2026-12-29"),
        ("2026-01-01T00:00:00", "2026-12-29T12:00:00", "day", "2026-10-31", "2026-12-29"),
        # Such a time is wrong, but one line with it must not end in an error.
        ("0001-01-01T00:00:00", "9999-12-31T23:59:59", "day", "9999-11-02", "9999-12-31"),
    ],
)
def test_the_smallest_step_that_fits(ask, first, last, step, from_bar, to_bar):
    found, bars = activity(ask(), f"{first}.000+00:00", f"{last}.000+00:00")
    assert (found.name, len(bars)) == (step, BARS)
    assert bars[0][0].endswith(from_bar)
    assert bars[-1][0].endswith(to_bar)
    assert len({name for name, _ in bars}) == BARS == 60


def test_the_bars_count_clients_and_empty_steps_are_there(ask):
    db = ask(
        *(line(id=f"{n:016x}", source="192.0.2.1", minute=0) for n in range(50)),
        line(id="a" * 16, source="192.0.2.1", minute=2),
        line(id="b" * 16, source="192.0.2.2", minute=2.5),
    )
    data = overview(db)
    assert data.step.name == "minute"
    assert len(data.activity) == BARS
    assert data.activity[-4:] == [
        ("2026-12-29T11:59", 0),
        ("2026-12-29T12:00", 1),
        ("2026-12-29T12:01", 0),
        ("2026-12-29T12:02", 2),
    ]


def test_the_first_bar_is_complete(ask):
    # 59 minutes and a half. The first client came in the middle of the first minute.
    db = ask(line(minute=0.5), line(id="1" * 16, source="192.0.2.2", minute=59))
    data = overview(db)
    assert (data.activity[0], data.activity[-1]) == (
        ("2026-12-29T12:00", 1),
        ("2026-12-29T12:59", 1),
    )


def test_what_is_before_the_first_bar_is_not_counted(ask):
    db = ask(line(minute=0), line(id="1" * 16, source="192.0.2.2", minute=24 * 60 * 70))
    data = overview(db)
    assert data.step.name == "day"
    assert [clients for _, clients in data.activity] == [0] * 59 + [1]


# --- sessions and their events


def test_the_newest_session_is_first_and_pages_do_not_overlap(ask, monkeypatch):
    monkeypatch.setattr(questions, "ROWS", 2)
    db = ask(*(line(id=f"{n:016x}", source=f"192.0.2.{n}", minute=n) for n in range(1, 6)))
    pages = [newest_sessions(db, page) for page in (1, 2, 3, 4)]
    assert [[session.client[-1] for session in rows] for rows, _ in pages] == [
        ["5", "4"],
        ["3", "2"],
        ["1"],
        [],
    ]
    assert [has_more for _, has_more in pages] == [True, True, False, False]


def test_a_page_that_is_exactly_full_is_the_last_one(ask, monkeypatch):
    monkeypatch.setattr(questions, "ROWS", 2)
    db = ask(line("connect"), line("disconnect"))
    events, has_more = events_of(db, FIRST, 1)
    assert (len(events), has_more) == (2, False)
    assert ROWS == 100


def test_the_events_of_a_session_are_in_the_order_of_time(ask):
    other = {"id": "a" * 16}
    db = ask(
        line("connect"),
        line("connect", 1, **other),
        line("data", 3, data="late"),
        line("data", 2, data="early", **other),
        line("data", 2, data="same time, but after it", **other),
        line("connect", 2, id="b" * 16, source="192.0.2.99"),
    )
    events, _ = events_of(db, FIRST, 1)
    assert [(event.name, json.loads(event.line).get("data")) for event in events] == [
        ("connect", None),
        ("connect", None),
        ("data", "early"),
        ("data", "same time, but after it"),
        ("data", "late"),
    ]
    assert events[1].connection == "a" * 16


def test_find_one_session(ask):
    second = "1" * 16
    db = ask(
        line(trap="ssh"),
        line("login", password="x", minute=1),
        line(id=second, minute=2),
        client(9),
    )
    session = find_session(db, FIRST)
    assert (session.client, session.connections, session.logins) == ("192.0.2.1", 2, 1)
    assert (session.traps, session.tools) == ("ssh", None)
    # The name of a session is only its first connection.
    for unknown in (second, "f" * 16):
        assert find_session(db, unknown) is None
        assert events_of(db, unknown, 1) == ([], False)


def test_words_are_sorted():
    assert in_order("nmap,curl") == "curl,nmap"
    assert in_order(None) == "-"


def test_the_questions_cannot_change_anything(ask):
    db = ask(line())
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        db.execute("DELETE FROM events")
