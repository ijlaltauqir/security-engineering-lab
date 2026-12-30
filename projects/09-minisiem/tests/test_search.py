import random

import pytest
from samples import NOON, raw

from minisiem.schema import OURS, SchemaError, parse_event, time
from minisiem.search import Query, as_phrase, search
from minisiem.storage import INDEXED, add, open_database


@pytest.fixture
def db(tmp_path):
    db = open_database(tmp_path / "test.sqlite3", create=True)
    yield db
    db.close()


def fill(db, *events):
    add(db, [parse_event(event, NOON) for event in events], 10**9)


def names(db, *words, where=(), **more):
    """Search, and return the action of each event. In these tests, this is its name."""
    result = search(db, Query(words, where, **more))
    return [event["event.action"] for event in result.events]


# --- words


@pytest.fixture
def login(db):
    fill(
        db,
        raw(
            event_action="login",
            message="Failed password for root from 192.0.2.10 port 22",
            process_command_line="C:\\Windows\\cmd.exe /c caf\u00e9 = NOT-here",
            tags=["blue", "green", "gr\u00fcn", "\u0437\u0435\u043b\u0435\u043d\u044b\u0439"],
        ),
    )
    return db


@pytest.mark.parametrize(
    "word",
    [
        "failed",
        "FAILED",
        "failed password",
        "password for root",
        "192.0.2.10",
        "192.0.2",
        "fail*",
        "failed pass*",
        "cmd.exe",
        "cafe",
        "blue",
        "green",
        "gr\u00fcn",
        "\u0437\u0435\u043b\u0435\u043d\u044b\u0439",
        "(root)",
        "root:",
        "22",
    ],
)
def test_words_that_are_there(login, word):
    assert names(login, word) == ["login"]


@pytest.mark.parametrize(
    "word",
    [
        "fail",
        "password failed",
        "192.0.2.1",
        "ailed",
        "failed OR nothing",
        "failed NOT nothing",
        "text:failed",
        "NEAR(failed password)",
        "text",
        "message",  # the name of the field is not a word of the event
        "u00fcn",  # how JSON writes the end of a word in the list
        "2026",  # and the times are not, or this would find everything
    ],
)
def test_words_that_are_not_there(login, word):
    # Some of these are commands for FTS5. Here, they are only words.
    assert names(login, word) == []


@pytest.mark.parametrize("word", ["", " ", "...", "*", '"', "''", "\0", "\U0001f600", "\u200b"])
def test_nothing_to_search_for_is_an_error(login, word):
    with pytest.raises(SchemaError, match="no letter and no number"):
        names(login, word)
    with pytest.raises(SchemaError, match="no letter and no number"):
        names(login, "failed", word)


def test_all_words_must_be_there(login):
    assert names(login, "root", "failed") == ["login"]
    assert names(login, "root", "failed", "nothing") == []


@pytest.mark.parametrize("word", ['a"b', '"a" OR "b"', "a\0b", "a\ud800b", "a; DROP TABLE events"])
def test_hostile_words_find_themselves(db, word):
    fill(db, raw(event_action="it", user_name=word), raw(event_action="no", user_name="a"))
    assert names(db, word) == ["it"]
    assert names(db, where=[("user.name", word)]) == ["it"]


def test_a_phrase_for_fts5():
    assert as_phrase('say "hi"') == '"say ""hi"""'
    assert as_phrase("pass*") == '"pass*"*'


# --- fields


def test_the_value_has_the_same_form_as_in_the_event(db):
    fill(
        db,
        raw(
            event_action="it",
            source_ip="2001:db8::1",
            destination_ip="192.0.2.1",
            destination_port=22,
            source_mac="00:00:5e:00:53:af",
            dns={"question": {"name": "Example.COM."}},
            event_category=["network", "file"],
            tags="x",
            labels={"site": "Berlin"},
        ),
        raw(event_action="other", labels={"site": "Bonn"}),
    )
    for condition in (
        ("source.ip", "2001:DB8:0::1"),
        ("destination.ip", "::ffff:192.0.2.1"),
        ("destination.port", "22"),
        ("source.mac", "00-00-5e-00-53-AF"),
        ("dns.question.name", "EXAMPLE.com"),
        ("event.category", "file"),
        ("event.category", "network"),
        ("tags", "x"),
        ("labels.site", "Berlin"),
    ):
        assert names(db, where=[condition]) == ["it"], condition
    assert names(db, where=[("event.category", "file"), ("destination.port", "23")]) == []
    assert names(db, "berlin", where=[("tags", "x")]) == ["it"]


def test_a_value_is_the_whole_value(db):
    fill(db, *(raw(event_action=user, user_name=user) for user in ("root", "Root", "root2", "")))
    assert names(db, where=[("user.name", "root")]) == ["root"]
    assert names(db, where=[("user.name", "")]) == [""]


def test_our_own_fields_can_be_searched(db):
    late = {"@timestamp": "2099-01-01T00:00:00Z", "event.action": "late", "message": "x" * 40_000}
    fill(db, late, raw(event_action="normal"))
    assert names(db, where=[("minisiem.cut", "message")]) == ["late"]
    assert names(db, where=[("minisiem.claimed_time", "2099-01-01T00:00:00Z")]) == ["late"]
    assert set(names(db, where=[("event.ingested", "2026-12-30T12:00:00Z")])) == {"late", "normal"}
    assert all(name.startswith(("minisiem.", "event.")) for name in OURS)


@pytest.mark.parametrize(
    ("name", "value", "why"),
    [
        ("source.adress", "192.0.2.1", "unknown field"),
        ("source.ip", "192.0.2", "source.ip: not an IP address"),
        ("source.port", "ssh", "source.port: not a whole number"),
        ("event.category", "authentification", "event.category: not one of"),
        ("tags') = 1 OR 1=1 --", "x", "unknown field"),
        ('user.name"', "x", "unknown field"),
        ("labels.a') OR 1=1 --", "x", "unknown field"),
    ],
)
def test_a_wrong_question_is_an_error(db, name, value, why):
    # And not "no such event". This would sound as if nothing had happened.
    with pytest.raises(SchemaError, match=why):
        names(db, where=[(name, value)])


# --- time


def test_the_newest_first_and_the_limit(db):
    fill(db, *(raw(minute=-i, event_action=str(i)) for i in (3, 1, 2, 0)))
    assert names(db) == ["0", "1", "2", "3"]
    assert names(db, limit=2) == ["0", "1"]
    assert search(db, Query(limit=3)).more
    assert not search(db, Query(limit=4)).more


def test_events_of_the_same_time_keep_their_order(db):
    fill(db, *(raw(event_action=str(i)) for i in range(5)))
    assert names(db) == ["4", "3", "2", "1", "0"]


def test_a_part_of_the_time(db):
    fill(db, *(raw(minute=-i, event_action=str(i)) for i in range(4)))
    since, until = time("2026-12-30T11:58:00Z"), time("2026-12-30T17:00:00+05:00")
    assert names(db, since=since) == ["0", "1", "2"]
    assert names(db, until=until) == ["1", "2", "3"]
    assert names(db, since=since, until=until) == ["1", "2"]
    assert names(db, since=until, until=since) == []


# --- all together


@pytest.mark.parametrize(
    ("name", "plan"),
    [
        (None, "SCAN events USING INDEX events_by_time"),
        *((name, f"SEARCH events USING INDEX events_by_{name} ") for name in INDEXED),
    ],
)
def test_the_index_is_used(db, name, plan):
    # If the SQL of the search and of the index are not the same letter by letter, SQLite reads
    # all events, and nobody sees it.
    asked = []
    db.set_trace_callback(asked.append)
    search(db, Query(where=[(name, "192.0.2.1")] if name else []))
    db.set_trace_callback(None)
    # Only one step. A second one would mean that it has to sort all of them by time.
    [(*_, step)] = db.execute("EXPLAIN QUERY PLAN " + asked[0])
    assert step.startswith(plan)


def test_the_same_result_as_a_simple_loop(db):
    chance = random.Random(9)  # noqa: S311 - always the same events
    vocabulary = ["root", "Root", "failed", "192.0.2.1", "a-b", "a", "b", "x_y", "d\u00e9j\u00e0"]
    events = [
        parse_event(
            raw(
                minute=-chance.randrange(50),
                message=" ".join(chance.choices(vocabulary, k=chance.randrange(1, 6))),
                user_name=chance.choice(vocabulary),
                source_port=chance.randrange(3),
                tags=chance.sample(vocabulary, 2),
            ),
            NOON,
        )
        for _ in range(400)
    ]
    add(db, events, 10**9)

    def tokens(value):
        value = value.lower().replace("\u00e9", "e").replace("\u00e0", "a")
        return "".join(c if c.isalnum() else " " for c in value).split()

    def fits(event, word, name, value, since):
        texts = (event["message"], event["user.name"], str(event["source.port"]), *event["tags"])
        all_words = tokens(" ".join(texts))
        wanted = tokens(word)
        return (
            any(all_words[i : i + len(wanted)] == wanted for i in range(len(all_words)))
            and (value in event[name] if name == "tags" else event[name] == value)
            and event["@timestamp"] >= since
        )

    found = 0
    for _ in range(300):
        word = chance.choice(vocabulary)
        name = chance.choice(["tags", "user.name"])
        value = chance.choice(vocabulary)
        since = events[chance.randrange(400)]["@timestamp"]
        expected = [each for each in events if fits(each, word, name, value, since)]
        # sorted() keeps the order of equal ones, so turn the list around first.
        expected = sorted(reversed(expected), key=lambda each: each["@timestamp"], reverse=True)
        result = search(db, Query([word], [(name, value)], since=since, limit=400))
        assert result.events == expected
        found += len(expected)
    assert found > 1000  # it is not only a comparison of empty lists
