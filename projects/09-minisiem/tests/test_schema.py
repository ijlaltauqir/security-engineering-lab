import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from samples import NOON, NOON_TEXT, raw

from minisiem.schema import (
    FIELDS,
    LONGEST_TEXT,
    MOST_VALUES,
    OURS,
    SchemaError,
    domain,
    format_time,
    parse_event,
    text,
)

SHA = "ab" * 32

# For every field that is not only a text: what somebody sends, and what is stored.
EXAMPLES = {
    "@timestamp": ("2026-12-30T17:00:00+05:00", NOON_TEXT),
    "tags": (["a", "b", "a"], ["a", "b"]),
    "event.kind": ("alert", "alert"),
    "event.category": ("network", ["network"]),
    "event.type": (["start", "end"], ["start", "end"]),
    "event.outcome": ("failure", "failure"),
    "event.severity": (7, 7),
    "host.name": ("WEB01.Example.com.", "web01.example.com"),
    "host.ip": (["192.0.2.1", "2001:DB8::0:1"], ["192.0.2.1", "2001:db8::1"]),
    "host.os.type": ("linux", "linux"),
    "observer.name": ("Sensor1", "sensor1"),
    "source.ip": ("::ffff:192.0.2.1", "192.0.2.1"),
    "source.port": ("22", 22),
    "source.mac": ("00:00:5e:00:53:af", "00-00-5E-00-53-AF"),
    "source.domain": ("A.example", "a.example"),
    "destination.ip": ("fe80::1%eth0", "fe80::1"),
    "destination.port": (65535, 65535),
    "destination.mac": ("0000.5e00.53af", "00-00-5E-00-53-AF"),
    "destination.domain": (".", "."),
    "log.syslog.priority": (191, 191),
    "process.pid": (0, 0),
    "file.hash.sha256": (SHA.upper(), SHA),
    "dns.question.name": ("eViL.eXaMpLe.", "evil.example"),
    "http.response.status_code": (404, 404),
    "url.domain": ("EXAMPLE.com", "example.com"),
    "threat.tactic.name": ("Impact", ["Impact"]),
    "threat.technique.id": (["T1110"], ["T1110"]),
    "threat.technique.name": ([], None),
}
TEXTS = sorted(name for name, field in FIELDS.items() if field.check is text)
NOT_ONLY_TEXTS = sorted(name for name, field in FIELDS.items() if field.check is not text)

HOSTILE = (
    "",
    " ",
    "root\0evil",
    "\ud800",
    "\udfff\ud800",
    "\x1b[2J\x9b2J\r\n",
    "\u202egnp.exe",
    "'; DROP TABLE events; --",
    '" OR "',
    "{}[]",
    "\U0010ffff" * 10,
    "x" * (LONGEST_TEXT + 1),
    "\u0130" * LONGEST_TEXT,  # one letter, but two after lower()
    "." * 5,
)


def parse(name, value):
    return parse_event({"@timestamp": NOON_TEXT, name: value}, NOON).get(name)


# --- what is stored


@pytest.mark.parametrize("name", EXAMPLES)
def test_every_field_has_one_form(name):
    sent, stored = EXAMPLES[name]
    assert parse(name, sent) == stored
    if stored is not None:
        assert type(parse(name, sent)) is type(stored)
        assert parse(name, stored) == stored  # and it does not change a second time


def test_the_examples_are_complete():
    assert set(NOT_ONLY_TEXTS) <= set(EXAMPLES)
    assert set(EXAMPLES) <= set(FIELDS)


@pytest.mark.parametrize("name", TEXTS)
def test_a_text_stays_as_it_is(name):
    value = "Some T\u00ebxt."
    assert parse(name, value) == ([value] if FIELDS[name].many else value)


@pytest.mark.parametrize(("sent", "stored"), [("a.", "a"), (".", "."), ("", ""), ("a..", "a.")])
def test_the_last_dot_of_a_name(sent, stored):
    assert parse("host.name", sent) == stored


def test_objects_and_dots_are_the_same():
    nested = {"@timestamp": NOON_TEXT, "file": {"path": "/x", "hash": {"sha256": SHA}}}
    dotted = {"@timestamp": NOON_TEXT, "file.path": "/x", "file.hash.sha256": SHA}
    mixed = {"@timestamp": NOON_TEXT, "file": {"path": "/x", "hash.sha256": SHA}}
    events = [parse_event(each, NOON) for each in (nested, dotted, mixed)]
    assert events[0] == events[1] == events[2]
    assert events[0]["file.hash.sha256"] == SHA


def test_labels_are_free():
    event = parse_event(raw(labels={"site": "Berlin", "rack_7": "x"}), NOON)
    assert (event["labels.site"], event["labels.rack_7"]) == ("Berlin", "x")


@pytest.mark.parametrize("nothing", [None, [], {}])
def test_null_means_that_nobody_knows(nothing):
    event = parse_event(raw(user_name=nothing), NOON)
    assert set(event) == {"@timestamp", "event.ingested"}


def test_the_readme_names_every_field():
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    missing = [name for name in [*FIELDS, *OURS] if f"`{name}`" not in readme]
    assert missing == []


# --- what is refused


@pytest.mark.parametrize(
    ("name", "value", "why"),
    [
        ("@timestamp", "2026-12-30T12:00:00", "zone"),
        ("@timestamp", "yesterday", "zone"),
        ("@timestamp", 1767096000, "not a text"),
        ("@timestamp", "0001-01-01T00:00:00+14:00", "zone"),
        ("@timestamp", "9999-12-31T23:59:59-14:00", "zone"),
        ("@timestamp", None, "missing"),
        ("message", 5, "not a text"),
        ("message", ["a"], "not a text"),
        ("message", True, "not a text"),
        ("tags", [1], "not a text"),
        ("tags", [["a"]], "not a text"),
        ("tags", [None], "not a text"),
        ("event.category", "authentification", "not one of"),
        ("event.category", ["file", "File"], "not one of"),
        ("event.category", [["file"]], "not one of"),
        ("event.category", "file host", "not one of"),
        ("event.outcome", "", "not one of"),
        ("event.outcome", ["success"], "not one of"),
        ("source.ip", "192.0.2.256", "not an IP"),
        ("source.ip", "192.0.2.010", "not an IP"),
        ("source.ip", "192.0.2.0/24", "not an IP"),
        ("source.ip", "192.0.2.1 ", "not an IP"),
        ("source.ip", "", "not an IP"),
        ("source.ip", 3221225985, "not a text"),
        ("source.port", 22.0, "whole number"),
        ("source.port", True, "whole number"),
        ("source.port", "0x16", "whole number"),
        ("source.port", "\u0662\u0662", "whole number"),
        ("source.port", "9" * 5000, "whole number"),
        ("source.port", " 22", "whole number"),
        ("source.mac", "00:00:5e:00:53", "MAC"),
        ("source.mac", "00:00:5e:00:53:zz", "MAC"),
        ("file.hash.sha256", "ab" * 16, "SHA-256"),
        ("file.hash.sha256", "xy" * 32, "SHA-256"),
        ("source.adress", "192.0.2.1", "unknown field"),
        ("source", "192.0.2.1", "unknown field"),
        ("Message", "x", "unknown field"),
        ("", "x", "unknown field"),
        ("labels", "x", "unknown field"),
        ("labels.", "x", "unknown field"),
        ("labels.Site", "x", "unknown field"),
        ("labels.a'b", "x", "unknown field"),
        ("labels.a\n", "x", "unknown field"),
        ("labels." + "a" * 65, "x", "unknown field"),
        ("labels.site", 5, "not a text"),
        ("event.ingested", NOON_TEXT, "only minisiem"),
        ("minisiem.cut", ["message"], "only minisiem"),
        ("minisiem.claimed_time", None, "only minisiem"),
    ],
)
def test_a_wrong_name_or_type_is_refused(name, value, why):
    with pytest.raises(SchemaError, match=why):
        parse(name, value)


@pytest.mark.parametrize(
    ("name", "highest"),
    [
        ("source.port", 65_535),
        ("destination.port", 65_535),
        ("process.pid", 4_294_967_295),
        ("http.response.status_code", 999),
        ("event.severity", 9_223_372_036_854_775_807),
    ],
)
def test_the_limits_of_the_numbers(name, highest):
    for good in (0, 1, highest):
        assert parse(name, good) == parse(name, str(good)) == good
    for bad in (-1, highest + 1, str(highest + 1)):
        with pytest.raises(SchemaError, match=f"whole number from 0 to {highest}"):
            parse(name, bad)


@pytest.mark.parametrize("not_an_object", [[], "x", 5, None, [{"@timestamp": NOON_TEXT}]])
def test_only_an_object_is_an_event(not_an_object):
    with pytest.raises(SchemaError, match="not a JSON object"):
        parse_event(not_an_object, NOON)


def test_two_values_for_one_field_are_refused():
    # One program would see root, and another one bob.
    both = {"@timestamp": NOON_TEXT, "user.name": "root", "user": {"name": "bob"}}
    with pytest.raises(SchemaError, match="twice"):
        parse_event(both, NOON)


def test_the_number_of_values_has_a_limit():
    many = [str(i) for i in range(MOST_VALUES + 1)]
    assert len(parse("tags", many[:-1])) == MOST_VALUES
    with pytest.raises(SchemaError, match="more than 100 values"):
        parse("tags", many)
    labels = {f"n{i}": "x" for i in range(MOST_VALUES + 1)}
    with pytest.raises(SchemaError, match="more than 100 labels"):
        parse_event(raw(labels=labels), NOON)
    del labels["n0"]
    assert len(parse_event(raw(labels=labels), NOON)) == MOST_VALUES + 2


def test_objects_in_objects_without_an_end():
    # Built here and not from JSON, because the JSON parser would stop earlier.
    deep: dict = {}
    for _ in range(100_000):
        deep = {"a": deep}
    with pytest.raises(SchemaError, match=r"unknown field 'a\.a\.a'"):
        parse_event(deep, NOON)


@pytest.mark.parametrize("name", ["\x1b[2J" * 100, "\u202e", "a" * 10_000, "\ud800", "\n"])
def test_an_error_is_safe_to_print(name):
    with pytest.raises(SchemaError) as error:
        parse_event({"@timestamp": NOON_TEXT, name: "x"}, NOON)
    message = str(error.value)
    assert message.isascii() and message.isprintable() and len(message) < 400


# --- a text from an attacker


@pytest.mark.parametrize(
    "name", [n for n, field in FIELDS.items() if field.check in (text, domain)]
)
@pytest.mark.parametrize("hostile", HOSTILE, ids=range(len(HOSTILE)))
def test_a_text_is_never_a_reason_to_refuse_an_event(name, hostile):
    event = parse_event({"@timestamp": NOON_TEXT, name: hostile}, NOON)
    [value] = event[name] if FIELDS[name].many else [event[name]]
    value.encode()  # it can be stored
    assert "\0" not in value
    assert len(value) <= LONGEST_TEXT
    json.dumps(event)


def test_a_zero_byte_does_not_hide_the_rest():
    assert parse("user.name", "root\0evil") == "root\ufffdevil"


def test_a_long_text_is_cut_and_the_event_says_so():
    just_fits = "x" * LONGEST_TEXT
    event = parse_event(raw(message=just_fits), NOON)
    assert event["message"] == just_fits
    assert "minisiem.cut" not in event

    event = parse_event(raw(message="y" + just_fits, tags=["short", just_fits + "z"]), NOON)
    assert event["message"] == "y" + just_fits[1:]
    assert event["tags"] == ["short", just_fits]
    assert event["minisiem.cut"] == ["message", "tags"]


def test_the_two_names_of_one_address():
    # With IPv6, a server writes ::ffff:192.0.2.1 for a client with IPv4.
    names = ("192.0.2.1", "::ffff:192.0.2.1", "::FFFF:c000:201", "0:0:0:0:0:ffff:c000:0201")
    assert {parse("source.ip", name) for name in names} == {"192.0.2.1"}


# --- times


def test_sorting_the_text_is_sorting_the_time():
    moments = [
        datetime(999, 1, 1, tzinfo=UTC),
        NOON,
        NOON + timedelta(microseconds=1),
        NOON.replace(tzinfo=timezone(timedelta(hours=-5))),
        datetime(9999, 1, 1, tzinfo=timezone(timedelta(hours=5))),
    ]
    texts = [format_time(moment) for moment in moments]
    assert texts == sorted(texts)
    assert {len(each) for each in texts} == {27}


def test_the_time_of_arrival_is_ours():
    event = parse_event(raw(minute=-60), NOON)
    assert event["event.ingested"] == NOON_TEXT
    assert event["@timestamp"] == "2026-12-30T11:00:00.000000Z"
    assert "minisiem.claimed_time" not in event


@pytest.mark.parametrize("sent", ["2099-01-01T00:00:00Z", "2026-12-30T12:05:00.000001Z"])
def test_an_event_from_the_future_gets_the_time_of_its_arrival(sent):
    event = parse_event({"@timestamp": sent}, NOON)
    assert event["@timestamp"] == event["event.ingested"] == NOON_TEXT
    assert event["minisiem.claimed_time"].startswith(sent[:19])


def test_a_clock_can_be_a_little_wrong():
    event = parse_event(raw(minute=5), NOON)
    assert event["@timestamp"] == "2026-12-30T12:05:00.000000Z"
    assert "minisiem.claimed_time" not in event


@pytest.mark.parametrize(
    ("name", "words"),
    [
        ("event.kind", "alert asset enrichment event metric state pipeline_error signal"),
        (
            "event.category",
            "api authentication configuration database driver email file host iam "
            "intrusion_detection library malware network package process registry session threat "
            "vulnerability web",
        ),
        (
            "event.type",
            "access admin allowed change connection creation deletion denied device end error "
            "group indicator info installation protocol start user",
        ),
        ("event.outcome", "failure success unknown"),
    ],
)
def test_the_words_of_ecs(name, words):
    # Written a second time. A spelling mistake in the schema would refuse good events.
    for word in words.split():
        assert parse(name, word) in (word, [word])
    with pytest.raises(SchemaError) as error:
        parse(name, "x")
    assert str(error.value) == f"{name}: not one of: {', '.join(words.split())}"
