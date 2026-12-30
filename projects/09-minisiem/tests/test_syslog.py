from datetime import UTC, datetime
from random import Random
from zoneinfo import ZoneInfo

import pytest
from samples import NOON, NOON_TEXT

from minisiem.schema import LONGEST_TEXT, parse_event
from minisiem.syslog import parse_syslog


def parse(line, now=NOON, zone=UTC):
    data = line if isinstance(line, bytes) else line.encode()
    fields = parse_syslog(data, now, zone)
    # Every message must become an event. If one does not, an attacker can hide with it.
    parse_event(fields, now)
    return fields


def test_the_old_format():
    assert parse("<38>Dec 30 08:14:01 web01 sshd[4120]: Failed password for root") == {
        "@timestamp": "2026-12-30T08:14:01.000000Z",
        "log.syslog.priority": 38,
        "log.level": "informational",
        "host.name": "web01",
        "process.name": "sshd",
        "process.pid": "4120",
        "message": "Failed password for root",
    }


def test_the_new_format():
    line = '<165>1 2026-12-30T13:14:01.5+05:00 web01 app 77 ID47 [a@1 k="v"] hello'
    assert parse(line) == {
        "@timestamp": "2026-12-30T08:14:01.500000Z",
        "log.syslog.priority": 165,
        "log.level": "notice",
        "host.name": "web01",
        "process.name": "app",
        "process.pid": "77",
        "log.syslog.msgid": "ID47",
        "labels.structured_data": '[a@1 k="v"]',
        "message": "hello",
    }


def test_the_new_format_with_nothing_known():
    assert parse("<14>1 - - - - - -") == {
        "@timestamp": NOON_TEXT,
        "log.syslog.priority": 14,
        "log.level": "informational",
        "message": "",
    }


@pytest.mark.parametrize(
    "data",
    [
        '[a k="]"]',
        '[a k="\\""]',
        '[a k="\\\\"][b]',
        '[a k="\\]" l="x y"]',
        "[a]",
        '[a k="one\ntwo"]',
    ],
)
def test_structured_data_with_hostile_values(data):
    fields = parse(f"<14>1 - - - - - {data} the message")
    assert (fields["labels.structured_data"], fields["message"]) == (data, "the message")


@pytest.mark.parametrize("data", ['[a k="]', "[a", '[a k="v" the message', "x"])
def test_broken_structured_data_stays_in_the_message(data):
    fields = parse(f"<14>1 - web01 app 1 - {data}")
    assert fields["message"] == f"1 - web01 app 1 - {data}"
    assert "host.name" not in fields


def test_the_byte_order_mark_is_not_a_part_of_the_message():
    assert parse("<14>1 - - - - - - \ufeffcafé")["message"] == "café"


@pytest.mark.parametrize(
    ("line", "host", "program", "pid", "message"),
    [
        ("web01 sshd[12]: hello", "web01", "sshd", "12", "hello"),
        ("web01 kernel: [ 12.3] usb 1-1", "web01", "kernel", None, "[ 12.3] usb 1-1"),
        ("web01 postfix/smtpd[7]: x: y", "web01", "postfix/smtpd", "7", "x: y"),
        ("web01 sudo:    bob : TTY=pts/0", "web01", "sudo", None, "   bob : TTY=pts/0"),
        (
            "web01 last message repeated 2 times",
            "web01",
            None,
            None,
            "last message repeated 2 times",
        ),
        ("2001:db8::1 app: hello", "2001:db8::1", "app", None, "hello"),
        ("::1 app: hello", "::1", "app", None, "hello"),
        ("su: hello", None, "su", None, "hello"),
        ("su[12]: a b: c", None, "su", "12", "a b: c"),
        ("web01 app:", "web01", "app", None, ""),
        ("web01 http://example.com", "web01", None, None, "http://example.com"),
        ("-- MARK --", None, None, None, "-- MARK --"),
    ],
)
def test_who_wrote_it(line, host, program, pid, message):
    fields = parse(f"Dec 30 08:14:01 {line}")
    assert fields.get("host.name") == host
    assert fields.get("process.name") == program
    assert fields.get("process.pid") == pid
    assert fields["message"] == message


@pytest.mark.parametrize("pid", ["abc", "99999999999", "-5", "٣"])
def test_a_false_pid_does_not_hide_the_event(pid):
    # Every user can write such a line: logger --id=99999999999
    for line in (f"Dec 30 08:14:01 web01 app[{pid}]: x", f"<14>1 - web01 app {pid} - - x"):
        fields = parse(line)
        assert "process.pid" not in fields
        assert fields["log.syslog.procid"] == pid
        assert fields["message"] == "x"


@pytest.mark.parametrize(
    ("priority", "level"),
    [("0", "emergency"), ("13", "notice"), ("191", "debug"), ("011", "error")],
)
def test_the_priority(priority, level):
    fields = parse(f"<{priority}>hello")
    assert fields["log.syslog.priority"] == int(priority)
    assert fields["log.level"] == level
    assert fields["message"] == "hello"


@pytest.mark.parametrize("line", ["<192>x", "<999>x", "<>x", "<1234>x", "<-1>x", "<1x", "<٣>x"])
def test_a_false_priority_is_text(line):
    assert parse(line) == {"@timestamp": NOON_TEXT, "message": line}


@pytest.mark.parametrize(
    "line",
    [
        "hello world",
        "Feb 30 08:14:01 web01 app: x",
        "Xyz 30 08:14:01 web01 app: x",
        "Dec 30 25:14:01 web01 app: x",
        "Dec 30 08:14:1: web01 app: x",
        "2026-13-01T00:00:00Z web01 app: x",
        "2026-12-30T08:14:01 web01 app: x",
        "0001-01-01T00:00:00+14:00 web01 app: x",
        "1 2026-13-01T00:00:00Z web01 app - - - x",
        "",
    ],
)
def test_what_does_not_fit_is_still_an_event(line):
    assert parse(line) == {"@timestamp": NOON_TEXT, "message": line}


@pytest.mark.parametrize(
    ("now", "text", "expected"),
    [
        ("2026-12-30T12:00:00Z", "Jan  5 08:00:00", "2026-01-05T08:00:00"),
        # The old year has just ended.
        ("2027-01-01T00:00:05Z", "Dec 31 23:59:58", "2026-12-31T23:59:58"),
        # The clock of the sender is some seconds ahead.
        ("2026-12-31T23:59:58Z", "Jan  1 00:00:03", "2027-01-01T00:00:03"),
        ("2027-02-10T00:00:00Z", "Feb 12 00:00:00", "2026-02-12T00:00:00"),
        ("2028-03-01T00:00:00Z", "Feb 29 10:00:00", "2028-02-29T10:00:00"),
        ("2029-02-01T00:00:00Z", "Feb 29 10:00:00", "2028-02-29T10:00:00"),
    ],
)
def test_the_year_that_is_missing(now, text, expected):
    fields = parse(f"{text} web01 app: x", now=datetime.fromisoformat(now))
    assert fields["@timestamp"] == expected + ".000000Z"


def test_the_zone_that_is_missing():
    line = "Dec 30 08:14:01 web01 app: x"
    assert parse(line, zone=ZoneInfo("Asia/Karachi"))["@timestamp"][11:16] == "03:14"
    # Summer time belongs to the day of the event, and not to today.
    line = "Jul  1 08:14:01 web01 app: x"
    assert parse(line, zone=ZoneInfo("Europe/Berlin"))["@timestamp"][11:16] == "06:14"


def test_without_a_zone_it_is_the_one_of_this_computer(monkeypatch):
    import time

    monkeypatch.setenv("TZ", "Asia/Karachi")
    time.tzset()
    try:
        assert parse("Dec 30 08:14:01 web01 app: x", zone=None)["@timestamp"][11:16] == "03:14"
    finally:
        monkeypatch.undo()
        time.tzset()


@pytest.mark.parametrize("end", [b"\n", b"\r\n", b"\0", b"\r"])
def test_the_end_of_the_line_is_not_a_part_of_it(end):
    assert parse(b"hello" + end)["message"] == "hello"


def test_a_text_that_was_cut_can_be_seen():
    # With strip(), only "hidden" would be left, and nobody would know that there was more.
    line = b"hidden" + b"\0" * (LONGEST_TEXT + 10)
    assert parse_event(parse_syslog(line, NOON, UTC), NOON)["minisiem.cut"] == ["message"]


def test_a_line_break_in_the_message_stays_there():
    line = "<38>Dec 30 08:14:01 web01 app: one\n<38>Dec 30 08:14:01 web01 sshd: two"
    assert parse(line)["message"] == "one\n<38>Dec 30 08:14:01 web01 sshd: two"


def test_random_damage_never_loses_a_message():
    random = Random(9)  # noqa: S311
    good = [
        b"<38>Dec 30 08:14:01 web01 sshd[4120]: Failed password",
        b'<165>1 2026-12-30T08:14:01.5+05:00 web01 app 77 ID47 [a@1 k="v\\"" l=""][b] hello',
        b"2026-12-30T08:14:01.123456+00:00 web01 CRON[12]: (root) CMD (x)",
    ]
    for _ in range(20_000):
        line = bytearray(random.choice(good))
        for _ in range(random.randint(1, 6)):
            place = random.randrange(len(line))
            line[place : place + random.randint(0, 3)] = random.choice(
                [b"", b"<", b"[", b'"', b"\\", b" ", b":", b"\0", b"\xff", b"9", b"\n", b"]", b"-"]
            )
            line = line or bytearray(b"x")
        assert "message" in parse(bytes(line))


@pytest.mark.parametrize(
    "line",
    [
        "<14>1 - - - - - " + "[a]" * 300_000,
        "<14>1 - - - - - [" + '"\\"' * 300_000,
        "<14>1 - - - - - " + '[a k="' * 150_000,
        "Dec 30 08:14:01 " + "a:" * 500_000,
        "Dec 30 08:14:01 " + "a[" * 500_000,
        "Dec 30 08:14:01 a" + "[1" * 500_000,
        "2026-12-30T" + "x" * 1_000_000,
        "<14>1 " + "a" * 1_000_000,
    ],
)
def test_a_hostile_line_is_not_slow(line):
    start = datetime.now(UTC)
    parse_syslog(line.encode(), NOON, UTC)
    assert (datetime.now(UTC) - start).total_seconds() < 2
