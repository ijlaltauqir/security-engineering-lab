import json
from datetime import UTC, date, datetime
from zoneinfo import ZoneInfo

import pytest

from loghunter.records import BadLine, Record, parse_record
from loghunter.timestamps import LogClock

CLOCK = LogClock.ending(date(2026, 1, 31), ZoneInfo("UTC"))
TIME = datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)
MESSAGE = "Failed password for root from 192.0.2.10 port 4242 ssh2"

JOURNAL = {
    "__REALTIME_TIMESTAMP": "1767607200000000",
    "_HOSTNAME": "web1",
    "SYSLOG_IDENTIFIER": "sshd",
    "SYSLOG_PID": "999",
    "_PID": "77",
    "_UID": "0",
    "MESSAGE": MESSAGE,
}


def parse(line):
    return parse_record(line, CLOCK)


def journal(**changes):
    fields = {**JOURNAL, **changes}
    return json.dumps({name: value for name, value in fields.items() if value != "absent"})


@pytest.mark.parametrize(
    "start",
    [
        "Jan  5 10:00:00 web1 sshd[77]:",
        "Jan 05 10:00:00 web1 sshd[77]:",
        "Jan  5 10:00:00.000000 web1 sshd[77]:",  # journalctl -o short-precise
        "2026-01-05T10:00:00.000000+00:00 web1 sshd[77]:",
        "2026-01-05T15:00:00+0500 web1 sshd[77]:",
        "2026-01-05T10:00:00Z web1 sshd-session[77]:",  # OpenSSH 9.8 and newer
        "2026-01-05T10:00:00Z web1 sshd-auth[77]:",
    ],
)
def test_every_syslog_format_gives_the_same_record(start):
    assert parse(f"{start} {MESSAGE}") == Record(TIME, "web1", 77, MESSAGE)


def test_a_line_without_a_process_id():
    assert parse(f"Jan  5 10:00:00 web1 sshd: {MESSAGE}").pid is None


def test_journal_record_uses_the_process_id_that_the_sender_cannot_choose():
    assert parse(journal()) == Record(TIME, "web1", 77, MESSAGE, writer_uid=0)


def test_journal_message_as_a_list_of_bytes():
    # journald does this when the text has control characters in it.
    assert parse(journal(MESSAGE=[104, 105, 27, 255])).message == "hi\x1b\\xff"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "-- Boot 0123456789abcdef0123456789abcdef --",
        "Jan  5 10:00:00 web1 CRON[5]: (root) CMD (run-parts /etc/cron.hourly)",
        "Jan  5 10:00:00 web1 sudo:    alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls",
        "Jan  5 10:00:00 web1 gdm-password]: gkr-pam: unlocked login keyring",
        "Jan  5 10:00:00 web1 last message repeated 2 times",
        "Jan  5 10:00:00 web1 sshd-keygen[5]: done",
        # The name of the program counts, not a word in the message.
        f"Jan  5 10:00:00 web1 myapp[5]: sshd[77]: {MESSAGE}",
        f"Jan  5 10:00:00 web1 some words sshd[77]: {MESSAGE}",
        journal(SYSLOG_IDENTIFIER="kernel", _PID="absent", _UID="absent"),
        journal(SYSLOG_IDENTIFIER="absent"),
        journal(SYSLOG_IDENTIFIER=["sshd", "sshd"]),
    ],
)
def test_lines_that_are_not_from_sshd(line):
    assert parse(line) is None


@pytest.mark.parametrize(
    "line",
    [
        "hello",
        f"sshd[77]: {MESSAGE}",
        f"Jan 5 10:00:00 web1 sshd[77]: {MESSAGE}",  # one space is missing
        f"Feb 30 10:00:00 web1 sshd[77]: {MESSAGE}",
        f"2026-01-05T10:00:00 web1 sshd[77]: {MESSAGE}",  # no zone, so the time is a guess
        f"2026-01-05T10:00:00+99:00 web1 sshd[77]: {MESSAGE}",
        f"0001-01-01T00:00:00+14:00 web1 sshd[77]: {MESSAGE}",  # before year 1 in UTC
        f"Jan  \u0665 10:00:00 web1 sshd[77]: {MESSAGE}",  # an Arabic digit
        f"\0\0\0\0Jan  5 10:00:00 web1 sshd[77]: {MESSAGE}",  # as after a power cut
        "Jan  5 10:00:00 web1 sshd[7",
        "Jan  5 10:00:00 web1 sshd",
    ],
)
def test_damaged_syslog_lines_are_bad(line):
    with pytest.raises(BadLine):
        parse(line)


@pytest.mark.parametrize(
    "line",
    [
        "{",
        "{}",
        '{"a":' * 10_000,  # nested so deep that the JSON parser gives up
        '{"__REALTIME_TIMESTAMP": ' + "9" * 5_000 + "}",
        journal(__REALTIME_TIMESTAMP="absent"),
        journal(__REALTIME_TIMESTAMP=1767607200000000),
        journal(__REALTIME_TIMESTAMP="9" * 30),
        journal(__REALTIME_TIMESTAMP="now"),
        journal(_HOSTNAME=None),
        journal(_PID="absent"),
        journal(_UID="absent"),  # without it nobody can say who wrote the line
        journal(_UID=""),
        journal(MESSAGE=None),  # journalctl does this when a message is too long
        journal(MESSAGE=[300]),
        journal(MESSAGE=["a"]),
        journal(MESSAGE={"a": 1}),
    ],
)
def test_damaged_journal_lines_are_bad(line):
    with pytest.raises(BadLine):
        parse(line)
