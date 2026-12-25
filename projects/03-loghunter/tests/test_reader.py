import io
import random
import re
from collections import Counter
from datetime import date
from ipaddress import ip_address, ip_network
from itertools import islice
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from loghunter.reader import MAX_LINE, MAX_PROBLEMS_KEPT, Summary, read_events
from loghunter.timestamps import LogClock

FIXTURES = Path(__file__).parent / "fixtures"
FORMATS = ["auth.log", "auth-iso.log", "journal.jsonl"]
# The server is in Karachi, and its log goes over New Year.
CLOCK = LogClock.ending(date(2026, 1, 1), ZoneInfo("Asia/Karachi"))
FAILED = b"Jan  1 00:00:02 web1 sshd[7]: Failed password for root from 192.0.2.10 port 4 ssh2\n"


def read(data):
    summary = Summary()
    return list(read_events(io.BytesIO(data), CLOCK, summary)), summary


@pytest.mark.parametrize("name", FORMATS)
def test_all_formats_tell_the_same_story(name):
    events, summary = read((FIXTURES / name).read_bytes())
    attempts = Counter()
    for event in events:
        attempts[event.kind.value, event.user, str(event.address)] += event.count
    assert attempts == {
        ("accepted", "alice", "198.51.100.20"): 1,
        ("invalid_user", "admin", "203.0.113.7"): 1,
        ("failed", "admin", "203.0.113.7"): 1,
        ("failed", "root", "203.0.113.7"): 3,
        ("accepted", "root", "203.0.113.7"): 1,
    }
    assert summary.complete


@pytest.mark.parametrize("name", FORMATS)
def test_the_year_changes_at_midnight_on_the_server(name):
    events, _ = read((FIXTURES / name).read_bytes())
    times = [event.time for event in events]
    assert times == sorted(times)
    assert times[0].isoformat() == "2025-12-31T18:58:10+00:00"
    assert times[-1].isoformat() == "2025-12-31T19:01:15+00:00"


def test_every_line_is_counted_and_events_know_their_line():
    events, summary = read((FIXTURES / "auth.log").read_bytes())
    assert [event.line for event in events] == [2, 4, 6, 8, 9, 12]
    assert (summary.events, summary.other_sshd, summary.other, summary.bad) == (6, 4, 2, 0)
    assert summary.lines == 12


def test_fixtures_use_only_example_addresses():
    networks = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    allowed = [ip_network(network) for network in networks]
    for path in FIXTURES.iterdir():
        found = re.findall(r"\d+\.\d+\.\d+\.\d+|[\da-f:]+::[\da-f:]+", path.read_text())
        assert found
        assert all(any(ip_address(text) in network for network in allowed) for text in found)


def test_a_bad_line_is_reported_and_the_rest_is_still_read():
    events, summary = read(b"garbage\n" + FAILED + b"\xff\xfe\n" + FAILED)
    assert [event.line for event in events] == [2, 4]
    assert [number for number, _ in summary.problems] == [1, 3]
    assert not summary.complete


@pytest.mark.parametrize(
    "data", [b"", b"\n", b"Jan  1 00:00:02 web1 CRON[7]: hello\n", b"-- No entries --\n"]
)
def test_a_log_without_sshd_is_never_complete(data):
    # It is most likely the wrong file, and "no attack found" would then be a lie.
    events, summary = read(data)
    assert events == []
    assert not summary.complete


def test_a_line_that_is_too_long_is_skipped_as_one_line():
    events, summary = read(b"A" * (MAX_LINE * 3) + b"\n" + FAILED)
    assert summary.problems == [(1, f"longer than {MAX_LINE} bytes")]
    assert [event.line for event in events] == [2]


def test_the_longest_allowed_line_is_read():
    start = b"Jan  1 00:00:02 web1 app: "
    line = start + b"A" * (MAX_LINE - len(start))
    for end in (b"\n", b""):  # the last line of a log may have no newline
        assert read(line + end)[1].bad == 0
        assert read(line + b"A" + end)[1].bad == 1


def test_a_long_line_does_not_fill_the_memory():
    class HugeLine:
        pieces = 50
        largest = 0

        def readline(self, limit):
            self.pieces -= 1
            self.largest = max(self.largest, limit)
            return b"A" * limit if self.pieces >= 0 else b""

    stream, summary = HugeLine(), Summary()
    assert list(read_events(stream, CLOCK, summary)) == []
    assert summary.bad == 1
    assert 0 < stream.largest <= MAX_LINE + 1


def test_events_come_while_the_log_is_still_being_read():
    class Endless:
        def readline(self, limit):
            return FAILED

    assert len(list(islice(read_events(Endless(), CLOCK, Summary()), 3))) == 3


@pytest.mark.parametrize("separator", ["\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\r"])
def test_only_a_newline_ends_a_line(separator):
    # Python's splitlines() would see two lines here, and the second one is made up.
    fake = FAILED.decode().strip()
    data = f"Jan  1 00:00:01 web1 app: x{separator}{fake}\n".encode()
    events, summary = read(data)
    assert events == []
    assert summary.lines == 1


def test_windows_line_ends_and_a_missing_last_newline():
    events, _ = read(FAILED.replace(b"\n", b"\r\n") + FAILED.strip())
    assert len(events) == 2


def test_only_the_first_problems_are_kept_but_all_are_counted():
    _, summary = read(b"garbage\n" * 1000)
    assert summary.bad == 1000
    assert len(summary.problems) == MAX_PROBLEMS_KEPT


def test_damaged_logs_never_crash_the_reader():
    # A fixed seed, so a failure can be repeated.
    source = random.Random(2026)  # noqa: S311 (not for secrets)
    lines = b"".join((FIXTURES / name).read_bytes() for name in FORMATS).splitlines(keepends=True)
    for _ in range(3000):
        line = bytearray(source.choice(lines))
        for _ in range(source.randint(1, 6)):
            position = source.randrange(len(line))
            line[position : position + source.randint(0, 9)] = source.randbytes(
                source.randint(0, 3)
            )
            line = line or bytearray(b"\n")
        data = bytes(line)
        expected = len(data.split(b"\n")) - data.endswith(b"\n")
        assert read(data)[1].lines == expected
