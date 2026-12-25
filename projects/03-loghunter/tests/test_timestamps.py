import time as system_time
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from loghunter.timestamps import LogClock, from_iso, from_journal

UTC_ZONE = ZoneInfo("UTC")


def ending(text, zone=UTC_ZONE):
    return LogClock.ending(date.fromisoformat(text), zone)


def resolve(clock, stamp):
    """Take the year out of a UTC time, as syslog does, and let the clock find it again."""
    month, day, rest = stamp.strftime("%b %d %H:%M:%S").split()
    return clock.resolve(month, day, rest)


def test_december_and_january_get_different_years():
    clock = ending("2026-01-02")
    assert clock.resolve("Dec", "31", "23:59:59") == datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert clock.resolve("Jan", " 1", "00:00:00") == datetime(2026, 1, 1, tzinfo=UTC)


def test_a_false_december_line_does_not_move_the_lines_after_it():
    clock = ending("2026-03-10")
    years = [
        clock.resolve(month, "05", "12:00:00").year for month in ("Feb", "Mar", "Dec", "Feb", "Mar")
    ]
    assert years == [2026, 2026, 2025, 2026, 2026]


def test_the_last_day_belongs_to_the_log_and_the_next_day_does_not():
    clock = ending("2026-06-15")
    assert clock.resolve("Jun", "15", "23:59:59").year == 2026
    assert clock.resolve("Jun", "16", "00:00:00").year == 2025


@pytest.mark.parametrize("days", [0, 30, 300])
def test_without_an_end_the_log_ends_now(days):
    stamp = datetime.now(UTC).replace(microsecond=0) - timedelta(days=days)
    assert resolve(LogClock.ending(zone=UTC_ZONE), stamp) == stamp


def test_a_server_clock_that_is_some_hours_ahead_does_not_lose_a_year():
    ahead = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=14)
    assert resolve(LogClock.ending(zone=UTC_ZONE), ahead) == ahead


def test_29_february_gets_the_leap_year():
    assert ending("2028-03-01").resolve("Feb", "29", "10:00:00").year == 2028
    assert ending("2029-01-15").resolve("Feb", "29", "10:00:00").year == 2028


@pytest.mark.parametrize(
    ("month", "day", "clock"),
    [
        ("Feb", "29", "10:00:00"),  # neither 2026 nor 2027 is a leap year
        ("Feb", "30", "10:00:00"),
        ("Jan", " 0", "10:00:00"),
        ("Jan", " 1", "24:00:00"),
        ("Jan", " 1", "10:60:00"),
        ("Mai", " 1", "10:00:00"),
    ],
)
def test_impossible_dates_are_refused(month, day, clock):
    with pytest.raises(ValueError, match="no such date"):
        ending("2027-05-05").resolve(month, day, clock)


def test_the_zone_of_the_log_is_used():
    stamp = ending("2026-01-01", ZoneInfo("Asia/Karachi")).resolve("Jan", " 1", "00:30:00")
    assert stamp == datetime(2025, 12, 31, 19, 30, tzinfo=UTC)


def test_without_a_zone_the_rules_of_this_computer_apply_also_in_summer(monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Berlin")
    system_time.tzset()
    try:
        clock = ending("2026-12-31", zone=None)
        assert clock.resolve("Jan", "15", "12:00:00").hour == 11
        assert clock.resolve("Jul", "15", "12:00:00").hour == 10
    finally:
        monkeypatch.undo()
        system_time.tzset()


@pytest.mark.parametrize(
    "text", ["2026-01-01T00:30:00+05:00", "2026-01-01T00:30:00+0500", "2025-12-31T19:30:00Z"]
)
def test_iso_times_are_converted_to_utc(text):
    stamp = from_iso(text)
    assert stamp == datetime(2025, 12, 31, 19, 30, tzinfo=UTC)
    assert stamp.utcoffset() == timedelta(0)


def test_journal_times_keep_every_microsecond():
    assert from_journal("1767607200123457") == datetime(2026, 1, 5, 10, 0, 0, 123457, tzinfo=UTC)
    # A time far in the future. As a float, this number would lose its last digits.
    assert from_journal("99999999999123457").microsecond == 123457
