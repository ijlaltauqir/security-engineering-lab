"""Turn every kind of log time into one kind: a datetime in UTC.

All functions raise ValueError or OverflowError for a time that cannot exist.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

# Not strptime("%b"): that one expects month names in the language of this computer.
MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class LogClock:
    """The two things that a classic syslog line leaves out: the year and the time zone."""

    latest: datetime  # no line is newer than this. Local time of the log, without a zone.
    zone: ZoneInfo | None = None  # None means the zone of this computer

    @classmethod
    def ending(cls, day: date | None = None, zone: ZoneInfo | None = None) -> LogClock:
        """For a log that ends on this day, or that ends now."""
        if day is not None:
            return cls(datetime.combine(day, time.max), zone)
        # One day extra, because the server may be in another zone or have a wrong clock.
        # Without it, a line from "one hour in the future" would get the year before.
        now = datetime.now(zone).replace(tzinfo=None)
        return cls(now + timedelta(days=1), zone)

    def resolve(self, month: str, day: str, clock: str) -> datetime:
        """Add the newest year that does not put the line in the future.

        Every line is judged alone. Counting up when December turns into January looks
        simpler, but then one false line would move all lines after it by a year.
        """
        hour, minute, second = (int(part) for part in clock.split(":"))
        for year in (self.latest.year, self.latest.year - 1):
            try:
                stamp = datetime(year, MONTHS.get(month, 0), int(day), hour, minute, second)
            except ValueError:
                continue  # 29 February exists in one of the two years at most
            if stamp <= self.latest:
                # Without a zone, astimezone() uses the rules of this computer for that date,
                # so summer time is right too.
                return stamp.replace(tzinfo=self.zone).astimezone(UTC)
        raise ValueError("no such date in the last year")


def from_iso(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(UTC)


def from_journal(microseconds: str) -> datetime:
    # Integers only, so that nothing is ever rounded.
    return EPOCH + timedelta(microseconds=int(microseconds))
