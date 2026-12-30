"""Turn a syslog message into the fields of an event.

There is an old format (RFC 3164) and a new one (RFC 5424):

    <38>Dec 30 08:14:01 web01 sshd[4120]: Failed password for root
    <38>1 2026-12-30T08:14:01.5Z web01 sshd 4120 - - Failed password for root

The lines of a log file look like the old one without "<38>". On new systems, they have the time
of the new one.

A message that fits neither format is not an error. It is stored as one text, with the time of
its arrival. Many devices write their own kind of syslog, and nobody would miss their events.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, tzinfo

from minisiem.schema import SchemaError, format_time, time

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# The number in front is 8 * facility + severity. These are the names of the severity.
LEVELS = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")
HIGHEST_PRIORITY = 191

PRIORITY = re.compile(r"<([0-9]{1,3})>")
NEW_FORMAT = re.compile(
    r"1 (?P<time>\S+) (?P<host>\S+) (?P<program>\S+) (?P<pid>\S+) (?P<id>\S+) "
    # [name key="value"], and in the value, \" and \] are only text. "*+" never goes back to try
    # another way, so a hostile message cannot make this slow.
    r'(?P<data>-|(?:\[(?:[^\]"]|"(?:[^"\\]|\\.)*+")*+\])++)'
    r"(?: \ufeff?(?P<message>.*))?",
    re.DOTALL,
)
OLD_FORMAT = re.compile(
    r"(?P<time>[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8}|[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+) "
    # "su: hello" has no host. The ":" at the end says that "su" is a program.
    r"(?:(?P<host>[\w:](?:[\w.:-]*[\w.-])?) )?"
    r"(?:(?P<program>[^\s:\[]+)(?:\[(?P<pid>[^\s\]]*)\])?:(?: |$))?"
    r"(?P<message>.*)",
    re.DOTALL,
)
# Nine digits always fit into process.pid. Another text here is no reason to lose the event.
PID = re.compile(r"[0-9]{1,9}")


def parse_syslog(line: bytes, now: datetime, zone: tzinfo | None) -> dict[str, object]:
    """Return the fields for parse_event(). The zone is for times without one.

    None is the zone of this computer.
    """
    rest = line.decode("utf-8", "replace")
    # Each of them only once. strip() would also remove a million of them, and then nobody would
    # see that the end of a long line was cut off.
    for end in ("\n", "\r", "\0"):
        rest = rest.removesuffix(end)

    fields: dict[str, object] = {"@timestamp": format_time(now)}
    found = PRIORITY.match(rest)
    if found and int(found[1]) <= HIGHEST_PRIORITY:
        fields["log.syslog.priority"] = int(found[1])
        fields["log.level"] = LEVELS[int(found[1]) % 8]
        rest = rest[found.end() :]

    parts = NEW_FORMAT.fullmatch(rest) or OLD_FORMAT.fullmatch(rest)
    if not parts:
        return fields | {"message": rest}
    if parts["time"] != "-":
        try:
            fields["@timestamp"] = _read_time(parts["time"], now, zone)
        except SchemaError:
            return fields | {"message": rest}
    fields |= _named(parts.groupdict())
    return fields


def _named(parts: dict[str, str | None]) -> dict[str, object]:
    pid = parts["pid"] or ""
    fields = {
        "host.name": parts["host"],
        "process.name": parts["program"],
        "process.pid" if PID.fullmatch(pid) else "log.syslog.procid": pid,
        "log.syslog.msgid": parts.get("id"),
        "labels.structured_data": parts.get("data"),
    }
    # In the new format, "-" means that the sender does not know it.
    known = {name: value for name, value in fields.items() if value and value != "-"}
    return known | {"message": parts["message"] or ""}


def _read_time(text: str, now: datetime, zone: tzinfo | None) -> str:
    if " " not in text:
        return time(text)
    # Not strptime("%b"), because that one wants the months in the language of this computer.
    month, day, clock = text.split()
    # The old format has no year. Take the newest one that is not in the future. One day more is
    # allowed, for a wrong clock and for another time zone.
    latest = (now + timedelta(days=1)).astimezone(zone).replace(tzinfo=None)
    for year in (latest.year, latest.year - 1):
        try:
            moment = datetime.fromisoformat(
                f"{year}-{MONTHS.index(month) + 1:02}-{int(day):02}T{clock}"
            )
        except ValueError:
            continue  # 29 February is not in every year
        if moment <= latest:
            # Without a zone, astimezone() takes the one of this computer.
            return format_time(moment.replace(tzinfo=zone).astimezone(UTC))
    raise SchemaError("no such day in the last year")
