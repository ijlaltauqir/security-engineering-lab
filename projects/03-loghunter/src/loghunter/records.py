"""Find the lines of sshd in a log and split them into time, host, process and message.

Knows three formats: classic syslog, syslog with ISO times, and journald JSON.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime

from loghunter.timestamps import LogClock, from_iso, from_journal

# Since OpenSSH 9.8 the login is handled by separate programs.
SSHD_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}


class BadLine(Exception):
    """A line that is damaged or not trusted.

    The text says why. It never quotes the line, because it is printed to a terminal.
    """


@dataclass(frozen=True)
class Record:
    time: datetime
    host: str
    pid: int | None
    message: str
    # The user who really wrote the line. Only journald knows this, so None for syslog.
    writer_uid: int | None = None


# re.ASCII everywhere: otherwise \d also accepts digits of other alphabets.
_SYSLOG = re.compile(
    r"(?:(?P<month>[A-Z][a-z]{2}) (?P<day>[ \d]\d) (?P<clock>\d\d:\d\d:\d\d)(?:\.\d{1,9})?"
    r"|(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)))"
    r" (?P<host>\S+) (?P<rest>.*)",
    re.ASCII,
)
_TAG = re.compile(r"(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d{1,10})\])?: ?(?P<message>.*)", re.ASCII)
# Not from a program: journalctl writes "-- Boot 0123... --" between the lines.
_JOURNALCTL_NOTE = re.compile(r"-- .* --")


def parse_record(line: str, clock: LogClock) -> Record | None:
    """Return the parts of a line, or None if it is not from sshd."""
    if not line.strip() or _JOURNALCTL_NOTE.fullmatch(line):
        return None
    try:
        return _parse_journal(line) if line.startswith("{") else _parse_syslog(line, clock)
    except (ValueError, OverflowError, RecursionError) as error:
        # Hostile input can also do this: ten thousand "[" make the JSON parser give up.
        raise BadLine("the time or the JSON is not valid") from error


def _parse_syslog(line: str, clock: LogClock) -> Record | None:
    match = _SYSLOG.fullmatch(line)
    if not match:
        raise BadLine("not a syslog or journald line")
    if match["iso"]:
        time = from_iso(match["iso"])
    else:
        time = clock.resolve(match["month"], match["day"], match["clock"])

    tag = _TAG.fullmatch(match["rest"])
    if not tag:
        if match["rest"].startswith("sshd"):
            raise BadLine("damaged line from sshd")
        return None  # such as "last message repeated 2 times" from an old syslog
    if tag["program"] not in SSHD_PROGRAMS:
        return None
    pid = int(tag["pid"]) if tag["pid"] else None
    return Record(time, match["host"], pid, tag["message"])


def _parse_journal(line: str) -> Record | None:
    fields = json.loads(line)
    # Names with "_" are written by journald itself. The sender cannot choose them.
    time = from_journal(_text(fields, "__REALTIME_TIMESTAMP"))
    program = fields.get("SYSLOG_IDENTIFIER")
    if not isinstance(program, str) or program not in SSHD_PROGRAMS:
        return None
    return Record(
        time=time,
        host=_text(fields, "_HOSTNAME"),
        pid=int(_text(fields, "_PID")),
        message=_text(fields, "MESSAGE"),
        writer_uid=int(_text(fields, "_UID")),
    )


def _text(fields: dict[str, object], name: str) -> str:
    value = fields.get(name)
    if isinstance(value, list):
        # journald writes text with control characters as a list of byte values.
        # bytes() raises an error if the list holds anything else.
        try:
            return bytes(value).decode("utf-8", errors="backslashreplace")
        except TypeError:
            pass
    if not isinstance(value, str):
        raise BadLine(f"journald field {name} is missing or has a wrong type")
    return value
