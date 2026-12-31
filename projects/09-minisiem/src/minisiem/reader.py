"""Read events from lines and from files, in every format that minisiem knows."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from typing import BinaryIO

from minisiem import sshd, tools
from minisiem.schema import Event, SchemaError, parse_event
from minisiem.syslog import parse_syslog

# A command line on Linux can have 2 MB, and in JSON one character can need six ("\u001b").
LONGEST_LINE = 16 * 1024 * 1024
# Remember only the first ones, because all lines of a large file can be bad.
MOST_PROBLEMS = 10
# The formats of a file for "add". A report of netsentry is one object for the whole file, and all
# others have one object in each line.
FILE_FORMATS = ("json", "honeytrap", "netsentry")


@dataclass
class Summary:
    bad: int = 0
    problems: list[tuple[int, str]] = field(default_factory=list)  # number of the line, and why

    def add(self, number: int, reason: str) -> None:
        self.bad += 1
        if len(self.problems) < MOST_PROBLEMS:
            self.problems.append((number, reason))


def read_events(
    file: BinaryIO, summary: Summary, clock: Callable[[], datetime], format: str = "json"
) -> Iterator[Event]:
    """Give all events, and write into the summary which lines are no events."""
    is_report = format == "netsentry"
    lines = iter([file.read(LONGEST_LINE)]) if is_report else _lines(file)
    for number, line in enumerate(lines, start=1):
        # Not only isspace(). A line can begin with 16 MB of spaces, and then have an event in it.
        # And an empty report is no report. Maybe netsentry has crashed.
        if line.isspace() and not _is_too_long(line) and not is_report:
            continue
        try:
            events = understand(line, format, clock())
        except SchemaError as error:
            summary.add(number, str(error))
        else:
            yield from events


def understand(line: bytes, format: str, now: datetime, zone: tzinfo | None = None) -> list[Event]:
    """Return the events of one line. This can be none, or more than one.

    All of them go through parse_event(), also if one of our own tools has written the line.
    """
    if format == "syslog":
        found = sshd.translate(parse_syslog(line, now, zone))
    elif format == "honeytrap":
        found = tools.from_honeytrap(parse_json(line))
    elif format == "netsentry":
        found = tools.from_netsentry(parse_json(line))
    else:
        return [parse_line(line, now)]
    return [parse_event(raw, now) for raw in found]


def _lines(file: BinaryIO) -> Iterator[bytes]:
    while line := file.readline(LONGEST_LINE):
        yield line
        # The rest of a line that is too long. It is read in parts, and not into the memory at once.
        while _is_too_long(line):
            line = file.readline(LONGEST_LINE)


def _is_too_long(line: bytes) -> bool:
    return len(line) == LONGEST_LINE and not line.endswith(b"\n")


def parse_line(line: bytes, now: datetime) -> Event:
    return parse_event(parse_json(line), now)


def parse_json(line: bytes) -> object:
    if _is_too_long(line):
        raise SchemaError(f"a line with more than {LONGEST_LINE:,} bytes")
    try:
        # "replace", because one wrong byte in a user name must not hide the event.
        return json.loads(line.decode("utf-8", "replace"), object_pairs_hook=_no_repeats)
    except (ValueError, RecursionError) as error:
        # Hostile input can also do the second one: ten thousand "[" are enough.
        raise SchemaError("not valid JSON") from error


def _no_repeats(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    # Of {"user.name": "root", "user.name": "bob"}, Python takes the last one. Other programs take
    # the first one. Then two programs see two different users in the same line.
    if len(fields) != len(pairs):
        raise SchemaError("a name is there twice in the same object")
    return fields
