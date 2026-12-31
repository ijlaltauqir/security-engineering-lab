"""Read events from a file with one JSON object in each line."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO

from minisiem.schema import Event, SchemaError, parse_event

# A command line on Linux can have 2 MB, and in JSON one character can need six ("\u001b").
LONGEST_LINE = 16 * 1024 * 1024
# Remember only the first ones, because all lines of a large file can be bad.
MOST_PROBLEMS = 10


@dataclass
class Summary:
    bad: int = 0
    problems: list[tuple[int, str]] = field(default_factory=list)  # number of the line, and why

    def add(self, number: int, reason: str) -> None:
        self.bad += 1
        if len(self.problems) < MOST_PROBLEMS:
            self.problems.append((number, reason))


def read_events(file: BinaryIO, summary: Summary, clock: Callable[[], datetime]) -> Iterator[Event]:
    """Give all events, and write into the summary which lines are no events."""
    for number, line in enumerate(_lines(file), start=1):
        # Not only isspace(). A line can begin with 16 MB of spaces, and then have an event in it.
        if line.isspace() and not _is_too_long(line):
            continue
        try:
            yield parse_line(line, clock())
        except SchemaError as error:
            summary.add(number, str(error))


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
