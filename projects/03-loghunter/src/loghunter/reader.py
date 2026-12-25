"""Read a whole log and count every line, so that nothing disappears unseen."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from loghunter.records import BadLine, parse_record
from loghunter.sshd import Event, parse_event
from loghunter.timestamps import LogClock

MAX_LINE = 64 * 1024
MAX_PROBLEMS_KEPT = 20


@dataclass
class Summary:
    """What happened to each line. Complete only after the last event was read."""

    events: int = 0
    other_sshd: int = 0  # from sshd, but not a login result
    other: int = 0  # from other programs
    bad: int = 0
    # Only the first ones, because a hostile log could hold millions.
    problems: list[tuple[int, str]] = field(default_factory=list)

    @property
    def lines(self) -> int:
        return self.events + self.other_sshd + self.other + self.bad

    @property
    def complete(self) -> bool:
        """False if an attack could be in a part that was not understood.

        A log without any line from sshd is most likely the wrong file.
        """
        return not self.bad and self.events + self.other_sshd > 0


def read_events(stream: BinaryIO, clock: LogClock, summary: Summary) -> Iterator[Event]:
    """Yield the events one by one, so the size of the log does not matter."""
    for number, line in enumerate(_lines(stream), start=1):
        try:
            if line is None:
                raise BadLine(f"longer than {MAX_LINE} bytes")
            record = parse_record(line, clock)
            if record is None:
                summary.other += 1
                continue
            event = parse_event(number, record)
        except BadLine as error:
            summary.bad += 1
            if len(summary.problems) < MAX_PROBLEMS_KEPT:
                summary.problems.append((number, str(error)))
            continue
        if event is None:
            summary.other_sshd += 1
        else:
            summary.events += 1
            yield event


def _lines(stream: BinaryIO) -> Iterator[str | None]:
    """Yield each line as text, or None for a line that is too long.

    Reads bytes, because in text mode other characters than a newline can end a line too.
    """
    while chunk := stream.readline(MAX_LINE + 1):
        if len(chunk) <= MAX_LINE or chunk.endswith(b"\n"):
            # Bytes that are not UTF-8 become \xNN. One bad byte must not stop the program.
            yield chunk.rstrip(b"\r\n").decode("utf-8", errors="backslashreplace")
            continue
        while chunk and not chunk.endswith(b"\n"):  # skip the rest in small pieces
            chunk = stream.readline(MAX_LINE)
        yield None
