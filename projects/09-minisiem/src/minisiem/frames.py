"""Cut a stream of bytes into lines.

A stream does not know lines. One read can bring half of a line, or a thousand of them. So the
bytes go into a cutter with feed(), and the complete lines come out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

# Each open connection can hold so much memory.
LONGEST = 1024 * 1024

COUNT = re.compile(rb"([1-9][0-9]{0,6}) ")
FIRST_COUNT = re.compile(rb"[1-9][0-9]{0,6} <")
MAYBE_A_COUNT = re.compile(rb"[1-9][0-9]{0,6} ?|")

# A line, and how many bytes it had in the stream.
Line = tuple[bytes, int]


class BadCount(Exception):
    """Nobody knows where the next message begins."""


class Lines:
    """A line ends with a line break.

    If a line is too long, only its beginning is kept. The result then has LONGEST + 1 bytes, so
    everybody can see it.
    """

    def __init__(self) -> None:
        self._kept = bytearray()
        self._size = 0

    def feed(self, data: bytes) -> Iterator[Line]:
        *complete, rest = data.split(b"\n")
        for part in complete:
            self._add(part)
            self._size += 1  # the line break
            yield self.finish()
        self._add(rest)

    def finish(self) -> Line:
        """Return what is there, also without an end. Then begin a new line."""
        line = bytes(self._kept), self._size
        self._kept.clear()
        self._size = 0
        return line

    def _add(self, part: bytes) -> None:
        self._kept += part[: LONGEST + 1 - len(self._kept)]
        self._size += len(part)


class SyslogStream(Lines):
    """Syslog over TCP has two ways to say where a message ends (RFC 6587).

    With a line break, or with the length in front of it: "83 <38>1 2026-...". The second one is
    safer. If a program writes a text from an attacker with a line break in it, the first way
    makes two messages of it, and he can write the second one as he likes.

    The first message decides for the whole connection. If every message could decide, a line
    break and a number would be enough to change the way in the middle.
    """

    def __init__(self) -> None:
        super().__init__()
        self._data = bytearray()  # not looked at yet
        self._counted: bool | None = None  # None: too few bytes to know it
        self._missing = 0  # bytes of the message that are still to come

    def feed(self, data: bytes) -> Iterator[Line]:
        if self._counted is None:
            self._data += data
            if FIRST_COUNT.match(self._data):
                self._counted = True
            elif MAYBE_A_COUNT.fullmatch(self._data):
                return
            else:
                self._counted = False
            data = bytes(self._data)
            self._data.clear()
        yield from self._feed_counted(data) if self._counted else super().feed(data)

    def finish(self) -> Line:
        if self._counted is None:
            self._add(bytes(self._data))
        return super().finish()

    def _feed_counted(self, data: bytes) -> Iterator[Line]:
        self._data += data
        while self._data:
            if not self._missing:
                count = COUNT.match(self._data)
                if not count:
                    if MAYBE_A_COUNT.fullmatch(self._data):
                        return
                    raise BadCount("a message without its length in front")
                self._missing = int(count[1])
                del self._data[: count.end()]
            part = bytes(self._data[: self._missing])
            del self._data[: self._missing]
            self._add(part)
            self._missing -= len(part)
            if not self._missing:
                yield super().finish()
