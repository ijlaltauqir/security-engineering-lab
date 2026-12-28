"""The event log: one line of JSON for each thing that happened.

An attacker chooses how much is written here. So the file has a maximum size, and old lines
are never deleted to make room. If they were, a flood could wash away the real attack.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path

# Kept free for the last line. A log that is full can still say so.
RESERVED = 1024


class LogFailed(Exception):
    """An event could not be written. Without a log, a honeypot is only an open port."""


class EventLog:
    def __init__(self, path: Path, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        # Without a buffer, because lines in a buffer are lost when somebody kills the program.
        self._file = open(path, "ab", buffering=0, opener=_only_for_me)  # noqa: SIM115
        if os.fstat(self._file.fileno()).st_size and not _ends_with_newline(path):
            # The last run was killed in the middle of a line. The next event needs its own.
            self._file.write(b"\n")

    def write(self, event: str, **fields: object) -> None:
        now = datetime.now(UTC).isoformat(timespec="milliseconds")
        # JSON escapes newlines, terminal codes and everything that is not ASCII. So an
        # attacker cannot add a false line, or send a command to the terminal of the reader.
        line = json.dumps({"time": now, "event": event, **fields}).encode() + b"\n"
        room = self._max_bytes if event == "stopped" else self._max_bytes - RESERVED
        try:
            # Asked again for each line, because other programs can change the file too.
            file = os.fstat(self._file.fileno())
            if file.st_nlink == 0:
                raise LogFailed("somebody deleted the log")
            if file.st_size + len(line) > room:
                raise LogFailed("the log is full")
            written = self._file.write(line)
        except OSError as error:
            raise LogFailed(f"cannot write the log: {error.strerror}") from error
        if written != len(line):
            raise LogFailed("cannot write the log: the disk is full")

    def close(self) -> None:
        self._file.close()


def _only_for_me(path: str, flags: int) -> int:
    # The log can have real passwords in it, from people who try the wrong server.
    return os.open(path, flags, 0o600)


def _ends_with_newline(path: Path) -> bool:
    with open(path, "rb") as file:
        file.seek(-1, os.SEEK_END)
        return file.read() == b"\n"
