"""Read a log file while another program writes into it, like "tail -F".

Two things are difficult:

- After a restart, we must go on at the same place. So the place is saved together with the
  events, in the same transaction. Then no line is missing, and no line is there twice.
- Log files are rotated: "auth.log" gets the name "auth.log.1", and there is a new "auth.log".
  So the name and a number of bytes are not enough. In the new file, the same number is the middle
  of another line. That is why a place also has a hash of the bytes in front of it.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from io import FileIO
from pathlib import Path

from minisiem.frames import Lines

CHUNK = 64 * 1024
MARK_BYTES = 256

# "auth.log.1", "auth.log-20261230" and "auth.log.2.gz", but not "auth.log.bak". Somebody who makes
# a copy by hand does not want to have all events twice.
ROTATED = re.compile(r"[.-][0-9][0-9.-]*(\.(gz|bz2|xz|zst))?")
COMPRESSED = (".gz", ".bz2", ".xz", ".zst")


@dataclass(frozen=True)
class Place:
    """Everything in front of this position is stored."""

    position: int
    # Only a hash. The bytes themselves are a piece of the log, and "prune" would not delete them.
    mark: str


class Follower:
    def __init__(self, path: Path, place: Place | None, warn: Callable[[str], None]) -> None:
        self._path = path
        self._place = place or START
        self._warn = warn
        self._file: FileIO | None = None
        self._lines = Lines()
        self._offset = 0  # what comes next. This can be in the middle of a line
        self._before = b""  # the bytes in front of it

    def new_lines(self) -> Iterator[tuple[bytes, Place]]:
        """Give the lines that are new since the last call, and the place after each of them.

        Raises OSError if the file cannot be read now. Then call it again later.
        """
        if self._file is None:
            self._find()
        yield from self._read()
        while self._has_successor():
            # The other program could have written something after our last read.
            yield from self._read()
            line, _ = self._lines.finish()
            yield line, Place(self._offset, _hash(self._before))
            # Only now, because a "yield" can take an hour, if the database is full. In this time,
            # there can be more new files.
            self._open(self._successor())
            yield from self._read()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def _read(self) -> Iterator[tuple[bytes, Place]]:
        while True:
            if not self._is_same():
                # Somebody emptied the file, or wrote it again. logrotate does this with
                # "copytruncate", and before that, it makes a copy. An attacker makes no copy.
                self._find()
            data = self._file.read(CHUNK)
            if not data:
                return
            near = self._before + data
            start = self._offset - len(self._before)
            self._offset += len(data)
            self._before = near[-MARK_BYTES:]
            for line, size in self._lines.feed(data):
                position = self._place.position + size
                end = position - start
                # From the memory, because the file can be another one now. We wait after each line.
                self._place = Place(position, _hash(near[max(0, end - MARK_BYTES) : end]))
                yield line, self._place

    def _is_same(self) -> bool:
        """Are the bytes in front of our position still what we have read?"""
        size = len(self._before)
        return os.pread(self._file.fileno(), size, self._offset - size) == self._before

    def _has_successor(self) -> bool:
        """Is there a new file with this name, and is it in use?

        As long as it is empty, the other program still writes into the old one. It only changes
        when logrotate tells it to, and this is a moment after the new file is there.
        """
        new = os.stat(self._path, follow_symlinks=False)
        old = os.fstat(self._file.fileno())
        return new.st_size > 0 and (new.st_dev, new.st_ino) != (old.st_dev, old.st_ino)

    def _successor(self) -> Path:
        """Return the next file. This is not always the newest one."""
        written = os.fstat(self._file.fileno()).st_mtime_ns
        for path in reversed(self._rotated()):
            if path.lstat().st_mtime_ns > written:
                if path.suffix not in COMPRESSED:
                    return path
                self._warn(f"{path.name!a} was compressed before we read it. Lines are missing")
        return self._path

    def _rotated(self) -> list[Path]:
        """Return the older files, the newest one first."""
        name = self._path.name
        paths = [
            path
            for path in self._path.parent.iterdir()
            if path.name.startswith(name) and ROTATED.fullmatch(path.name[len(name) :])
        ]
        return sorted(paths, key=lambda path: path.lstat().st_mtime_ns, reverse=True)

    def _find(self) -> None:
        """Open the file that has our place in it. After a rotation, it has another name."""
        if self._open(self._path, self._place):
            return
        for path in self._rotated():
            try:
                if self._open(path, self._place):
                    return
            except OSError:
                continue  # we may not read it, for example
        self._warn("emptied, or replaced by another file. Lines can be missing")
        self._open(self._path)

    def _open(self, path: Path, place: Place | None = None) -> bool:
        """Open the file at its beginning, or at this place. False: the place is not in it."""
        # O_NOFOLLOW: this can run as root, and the program that writes the log as somebody else. It
        # could put a link to /etc/shadow here, and we would show it to everybody who can search.
        # O_NONBLOCK: with a named pipe, open() would wait for ever.
        number = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        if not stat.S_ISREG(os.fstat(number).st_mode):
            os.close(number)
            raise OSError(0, "not a regular file")
        file = FileIO(number)
        place = place or START
        size = min(place.position, MARK_BYTES)
        before = os.pread(number, size, place.position - size)
        if len(before) < size or _hash(before) != place.mark:
            file.close()
            return False
        self.close()
        self._file = file
        self._lines = Lines()
        self._place = place
        self._offset = file.seek(place.position)
        self._before = before
        return True


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


START = Place(0, _hash(b""))
