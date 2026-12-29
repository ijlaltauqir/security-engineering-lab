"""Read a suspicious file completely, or not at all.

Half a file has another hash and maybe another type. So a file that is too large is an error,
and never a shorter file.
"""

from __future__ import annotations

import errno
import os
import stat
from typing import BinaryIO


class SampleError(Exception):
    """There is no trustworthy copy of this file in memory."""


def read_sample(path: str, limit: int) -> bytes:
    try:
        with open(path, "rb", opener=_open_file) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise SampleError("not a normal file")
            if before.st_size > limit:
                raise _too_large(limit)
            # One byte more than expected shows that the file is growing.
            data = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise SampleError("a link. Name the file that it points to") from None
        raise SampleError(error.strerror or "unknown error") from None

    # ctime, not mtime: any program can set mtime back, but only the kernel sets ctime.
    if len(data) != before.st_size or after.st_ctime_ns != before.st_ctime_ns:
        raise SampleError("changed while it was being read")
    return data


def read_stream(stream: BinaryIO, limit: int) -> bytes:
    """The same for standard input. Its size is only known at the end."""
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise _too_large(limit)
    return data


def _open_file(path: str, flags: int) -> int:
    """Open a file that may be a trap, because it can come from the archive of an attacker.

    O_NOFOLLOW: a link would give a report about another file under this name.
    O_NONBLOCK: a named pipe would let the program wait for ever.
    """
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)


def _too_large(limit: int) -> SampleError:
    return SampleError(f"more than {limit:,} bytes, see --max-size")
