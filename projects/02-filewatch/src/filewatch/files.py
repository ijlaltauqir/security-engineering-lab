"""Read one small file that may not be what it seems."""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path


def read_limited(path: Path, limit: int) -> tuple[bytes, os.stat_result]:
    """Return the content and the facts of a regular file. Raises OSError otherwise.

    The facts come from the open file. Asking for them by path would leave time to
    swap the file between the question and the read.
    """
    # O_NONBLOCK: a named pipe in place of the file must not hang the program.
    with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "Not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise OSError(errno.EFBIG, "File too large")
    return data, info
