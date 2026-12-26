"""Read a file with a maximum size, and turn any content into text that the rules can search."""

from __future__ import annotations

import errno
import os
import re
from typing import BinaryIO

# UTF-16 and UTF-32 write a letter as one byte and one to three zero bytes. No rule can match
# that. So the zero bytes go away where four or more letters in a row look like this.
_WIDE_TEXT = re.compile(rb"(?:[\t\n\r -~]\0{1,3}){4,}")


def read_limited(stream: BinaryIO, limit: int) -> bytes:
    """Read everything, but at most ``limit`` bytes. More is an error, never a shorter text."""
    content = stream.read(limit + 1)
    if len(content) > limit:
        raise too_large(limit)
    return content


def too_large(limit: int) -> OSError:
    return OSError(errno.EFBIG, f"more than {limit:,} bytes, see --max-size")


def read_listed(path: str, limit: int) -> bytes:
    """Read a file that was found in a folder. Nobody named it, so it may be a trap.

    It was a normal file a moment ago. If it is a link now, O_NOFOLLOW refuses it. If it is
    a named pipe now, O_NONBLOCK makes sure that the program does not wait forever.
    """
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    with open(path, "rb", opener=lambda name, mode: os.open(name, mode | flags)) as stream:
        return read_limited(stream, limit)


def to_text(content: bytes) -> str:
    """Make text out of any bytes. This never fails, and never drops readable letters.

    The mark at the start of a UTF-16 file does not decide anything. PowerShell 5 adds UTF-16
    to the end of a normal file, and Git Bash adds normal text to a UTF-16 file. A decoder
    that trusts the mark turns one half of such a file into nonsense, and loses a secret there.
    """
    if b"\0" in content:
        content = content.lstrip(b"\xff\xfe\0")  # the mark, or the columns would be wrong
        content = _WIDE_TEXT.sub(lambda wide: wide[0].replace(b"\0", b""), content)
    # Wrong characters are replaced. The secrets are ASCII, so they stay as they are.
    return content.decode("utf-8-sig", errors="replace")
