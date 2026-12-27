"""The vault as a file on the disk. This module sees only encrypted bytes.

Two things must never happen: half a vault after a crash, and an entry that is lost
because two programs save at the same time.
"""

from __future__ import annotations

import fcntl
import os
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from vaultlite.errors import StorageError

# More than 100,000 entries. The whole vault is held in memory.
MAX_FILE_BYTES = 16 * 1024 * 1024
LOCK_SECONDS = 10.0


def read_file(path: Path) -> bytes:
    # O_NOFOLLOW: a save would replace the link and not the real file, and then there are
    # two different vaults. O_NONBLOCK: a named pipe must not hang the program.
    careful = os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with open(path, "rb", opener=lambda p, flags: os.open(p, flags | careful)) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise StorageError(f"cannot read {_quoted(path)}: this is not a regular file")
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise StorageError(f"cannot read {_quoted(path)}: {error.strerror}") from None
    if len(data) > MAX_FILE_BYTES:
        raise StorageError(f"cannot read {_quoted(path)}: the file is too large")
    return data


def write_file(path: Path, data: bytes) -> None:
    """Replace the file completely, or not at all."""
    if len(data) > MAX_FILE_BYTES:
        # Without this, the save would work, and the vault could never be opened again.
        raise StorageError(f"cannot save {_quoted(path)}: it would be too large to be read again")
    try:
        # mkstemp makes a new file with mode 0600. It must be in the same folder, because
        # a rename to another disk is a copy, and a copy can stop in the middle.
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".vaultlite-")
        try:
            with open(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                # The content must be on the disk before the name points to it.
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
    except OSError as error:
        raise StorageError(f"cannot save {_quoted(path)}: {error.strerror}") from None
    _sync_folder(path.parent)


def _sync_folder(folder: Path) -> None:
    # The new name is a change of the folder. After a power cut it could be gone, although
    # the user already saw that the entry was saved.
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as error:
        raise StorageError(
            f"the file was saved, but a power cut could undo it: {error.strerror}"
        ) from None


def refuse_bad_target(path: Path) -> None:
    """Raise an error if a new file cannot be made here. A file is never replaced."""
    # lexists, because a link to a disk that is not plugged in is also a taken name.
    if os.path.lexists(path):
        raise StorageError(
            f"the name {_quoted(path)} is taken. Nothing is ever replaced, so rename it first"
        )
    # Not Path.is_dir, which crashes if we may not look into the folder above.
    if not os.path.isdir(path.parent):
        raise StorageError(f"cannot find the folder {_quoted(path.parent)}")


def refuse_foreign_file(path: Path) -> None:
    """Raise an error if there is no file, or if it belongs to somebody else.

    A save makes a new file, and it belongs to whoever runs the program. After one save
    with sudo, the owner could not open the own vault any more.
    """
    try:
        owner = path.lstat().st_uid
    except OSError as error:
        raise StorageError(f"cannot read {_quoted(path)}: {error.strerror}") from None
    if owner != os.geteuid():
        raise StorageError(f"cannot change {_quoted(path)}: the file belongs to another user")


@contextmanager
def locked(path: Path) -> Iterator[None]:
    """Let only one program change the vault at a time.

    The lock is on a second file. The vault cannot carry it, because every save puts a
    new file in its place, and the next program would lock the old one. The second file
    is empty and stays there: to delete it would open the same hole again.
    """
    try:
        fd = os.open(
            path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
    except OSError as error:
        raise StorageError(f"cannot lock {_quoted(path)}: {error.strerror}") from None
    try:
        _wait_for_lock(fd)
        yield
    finally:
        # This also gives the lock back. After a crash, the system does it.
        os.close(fd)


def _wait_for_lock(fd: int) -> None:
    give_up = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= give_up:
                raise StorageError("another program is changing the vault right now") from None
        except OSError as error:
            # Some network drives have no locks. To go on without one could lose entries.
            raise StorageError(f"cannot lock the vault: {error.strerror}") from None
        time.sleep(0.05)


def _quoted(path: Path) -> str:
    # A backup has two files, so an error must say which one. The quotes come from repr, which
    # also makes control characters in the name visible, so a terminal does not obey them.
    return repr(str(path))
