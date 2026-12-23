"""Walk a folder and record what every item in it looks like.

The folder may be controlled by an attacker, who can also change it while the
scan is running. Three habits deal with that:

* Everything is opened relative to its parent folder's file descriptor, with
  O_NOFOLLOW. Swapping a file or folder for a symlink cannot lead the scan
  somewhere else.
* Facts about a file come from the open descriptor, so the hash, size and mode
  all describe the same file.
* Anything that cannot be read is reported as a problem. It is never skipped
  silently, because a silent gap is a place to hide.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field

CHUNK_BYTES = 1024 * 1024  # a 50 GB file must not need 50 GB of memory

# Each level keeps one descriptor open, and most systems allow 256 to 1024 of them.
MAX_DEPTH = 100

FOLDER_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# O_NONBLOCK: opening a named pipe would otherwise wait forever for a writer.
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class ScanError(Exception):
    """An item was reached, but no trustworthy record of it can be made."""


@dataclass(frozen=True)
class Entry:
    path: str  # relative to the scanned folder
    kind: str  # "file", "symlink" or "special" (pipe, socket, device)
    mode: str  # octal permission bits, including setuid, setgid and sticky
    uid: int
    gid: int
    size: int | None = None  # files only
    sha256: str | None = None  # files only
    target: str | None = None  # symlinks only


@dataclass(frozen=True)
class Problem:
    path: str
    reason: str


@dataclass
class ScanResult:
    entries: list[Entry] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)


def scan(root: str) -> ScanResult:
    """Record every item below ``root``. Raises OSError if root cannot be opened."""
    result = ScanResult()
    root_fd = os.open(root, FOLDER_FLAGS)
    try:
        _scan_folder(root_fd, "", 0, result)
    finally:
        os.close(root_fd)
    result.entries.sort(key=lambda entry: entry.path)
    return result


def _scan_folder(folder_fd: int, prefix: str, depth: int, result: ScanResult) -> None:
    try:
        names = os.listdir(folder_fd)
    except OSError as error:
        result.problems.append(Problem(prefix or ".", _reason(error)))
        return

    for name in sorted(names):
        path = prefix + name
        try:
            info = os.stat(name, dir_fd=folder_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                _enter_folder(folder_fd, name, path, depth + 1, result)
            elif stat.S_ISREG(info.st_mode):
                result.entries.append(_read_file(folder_fd, name, path))
            elif stat.S_ISLNK(info.st_mode):
                # The target is recorded as text. Pointing a link at another file is an attack too.
                target = os.readlink(name, dir_fd=folder_fd)
                result.entries.append(Entry(path, "symlink", *_owner(info), target=target))
            else:
                result.entries.append(Entry(path, "special", *_owner(info)))
        except (OSError, ScanError) as error:
            result.problems.append(Problem(path, _reason(error)))


def _enter_folder(parent_fd: int, name: str, path: str, depth: int, result: ScanResult) -> None:
    if depth > MAX_DEPTH:
        raise ScanError(f"more than {MAX_DEPTH} folders deep")
    folder_fd = os.open(name, FOLDER_FLAGS, dir_fd=parent_fd)
    try:
        _scan_folder(folder_fd, path + "/", depth, result)
    finally:
        os.close(folder_fd)


def _read_file(folder_fd: int, name: str, path: str) -> Entry:
    fd = os.open(name, FILE_FLAGS, dir_fd=folder_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ScanError("replaced while it was being scanned")
        digest, size = _hash(fd, before.st_size)
        after = os.fstat(fd)
    finally:
        os.close(fd)

    # A hash of half old and half new content matches no version of the file.
    # ctime, not mtime: any program can set mtime back, but only the kernel sets ctime.
    if size != before.st_size or after.st_ctime_ns != before.st_ctime_ns:
        raise ScanError("changed while it was being read")
    return Entry(path, "file", *_owner(before), size=size, sha256=digest)


def _hash(fd: int, expected_size: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    # Stop once past the expected size, or a file that keeps growing would never end.
    while total <= expected_size and (chunk := os.read(fd, CHUNK_BYTES)):
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


def _owner(info: os.stat_result) -> tuple[str, int, int]:
    return f"{stat.S_IMODE(info.st_mode):04o}", info.st_uid, info.st_gid


def _reason(error: OSError | ScanError) -> str:
    if isinstance(error, OSError):
        # str(error) would repeat the file name, which the caller already prints safely.
        return error.strerror or "unknown error"
    return str(error)
