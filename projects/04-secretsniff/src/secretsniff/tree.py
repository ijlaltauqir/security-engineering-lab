"""Decide which files of a folder are scanned.

In a Git repository, Git makes the list: every tracked file, and every new file that
.gitignore does not cover. So a file such as .env is left out only while it is not tracked.
A parser of our own for .gitignore would skip it in both cases, and miss the real leak.

What is left out is never lost in silence. It has a reason, and the summary counts it.
"""

from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field

from secretsniff.ignore import is_ignored

# These say which repository Git works on. A Git hook sets them, and then the list would come
# from another place than the scanned folder.
_LOCATION_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


class GitError(Exception):
    """Git gave no list. The text says why."""


@dataclass
class Listing:
    """All paths start with the folder as the user wrote it, so they can be opened and shown."""

    files: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # path and reason
    problems: list[tuple[str, str]] = field(default_factory=list)  # path and reason


def list_files(folder: str, patterns: Iterable[list[str]], use_git: bool) -> Listing:
    """List the files to scan. Raises GitError if this is a repository but Git gives no list."""
    root = os.path.realpath(folder)
    listing = Listing()
    if use_git and _is_in_repository(root):
        paths = _ask_git(folder, listing)
    else:
        paths = _walk(folder, patterns, listing)
    for path in sorted(paths):
        full = os.path.join(folder, path)
        reason = "--ignore" if is_ignored(path, patterns) else _reason_to_skip(root, path)
        if reason:
            listing.skipped.append((full, reason))
        else:
            listing.files.append(full)
    return listing


def _is_in_repository(root: str) -> bool:
    # Looking for .git and not asking Git: if Git is not installed or refuses to work, that
    # must be an error. It must not look like a folder without a repository.
    folder = root
    while not os.path.lexists(os.path.join(folder, ".git")):
        folder, before = os.path.dirname(folder), folder
        if folder == before:
            return False
    return True


def _ask_git(folder: str, listing: Listing) -> set[str]:
    # A file with a merge conflict is in the list three times, so this is a set.
    paths = set(_run_git(folder, listing, "--cached", "--others"))
    # --directory: one line for a whole ignored folder, not one for each file in it.
    ignored = _run_git(folder, listing, "--others", "--ignored", "--directory")
    listing.skipped += [(os.path.join(folder, path), "ignored by Git") for path in ignored]
    return paths


def _run_git(folder: str, listing: Listing, *options: str) -> list[str]:
    environment = {k: v for k, v in os.environ.items() if k not in _LOCATION_VARIABLES}
    # The scanned repository has its own Git settings, and two of them can start a program:
    # core.fsmonitor, and the address of a server for files that are missing here. So the
    # first is off, and Git may not use any kind of connection.
    environment["GIT_ALLOW_PROTOCOL"] = ""
    command = ["git", "-C", folder, "-c", "core.fsmonitor=false", "ls-files", "-z"]
    try:
        done = subprocess.run(  # noqa: S603  a list and no shell, so a name is never a command
            [*command, "--exclude-standard", *options],
            env=environment,
            capture_output=True,
        )
    except OSError as error:
        raise GitError(f"cannot run git: {error.strerror}") from error
    messages = os.fsdecode(done.stderr).splitlines()
    if done.returncode != 0:
        raise GitError(messages[0] if messages else f"git stopped with code {done.returncode}")
    # If Git cannot open a folder, it only prints a warning and still ends with code 0.
    for message in messages:
        problem = (folder, f"git: {message}")
        if problem not in listing.problems:  # both questions to Git give the same warning
            listing.problems.append(problem)
    return [os.fsdecode(path) for path in done.stdout.split(b"\0") if path]


def _walk(folder: str, patterns: Iterable[list[str]], listing: Listing) -> list[str]:
    paths: list[str] = []

    def unreadable(error: OSError) -> None:
        listing.problems.append((str(error.filename), error.strerror or "unknown error"))

    # Without onerror, os.walk says nothing about a folder that it cannot read.
    for place, subfolders, names in os.walk(folder, onerror=unreadable):
        inside = os.path.relpath(place, folder)
        for name in subfolders[:]:
            path = os.path.normpath(os.path.join(inside, name))
            if name == ".git":
                subfolders.remove(name)
                listing.skipped.append((os.path.join(folder, path), "Git data"))
            elif is_ignored(path, patterns) or os.path.islink(os.path.join(place, name)):
                subfolders.remove(name)
                paths.append(path)  # list_files finds the reason to skip it
        paths += [os.path.normpath(os.path.join(inside, name)) for name in names]
    return paths


def _reason_to_skip(root: str, path: str) -> str | None:
    full = os.path.join(root, path)
    parent = os.path.dirname(full)
    # Git stores a link as a link, not the file behind it, and that can be any file of this
    # computer. Also a folder on the way can be a link now, if Git still lists the old path.
    if os.path.realpath(parent) != parent:
        return "link"
    try:
        mode = os.lstat(full).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "deleted"  # still tracked, but not in the folder any more
    except OSError:
        return None  # reading it fails too, and that is reported
    if stat.S_ISLNK(mode):
        return "link"
    if stat.S_ISDIR(mode):
        return "other Git repository"
    return None if stat.S_ISREG(mode) else "not a file"
