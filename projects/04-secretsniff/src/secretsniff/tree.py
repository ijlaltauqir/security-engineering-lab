"""Decide which files of a folder are scanned.

In a Git repository, Git makes the list: every tracked file, and every new file that
.gitignore does not cover. So a file such as .env is left out only while it is not tracked.
A parser of our own for .gitignore would skip it in both cases, and miss the real leak.

What is left out is never lost in silence. It has a reason, and the summary counts it.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass, field

from secretsniff.git import run_git
from secretsniff.ignore import is_ignored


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
    paths = set(_ls_files(folder, listing, "--cached", "--others"))
    # --directory: one line for a whole ignored folder, not one for each file in it.
    ignored = _ls_files(folder, listing, "--others", "--ignored", "--directory")
    listing.skipped += [(os.path.join(folder, path), "ignored by Git") for path in ignored]
    return paths


def _ls_files(folder: str, listing: Listing, *options: str) -> list[str]:
    output, warnings = run_git(folder, "ls-files", "-z", "--exclude-standard", *options)
    # If Git cannot open a folder, it only prints a warning and still ends with code 0.
    for warning in warnings:
        problem = (folder, f"git: {warning}")
        if problem not in listing.problems:  # both questions to Git give the same warning
            listing.problems.append(problem)
    return [os.fsdecode(path) for path in output.split(b"\0") if path]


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
