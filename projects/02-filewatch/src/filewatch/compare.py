"""Find what differs between a baseline and a new scan of the same folder."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

from filewatch.scan import Entry, Problem

CONTENT_FIELDS = ("kind", "size", "sha256", "target")
PERMISSION_FIELDS = ("mode", "uid", "gid")


@dataclass(frozen=True)
class Change:
    change: str  # "added", "removed", "modified" or "permissions"
    path: str
    before: Entry | None  # None if the item was added
    after: Entry | None  # None if the item was removed


def compare(
    old: Iterable[Entry], new: Iterable[Entry], problems: Iterable[Problem]
) -> list[Change]:
    """List every change, sorted by path.

    An item can appear twice, as "modified" and as "permissions". One must not hide the
    other: a new setuid bit matters even when the content changed as well.
    """
    before = {entry.path: entry for entry in old}
    after = {entry.path: entry for entry in new}
    unreadable = unreadable_paths(problems)

    changes = []
    for path in sorted(before.keys() | after.keys()):
        was, now = before.get(path), after.get(path)
        if was is None:
            changes.append(Change("added", path, was, now))
        elif now is None:
            # An item that could not be read is not gone. It is reported as a problem.
            if not is_inside(path, unreadable):
                changes.append(Change("removed", path, was, now))
        else:
            if differences(was, now, CONTENT_FIELDS):
                changes.append(Change("modified", path, was, now))
            if differences(was, now, PERMISSION_FIELDS):
                changes.append(Change("permissions", path, was, now))
    return changes


def differences(was: Entry, now: Entry, names: Iterable[str]) -> list[tuple[str, object, object]]:
    """Return (field, old value, new value) for each named field that is not the same."""
    pairs = [(name, getattr(was, name), getattr(now, name)) for name in names]
    return [(name, old, new) for name, old, new in pairs if old != new]


def unreadable_paths(problems: Iterable[Problem]) -> set[str]:
    return {problem.path.rstrip("/") for problem in problems}


def is_inside(path: str, folders: set[str]) -> bool:
    """Say whether a path is one of these folders or files, or lies below one of them."""
    # The parents of "a/b" are "a" and ".", and "." is how a scan names the folder itself.
    return path in folders or any(str(parent) in folders for parent in PurePosixPath(path).parents)
