"""Patterns for items whose changes are expected, such as log files.

Every pattern is a blind spot, so a pattern covers as little as possible. It starts at
the watched folder, and * never crosses a slash:

    logs          the item "logs", and everything in it if it is a folder
    logs/*.log    log files directly in "logs"
    **/*.log      log files at any depth
"""

from __future__ import annotations

from collections.abc import Iterable
from fnmatch import fnmatchcase

ANY_DEPTH = "**"


class BadPattern(Exception):
    """The pattern would not do what the user expects."""


def parse_pattern(text: str) -> list[str]:
    """Split a pattern into its parts. Raises BadPattern instead of guessing."""
    parts = text.removesuffix("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BadPattern(f"{text!r} must be a path inside the watched folder, such as logs/*.log")
    if ANY_DEPTH in parts[1:] or parts == [ANY_DEPTH]:
        raise BadPattern(f"{text!r} is not supported. ** works only at the start, as in **/*.log")
    return parts


def is_ignored(path: str, patterns: Iterable[list[str]]) -> bool:
    # "." is the watched folder itself. If that cannot be read, nothing was checked at all,
    # and no pattern may turn that into a pass.
    if path == ".":
        return False
    parts = path.rstrip("/").split("/")
    return any(_matches(parts, pattern) for pattern in patterns)


def _matches(parts: list[str], pattern: list[str]) -> bool:
    if pattern[0] == ANY_DEPTH:
        return any(_starts_with(parts[start:], pattern[1:]) for start in range(len(parts)))
    return _starts_with(parts, pattern)


def _starts_with(parts: list[str], pattern: list[str]) -> bool:
    # Only the start has to match, because a pattern for a folder covers what is inside it.
    return len(parts) >= len(pattern) and all(
        fnmatchcase(part, wanted) for part, wanted in zip(parts, pattern, strict=False)
    )
