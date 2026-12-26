"""Patterns for files that are not scanned. The same rules as in filewatch.

Every pattern is a blind spot, so a pattern covers as little as possible. It starts at the
scanned folder, and * never crosses a slash:

    docs          the item "docs", and everything in it if it is a folder
    docs/*.html   HTML files directly in "docs"
    **/*.html     HTML files at any depth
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
        raise BadPattern(f"{text!r} must be a path inside the scanned folder, such as docs/*.html")
    if ANY_DEPTH in parts[1:] or parts == [ANY_DEPTH]:
        raise BadPattern(f"{text!r} is not supported. ** works only at the start, as in **/*.html")
    return parts


def is_ignored(path: str, patterns: Iterable[list[str]]) -> bool:
    parts = path.split("/")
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
