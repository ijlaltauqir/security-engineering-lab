"""Check a folder again and again, and tell only what is new since the last scan.

Repeating every open change in every scan would bury a new one under the old ones. So
the watcher remembers what it already reported. It keeps this in memory only: after a
restart, everything that still differs from the baseline is reported again.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict
from typing import Any

from filewatch.check import Report, check
from filewatch.compare import Change, is_inside, unreadable_paths
from filewatch.scan import Entry, Problem

Event = dict[str, Any]


class Watcher:
    def __init__(self, root: str, old: Iterable[Entry], patterns: list[list[str]]) -> None:
        self.root = root
        self.old = list(old)
        self.patterns = patterns
        self.changes: set[Change] = set()  # reported, and not restored since
        self.problems: set[Problem] = set()  # seen in the last scan

    def scan(self) -> tuple[str, list[Event]]:
        """Check once. Returns the status and what to log, with a summary as the last event."""
        report = self._check()
        events: list[Event] = []

        # A Change holds all facts of the item. A second edit gives a new hash, so it is
        # not equal to the first one and is reported too.
        events += [
            {"event": "change", **asdict(change)}
            for change in report.changes
            if change not in self.changes
        ]
        events += [
            {"event": "problem", **asdict(problem)}
            for problem in report.problems
            if problem not in self.problems
        ]

        still_changed = {change.path for change in report.changes}
        unreadable = unreadable_paths(report.problems)
        missing = {change for change in self.changes if change.path not in still_changed}
        # Not seen is not the same as put back. Otherwise an attacker could end an alarm
        # by making the changed file unreadable.
        unseen = {change for change in missing if is_inside(change.path, unreadable)}
        restored = {change.path for change in missing - unseen}
        events += [{"event": "restored", "path": path} for path in sorted(restored)]

        self.changes = set(report.changes) | unseen
        self.problems = set(report.problems)
        # Logged after every scan, also when all is well. Silence would look the same as a
        # watcher that somebody stopped.
        summary = {
            "event": "scan",
            "status": report.status,
            "changes": len(self.changes),
            "problems": len(report.problems),
            "ignored": report.ignored,
        }
        return report.status, [*events, summary]

    def _check(self) -> Report:
        try:
            return check(self.root, self.old, self.patterns)
        except OSError as error:
            # The folder is gone, or was swapped for a symlink. A watcher that ends here
            # would be easy to switch off, so this is a problem like any other.
            return Report([], [Problem(".", error.strerror or "unknown error")])
