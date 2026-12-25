"""One full check: scan the folder, compare it with the baseline, apply the ignore patterns.

The check and watch commands both use this, so they can never disagree about a folder.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from filewatch.compare import Change, compare
from filewatch.ignore import is_ignored
from filewatch.scan import Entry, Problem, scan


@dataclass(frozen=True)
class Report:
    changes: list[Change]
    problems: list[Problem]
    ignored: int = 0

    @property
    def status(self) -> str:
        if self.problems:
            # Incomplete wins over changed: whatever was found, there may be more.
            return "incomplete"
        return "changed" if self.changes else "unchanged"


def check(root: str, old: Iterable[Entry], patterns: list[list[str]]) -> Report:
    """Raises OSError if the folder itself cannot be opened."""
    result = scan(root)
    found = compare(old, result.entries, result.problems)
    changes = [change for change in found if not is_ignored(change.path, patterns)]
    problems = [problem for problem in result.problems if not is_ignored(problem.path, patterns)]
    ignored = len(found) - len(changes) + len(result.problems) - len(problems)
    return Report(changes, problems, ignored)
