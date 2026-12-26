"""Say where a secret is."""

from __future__ import annotations

from dataclasses import dataclass

FILE_NAME = "file name"
COMMIT_MESSAGE = "commit message"


@dataclass(frozen=True)
class Place:
    path: str  # as it can be opened, or the ID of a commit. If it has a secret in it, it is cut
    name: str  # the same, but safe to print
    commit: str = ""  # only for a file in the history
    part: str = ""  # if the secret is not in the content: FILE_NAME or COMMIT_MESSAGE

    def as_text(self, line: int, column: int) -> str:
        if self.part == COMMIT_MESSAGE:
            return f"{self.name}: in line {line} of the commit message"
        start = f"{self.commit}:" if self.commit else ""
        if self.part == FILE_NAME:
            return f"{start}{self.name}: in the file name"
        return f"{start}{self.name}:{line}:{column}"
