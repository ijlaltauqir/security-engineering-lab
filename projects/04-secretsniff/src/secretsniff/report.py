"""Decide which findings count, print them, and count what was looked at."""

from __future__ import annotations

import os
import sys
from collections import Counter

from secretsniff.baseline import Baseline
from secretsniff.engine import RUN_KEY, Finding, find_secrets
from secretsniff.files import to_text
from secretsniff.places import COMMIT_MESSAGE, FILE_NAME, Place
from secretsniff.rules import Rule
from secretsniff.sarif import to_sarif

EXIT_OK = 0
EXIT_FOUND = 1  # Python also exits with 1 when it crashes, so a crash is never a pass
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


class Report:
    def __init__(
        self,
        rules: list[Rule],
        *,
        root: str,  # the paths in a baseline start here
        once: bool,  # report a secret only at the first place
        baseline: Baseline | None,
        new_baseline: Baseline | None,
        comments: bool,  # False: a comment does not allow anything
        sarif: bool,
    ) -> None:
        self.rules = rules
        self.root = root
        self.once = once
        self.baseline = baseline
        self.new_baseline = new_baseline
        self.comments = comments
        self.sarif = sarif
        list_in_use = baseline or new_baseline
        # A baseline needs the same fingerprint in every run, so it brings its own key.
        self.key = list_in_use.salt if list_in_use else RUN_KEY
        self.seen: set[tuple[str, bytes]] = set()
        self.results: list[tuple[Place, Finding]] = []
        self.problems: list[tuple[str, str]] = []
        self.count: Counter[str] = Counter()

    def scan(self, path: str, content: bytes, commit: str = "") -> None:
        text = to_text(content)
        self.count["files"] += 1
        self.count["binary"] += "\0" in text
        self.count["lines"] += text.count("\n") + (text != "" and not text.endswith("\n"))
        name, in_the_name = self.name(path)
        listed_as = ""
        if self.baseline or self.new_baseline:
            listed_as = self.name(os.path.relpath(path, self.root))[0]
        path = name if in_the_name else path
        for found in in_the_name:
            self._found(Place(path, name, commit, FILE_NAME), listed_as, found)
        for found in self._find(text):
            self._found(Place(path, name, commit), listed_as, found)

    def scan_message(self, commit: str, content: bytes) -> None:
        """Scan the message of a commit. The lines before the first empty line are for Git."""
        self.count["commits"] += 1
        for found in self._find(to_text(content.partition(b"\n\n")[2])):
            place = Place(commit, commit, part=COMMIT_MESSAGE)
            self._found(place, f"<{COMMIT_MESSAGE}>", found)

    def _find(self, text: str) -> list[Finding]:
        return find_secrets(text, self.rules, self.key)

    def _found(self, place: Place, listed_as: str, found: Finding) -> None:
        """Count a finding as "allowed", "known" or "secrets", and report only the last kind."""
        kind = "secrets"
        if self.comments and found.allowed:
            kind = "allowed"
        elif self.baseline and self.baseline.has(listed_as, found):
            kind = "known"
        elif self.new_baseline:
            self.new_baseline.add(listed_as, found)

        # Only now, and for each kind of its own. A secret that is known in one file and comes
        # again in another file must be reported there.
        if self.once and (kind, found.fingerprint) in self.seen:
            return
        self.seen.add((kind, found.fingerprint))
        self.count[kind] += 1
        if kind == "secrets":
            self.results.append((place, found))
            if not self.sarif:
                where = place.as_text(found.line, found.column)
                what = f"{found.rule.description} ({found.rule.id})"
                print(f"{where}: {what}, entropy {found.entropy:.1f}")

    def name(self, path: str) -> tuple[str, list[Finding]]:
        """Make a file name safe to print, and find the secrets in it.

        Whoever made the file chose the name. A line break in it could fake a line of this
        report, and an escape code could hide one.
        """
        name = "".join(char if char.isprintable() else repr(char)[1:-1] for char in path)
        found = self._find(name)
        if found:
            # Without everything behind it. A rule may match only the start of a long secret.
            name = name[: found[0].column - 1] + "[redacted]"
        return name, found

    def skipped(self, files: list[tuple[str, str]], show: bool) -> None:
        if show:
            for path, reason in files:
                self.note(f"not scanned: {self.name(path)[0]}: {reason}")
        if files:
            reasons = Counter(reason for _, reason in files)
            parts = [f"{reason} {count:,}" for reason, count in reasons.most_common()]
            self.note(f"not scanned: {', '.join(parts)}")

    def problem(self, path: str, reason: str | None, action: str = "scan") -> None:
        name, in_the_name = self.name(path)
        reason = self.name(reason or "unknown error")[0]
        self.problems.append((name if in_the_name else path, reason))
        self.note(f"cannot {action} {name}: {reason}")

    def note(self, message: str) -> None:
        print(f"secretsniff: {message}", file=sys.stderr)

    def finish(self) -> int:
        if self.new_baseline:
            self._write(self.new_baseline)
        if self.baseline and (unused := len(self.baseline.entries - self.baseline.used)):
            self.note(f"the baseline has known secrets that are not here: {unused:,}")

        code = EXIT_OK
        if self.problems:
            code = EXIT_INCOMPLETE
        elif self.count["secrets"]:
            code = EXIT_FOUND
        self.count["rules"] = len(self.rules)
        names = ["files", "binary", "lines", "rules", "secrets"]
        if self.count["commits"]:
            names.insert(0, "commits")
        # Every exception is a blind spot, so it is never left out without a word.
        names += [name for name in ("allowed", "known") if self.count[name]]
        summary = ", ".join(f"{name} {self.count[name]:,}" for name in names)
        if self.sarif:
            print(to_sarif(self.results, self.rules, self.problems, summary, code))
        sys.stdout.flush()  # now, while an error can still be reported
        self.note(summary)
        return code

    def _write(self, baseline: Baseline) -> None:
        if self.problems:
            self.note("the baseline was not written, because the scan is not complete")
            return
        try:
            baseline.save()
        except OSError as error:
            self.problem(baseline.file, error.strerror, "write")
        else:
            self.note(f"wrote {baseline.file}, known secrets: {len(baseline.entries):,}")
