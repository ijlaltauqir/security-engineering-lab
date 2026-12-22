"""Command line interface.

Passwords are read from a hidden prompt or from stdin, never from an argument:
arguments end up in shell history and in the process list. No output ever
contains a password, only its position and length.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from passaudit import __version__, breach
from passaudit.breach import BreachResult, BreachStatus
from passaudit.strength import (
    OFFLINE_FAST_RATE,
    ONLINE_RATE,
    Strength,
    bundled_words,
    estimate,
    load_words,
)

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

# NIST SP 800-63B-4 asks for 15 characters when the password is the only factor.
DEFAULT_MIN_LENGTH = 15
MIN_SCORE = 3
LABELS = ("trivial", "very weak", "weak", "fair", "strong")


@dataclass(frozen=True)
class Report:
    number: int
    strength: Strength
    breach: BreachResult | None  # None when --offline skipped the check
    min_length: int

    @property
    def problems(self) -> list[str]:
        found = []
        if self.strength.length < self.min_length:
            found.append(f"Shorter than the minimum of {self.min_length} characters.")
        if self.breach and self.breach.status is BreachStatus.FOUND:
            found.append(f"Seen {self.breach.count:,} times in known breaches. Never use it.")
        if self.strength.score < MIN_SCORE:
            found.append("Too easy to guess.")
        return found

    @property
    def verdict(self) -> str:
        if self.problems:
            return "FAIL"
        if self.breach and self.breach.status is BreachStatus.UNKNOWN:
            return "INCOMPLETE"
        return "PASS"

    def as_dict(self) -> dict[str, object]:
        return {
            "number": self.number,
            "verdict": self.verdict,
            "length": self.strength.length,
            "score": self.strength.score,
            "log10_guesses": round(self.strength.log10_guesses, 1),
            "patterns": list(self.strength.patterns),
            "breach": self.breach.status.value if self.breach else "skipped",
            "breach_count": self.breach.count if self.breach else None,
            "problems": self.problems,
        }

    def as_text(self) -> str:
        s = self.strength
        lines = [
            f"Password #{self.number} ({s.length} characters): {self.verdict}",
            f"  Strength     {s.score}/4 ({LABELS[s.score]}), ~10^{s.log10_guesses:.0f} guesses",
            f"  Login form   {humanize(s.seconds_to_crack(ONLINE_RATE))} (10 guesses/s)",
            f"  Stolen hash  {humanize(s.seconds_to_crack(OFFLINE_FAST_RATE))}"
            " (100 billion guesses/s)",
            f"  Breaches     {self._breach_text()}",
        ]
        lines += [f"  - {note}" for note in [*self.problems, *s.advice]]
        return "\n".join(lines)

    def _breach_text(self) -> str:
        if self.breach is None:
            return "skipped (--offline)"
        if self.breach.status is BreachStatus.UNKNOWN:
            return f"could not check ({self.breach.detail})"
        if self.breach.status is BreachStatus.FOUND:
            return f"found {self.breach.count:,} times"
        return "not found"


def humanize(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    units = (("year", 31_557_600), ("day", 86_400), ("hour", 3_600), ("minute", 60), ("second", 1))
    name, size = next((name, size) for name, size in units if seconds >= size)
    amount = seconds / size
    if name == "year" and amount > 1_000_000:
        return "over a million years"
    rounded = round(amount)
    return f"{rounded:,} {name}{'' if rounded == 1 else 's'}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passaudit",
        description="Audit password strength and check for known breaches.",
        epilog="Exit codes: 0 all pass, 1 any fail, 2 usage error, 3 breach check unavailable.",
        allow_abbrev=False,
    )
    parser.add_argument("--stdin", action="store_true", help="read one password per line")
    parser.add_argument("--offline", action="store_true", help="skip the breach check")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--min-length", type=int, default=DEFAULT_MIN_LENGTH, metavar="N")
    parser.add_argument(
        "--wordlist", type=Path, metavar="FILE", help="extra ranked wordlist, such as rockyou.txt"
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def read_passwords(from_stdin: bool) -> list[str]:
    if from_stdin:
        lines = (line.rstrip("\r\n") for line in sys.stdin)
        return [line for line in lines if line]
    entered = getpass.getpass("Password to audit (hidden): ")
    return [entered] if entered else []


def main(argv: Sequence[str] | None = None) -> int:
    args, extra = build_parser().parse_known_args(argv)
    if extra:
        # argparse's own error would print the argument, which may be a password.
        print("passaudit: unexpected argument. Passwords are typed at the prompt.", file=sys.stderr)
        return EXIT_USAGE

    try:
        words = load_words(args.wordlist) if args.wordlist else bundled_words()
    except OSError as error:
        print(f"passaudit: cannot read wordlist: {error.strerror}", file=sys.stderr)
        return EXIT_USAGE

    try:
        passwords = read_passwords(args.stdin)
    except (EOFError, KeyboardInterrupt):
        passwords = []
    if not passwords:
        print("passaudit: no password given", file=sys.stderr)
        return EXIT_USAGE

    reports = [
        Report(
            number=number,
            strength=estimate(password, words),
            breach=None if args.offline else breach.check(password),
            min_length=args.min_length,
        )
        for number, password in enumerate(passwords, start=1)
    ]

    if args.json:
        print(json.dumps([report.as_dict() for report in reports], indent=2))
    else:
        print("\n\n".join(report.as_text() for report in reports))

    verdicts = {report.verdict for report in reports}
    if "FAIL" in verdicts:
        return EXIT_FAIL
    return EXIT_INCOMPLETE if "INCOMPLETE" in verdicts else EXIT_PASS


if __name__ == "__main__":
    raise SystemExit(main())
