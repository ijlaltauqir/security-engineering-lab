"""Command line interface.

The output says where a secret is, never what it is. It often ends in the log of a build
server, and there a printed secret would leak a second time.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from collections.abc import Sequence

from secretsniff import __version__
from secretsniff.engine import Finding, find_secrets
from secretsniff.files import read_limited, read_listed, to_text
from secretsniff.ignore import BadPattern, parse_pattern
from secretsniff.rules import Rule, RuleError, builtin_rules, load_rules
from secretsniff.tree import GitError, list_files

EXIT_OK = 0
EXIT_FOUND = 1  # Python also exits with 1 when it crashes, so a crash is never a pass
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

MEGABYTE = 1_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsniff",
        description="Find leaked passwords, tokens and keys.",
        epilog="Exit codes: 0 no secret found, 1 secret found, 2 usage error or a mistake in "
        "the rules, 3 something could not be read.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan",
        help="report every secret in a file or folder",
        description="Prints the place and the kind of every secret, but never the secret.",
        allow_abbrev=False,
    )
    scan.add_argument("path", metavar="PATH", help="a file or a folder. Use - for standard input")
    scan.add_argument(
        "--rules",
        type=parse_rules_file,
        metavar="TOML",
        help="use the rules in this file in place of the built-in rules",
    )
    scan.add_argument(
        "--max-size",
        type=parse_size,
        default=10 * MEGABYTE,
        metavar="MB",
        help="a larger file is an error, because it is not scanned (default: 10)",
    )
    folders = scan.add_argument_group("only for folders")
    folders.add_argument(
        "--ignore",
        type=parse_ignore,
        action="append",
        default=[],
        metavar="PATTERN",
        help="do not scan these files, for example 'docs/*.html' or '**/*.svg'. Can be repeated",
    )
    folders.add_argument(
        "--no-gitignore",
        action="store_true",
        help="do not ask Git for the list of files, and also scan what it ignores",
    )
    folders.add_argument(
        "--show-skipped", action="store_true", help="name every file that was not scanned"
    )
    return parser


def parse_rules_file(path: str) -> list[Rule]:
    try:
        return load_rules(path)
    except RuleError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def parse_ignore(text: str) -> list[str]:
    try:
        return parse_pattern(text)
    except BadPattern as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def parse_size(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 1000):
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 1000")
    return int(text) * MEGABYTE


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    is_folder = os.path.isdir(args.path)
    if not is_folder and (args.ignore or args.no_gitignore or args.show_skipped):
        parser.error("--ignore, --no-gitignore and --show-skipped need a folder")
    # A file name can have a letter that the terminal does not know. That must not be a crash.
    sys.stdout.reconfigure(errors="backslashreplace")

    report = Report(args.rules or builtin_rules())
    try:
        if is_folder:
            scan_folder(args, report)
        else:
            scan_one(args, report)
        return report.finish()
    except OSError as error:  # errors from reading are caught before, so this is the output
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        report.note(f"cannot write the result: {error.strerror}")
        return EXIT_INCOMPLETE


def scan_one(args: argparse.Namespace, report: Report) -> None:
    name = "<stdin>" if args.path == "-" else args.path
    try:
        if args.path == "-":
            content = read_limited(sys.stdin.buffer, args.max_size)
        else:
            with open(args.path, "rb") as stream:
                content = read_limited(stream, args.max_size)
    except OSError as error:
        report.problem(name, error.strerror)
    else:
        report.scan(name, content)


def scan_folder(args: argparse.Namespace, report: Report) -> None:
    try:
        listing = list_files(args.path, args.ignore, use_git=not args.no_gitignore)
    except GitError as error:
        report.problem(args.path, f"{error}. --no-gitignore works without Git")
        return
    for path, reason in listing.problems:
        report.problem(path, reason)
    for path in listing.files:
        try:
            content = read_listed(path, args.max_size)
        except OSError as error:
            report.problem(path, error.strerror)
        else:
            report.scan(path, content)

    if args.show_skipped:
        for path, reason in listing.skipped:
            report.note(f"not scanned: {report.name(path)[0]}: {reason}")
    if listing.skipped:
        reasons = Counter(reason for _, reason in listing.skipped)
        parts = [f"{reason} {count:,}" for reason, count in reasons.most_common()]
        report.note(f"not scanned: {', '.join(parts)}")
    if not listing.files:
        # For example a folder that .gitignore covers. A scan of nothing is not a pass.
        report.problem(args.path, "there is no file to scan")


class Report:
    """Prints what was found, and counts what was looked at."""

    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self.count: Counter[str] = Counter()

    def scan(self, path: str, content: bytes) -> None:
        text = to_text(content)
        self.count["files"] += 1
        self.count["binary"] += "\0" in text
        self.count["lines"] += text.count("\n") + (text != "" and not text.endswith("\n"))
        name, in_the_name = self.name(path)
        for found in in_the_name:
            self._found(f"{name}: in the file name", found)
        for found in find_secrets(text, self.rules):
            self._found(f"{name}:{found.line}:{found.column}", found)

    def _found(self, place: str, found: Finding) -> None:
        self.count["secrets"] += 1
        print(f"{place}: {found.rule.description} ({found.rule.id}), entropy {found.entropy:.1f}")

    def name(self, path: str) -> tuple[str, list[Finding]]:
        """Make a file name safe to print, and find the secrets in it.

        Whoever made the file chose the name. A line break in it could fake a line of this
        report, and an escape code could hide one.
        """
        name = "".join(char if char.isprintable() else repr(char)[1:-1] for char in path)
        found = find_secrets(name, self.rules)
        if found:
            # Without everything behind it. A rule may match only the start of a long secret.
            name = name[: found[0].column - 1] + "[redacted]"
        return name, found

    def problem(self, path: str, reason: str | None) -> None:
        self.count["problems"] += 1
        self.note(f"cannot scan {self.name(path)[0]}: {self.name(reason or 'unknown error')[0]}")

    def note(self, message: str) -> None:
        print(f"secretsniff: {message}", file=sys.stderr)

    def finish(self) -> int:
        sys.stdout.flush()  # now, while an error can still be reported
        self.count["rules"] = len(self.rules)
        names = ("files", "binary", "lines", "rules", "secrets")
        self.note(", ".join(f"{name} {self.count[name]:,}" for name in names))
        if self.count["problems"]:
            return EXIT_INCOMPLETE
        return EXIT_FOUND if self.count["secrets"] else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
