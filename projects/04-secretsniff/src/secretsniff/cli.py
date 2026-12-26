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
from secretsniff.git import GitError
from secretsniff.history import list_history, read_object, start_reader
from secretsniff.ignore import BadPattern, parse_pattern
from secretsniff.rules import Rule, RuleError, builtin_rules, load_rules
from secretsniff.tree import list_files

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
    add_scan_options(scan)
    folders = scan.add_argument_group("only for folders")
    add_folder_options(folders)
    folders.add_argument(
        "--no-gitignore",
        action="store_true",
        help="do not ask Git for the list of files, and also scan what it ignores",
    )
    history = commands.add_parser(
        "history",
        help="report every secret in all commits of a Git repository",
        description="Reads every version of every file, in all branches and tags. Prints each "
        "secret once, with the commit that brought it in, but never the secret.",
        allow_abbrev=False,
    )
    history.add_argument(
        "path", metavar="FOLDER", help="a Git repository. It is scanned as a whole"
    )
    add_scan_options(history)
    add_folder_options(history)
    return parser


def add_scan_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rules",
        type=parse_rules_file,
        metavar="TOML",
        help="use the rules in this file in place of the built-in rules",
    )
    parser.add_argument(
        "--max-size",
        type=parse_size,
        default=10 * MEGABYTE,
        metavar="MB",
        help="a larger file is an error, because it is not scanned (default: 10)",
    )


def add_folder_options(parser: argparse._ActionsContainer) -> None:
    parser.add_argument(
        "--ignore",
        type=parse_ignore,
        action="append",
        default=[],
        metavar="PATTERN",
        help="do not scan these files, for example 'docs/*.html' or '**/*.svg'. Can be repeated",
    )
    parser.add_argument(
        "--show-skipped", action="store_true", help="name every file that was not scanned"
    )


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
    is_history = args.command == "history"
    is_folder = os.path.isdir(args.path)
    if not is_folder and not is_history and (args.ignore or args.no_gitignore or args.show_skipped):
        parser.error("--ignore, --no-gitignore and --show-skipped need a folder")
    # A file name can have a letter that the terminal does not know. That must not be a crash.
    sys.stdout.reconfigure(errors="backslashreplace")

    report = Report(args.rules or builtin_rules(), once=is_history)
    try:
        if is_history:
            scan_history(args, report)
        elif is_folder:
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

    report.skipped(listing.skipped, args.show_skipped)
    if not listing.files:
        # For example a folder that .gitignore covers. A scan of nothing is not a pass.
        report.problem(args.path, "there is no file to scan")


def scan_history(args: argparse.Namespace, report: Report) -> None:
    try:
        history = list_history(args.path, args.ignore)
        for reason in history.problems:
            report.problem(args.path, reason)
        with start_reader(args.path) as reader:
            for version in history.versions:
                commit = version.commit[:12]  # enough for Git to find it
                try:
                    content = read_object(reader, version.object_id, args.max_size)
                except OSError as error:
                    place = commit if version.path is None else f"{commit}:{version.path}"
                    report.problem(place, error.strerror)
                    continue
                if version.path is None:
                    report.scan_message(commit, content)
                else:
                    report.scan(version.path, content, f"{commit}:")
    except GitError as error:
        report.problem(args.path, str(error))
        return
    report.skipped(list(history.skipped.items()), args.show_skipped)
    if not report.count["files"]:
        report.problem(args.path, "there is no file to scan")


class Report:
    """Prints what was found, and counts what was looked at."""

    def __init__(self, rules: list[Rule], once: bool) -> None:
        self.rules = rules
        self.once = once  # report a secret only at the first place
        self.known: set[bytes] = set()  # the fingerprints of the reported secrets
        self.count: Counter[str] = Counter()

    def scan(self, path: str, content: bytes, before: str = "") -> None:
        text = to_text(content)
        self.count["files"] += 1
        self.count["binary"] += "\0" in text
        self.count["lines"] += text.count("\n") + (text != "" and not text.endswith("\n"))
        name, in_the_name = self.name(path)
        for found in in_the_name:
            self._found(f"{before}{name}: in the file name", found)
        for found in find_secrets(text, self.rules):
            self._found(f"{before}{name}:{found.line}:{found.column}", found)

    def scan_message(self, commit: str, content: bytes) -> None:
        """Scan the message of a commit. The lines before the first empty line are for Git."""
        self.count["commits"] += 1
        for found in find_secrets(to_text(content.partition(b"\n\n")[2]), self.rules):
            self._found(f"{commit}: in line {found.line} of the commit message", found)

    def _found(self, place: str, found: Finding) -> None:
        if self.once and found.fingerprint in self.known:
            return
        self.known.add(found.fingerprint)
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

    def skipped(self, files: list[tuple[str, str]], show: bool) -> None:
        if show:
            for path, reason in files:
                self.note(f"not scanned: {self.name(path)[0]}: {reason}")
        if files:
            reasons = Counter(reason for _, reason in files)
            parts = [f"{reason} {count:,}" for reason, count in reasons.most_common()]
            self.note(f"not scanned: {', '.join(parts)}")

    def problem(self, path: str, reason: str | None) -> None:
        self.count["problems"] += 1
        self.note(f"cannot scan {self.name(path)[0]}: {self.name(reason or 'unknown error')[0]}")

    def note(self, message: str) -> None:
        print(f"secretsniff: {message}", file=sys.stderr)

    def finish(self) -> int:
        sys.stdout.flush()  # now, while an error can still be reported
        self.count["rules"] = len(self.rules)
        names = ["files", "binary", "lines", "rules", "secrets"]
        if self.count["commits"]:
            names.insert(0, "commits")
        self.note(", ".join(f"{name} {self.count[name]:,}" for name in names))
        if self.count["problems"]:
            return EXIT_INCOMPLETE
        return EXIT_FOUND if self.count["secrets"] else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
