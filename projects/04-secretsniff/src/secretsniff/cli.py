"""Command line interface.

The output says where a secret is, never what it is. It often ends in the log of a build
server, and there a printed secret would leak a second time.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from secretsniff import __version__
from secretsniff.baseline import Baseline, BaselineError, load_baseline, new_baseline
from secretsniff.files import read_limited, read_listed
from secretsniff.git import GitError
from secretsniff.history import list_history, list_staged, read_object, start_reader
from secretsniff.ignore import BadPattern, parse_pattern
from secretsniff.report import EXIT_INCOMPLETE, Report
from secretsniff.rules import Rule, RuleError, builtin_rules, load_rules
from secretsniff.tree import list_files

MEGABYTE = 1_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsniff",
        description="Find leaked passwords, tokens and keys.",
        epilog="Exit codes: 0 no new secret, 1 new secret found, 2 usage error or a mistake in "
        "the rules or the baseline, 3 something could not be read or written.",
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
    staged = commands.add_parser(
        "staged",
        help="report every secret in the next commit, for a pre-commit hook",
        description="Reads the files as 'git add' stored them, and only the ones that the next "
        "commit changes. Prints the place and the kind of every secret, but never the secret.",
        allow_abbrev=False,
    )
    # Git knows the repository, so there is no path. A list of only these files as the new
    # baseline would lose everything else in it, so there is no --write-baseline.
    staged.set_defaults(path=".", write_baseline=None)
    add_scan_options(staged)
    add_folder_options(staged, write_baseline=False)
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
    parser.add_argument(
        "--no-allow",
        action="store_true",
        help="also report secrets with a comment such as 'secretsniff:allow generic-secret'. "
        "For code of somebody else, because the comments are part of it",
    )
    parser.add_argument(
        "--format",
        choices=["text", "sarif"],
        default="text",
        help="sarif is JSON for GitHub and for editors (default: text)",
    )


def add_folder_options(parser: argparse._ActionsContainer, write_baseline: bool = True) -> None:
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
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument(
        "--baseline",
        type=parse_baseline,
        metavar="JSON",
        help="do not report the known secrets in this file",
    )
    if write_baseline:
        baseline.add_argument(
            "--write-baseline",
            type=parse_new_baseline,
            metavar="JSON",
            help="report every secret, and write them to this file as known secrets",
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


def parse_baseline(path: str) -> Baseline:
    try:
        return load_baseline(path)
    except BaselineError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def parse_new_baseline(path: str) -> Baseline:
    try:
        return new_baseline(path)
    except BaselineError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def parse_size(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 1000):
        raise argparse.ArgumentTypeError("must be a whole number from 1 to 1000")
    return int(text) * MEGABYTE


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    is_scan = args.command == "scan"
    is_folder = os.path.isdir(args.path)
    if is_scan and not is_folder:
        for name in ("ignore", "no_gitignore", "show_skipped", "baseline", "write_baseline"):
            if getattr(args, name):
                parser.error(f"--{name.replace('_', '-')} needs a folder")
    # A file name can have a letter that the terminal does not know. That must not be a crash.
    sys.stdout.reconfigure(errors="backslashreplace")

    report = Report(
        args.rules or builtin_rules(),
        root=args.path if is_scan and is_folder else ".",
        once=args.command == "history",
        baseline=args.baseline,
        new_baseline=args.write_baseline,
        comments=not args.no_allow,
        sarif=args.format == "sarif",
    )
    try:
        if not is_scan:
            scan_versions(args, report)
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


def scan_versions(args: argparse.Namespace, report: Report) -> None:
    """Scan every version of every file in the history, or in the next commit."""
    is_staged = args.command == "staged"
    try:
        history = list_staged(args.ignore) if is_staged else list_history(args.path, args.ignore)
        for reason in history.problems:
            report.problem(args.path, reason)
        with start_reader(None if is_staged else args.path) as reader:
            for version in history.versions:
                commit = version.commit[:12]  # enough for Git to find it
                try:
                    content = read_object(reader, version.object_id, args.max_size)
                except OSError as error:
                    place = [part for part in (commit, version.path) if part]
                    report.problem(":".join(place), error.strerror)
                    continue
                if version.path is None:
                    report.scan_message(commit, content)
                else:
                    report.scan(version.path, content, commit)
    except GitError as error:
        report.problem(args.path, str(error))
        return
    report.skipped(list(history.skipped.items()), args.show_skipped)
    # A commit that only deletes files is normal, and must not be stopped.
    if not report.count["files"] and not is_staged:
        report.problem(args.path, "there is no file to scan")


if __name__ == "__main__":
    raise SystemExit(main())
