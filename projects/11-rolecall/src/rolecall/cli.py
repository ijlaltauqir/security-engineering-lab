"""Command line interface. It reads one file, and never contacts AWS."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from rolecall import __version__
from rolecall.account import Account, parse_account
from rolecall.reader import ExportError, parse_json
from rolecall.show import describe, printable

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

LARGEST_FILE = 200_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rolecall",
        description="Say who can do what in an AWS account. It reads a file that you have saved "
        "with 'aws iam get-account-authorization-details', and never contacts AWS.",
        epilog="Exit codes: 0 the whole account was read, 2 usage error, 3 the file cannot be "
        "used, or something could be missing in it.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser(
        "show",
        help="print all users, groups and roles with their policies",
        description="Check the file, and print all users, groups and roles with their policies.",
        allow_abbrev=False,
    )
    show.add_argument("file", metavar="FILE", help="the saved account, or - for standard input")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if sys.stdout is None:  # closed with >&-. Then print() does nothing, and nobody notices
        return fail("cannot write the result: standard output is closed")
    # A name can have letters that this terminal does not know. This must not end the program.
    sys.stdout.reconfigure(errors="backslashreplace")
    try:
        account = read_account(args.file)
    except OSError as error:
        return fail(f"cannot read '{args.file}': {error.strerror}")
    except ExportError as error:
        return fail(f"cannot use '{args.file}': {error}")
    try:
        for line in describe(account):
            print(line)
        sys.stdout.flush()  # now, while an error can still be reported
    except OSError as error:
        # Python writes what is left in its buffer when it exits. That would fail again, so the
        # rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the result: {error.strerror}")
    for warning in account.warnings:
        say(f"warning: {warning}")
    return EXIT_INCOMPLETE if account.warnings else EXIT_OK


def read_account(path: str) -> Account:
    if path == "-":
        if sys.stdin is None:  # closed with <&-
            raise ExportError("standard input is closed")
        data = sys.stdin.buffer.read(LARGEST_FILE + 1)
    else:
        with open(path, "rb") as file:
            data = file.read(LARGEST_FILE + 1)
    if len(data) > LARGEST_FILE:
        raise ExportError(f"more than {LARGEST_FILE:,} bytes")
    return parse_account(parse_json(data))


def fail(message: str) -> int:
    say(message)
    return EXIT_INCOMPLETE


def say(message: str) -> None:
    # If standard error is closed (2>&-), it is None, and print() would write into the result.
    if sys.stderr is not None:
        print(f"rolecall: {printable(message)}", file=sys.stderr)
