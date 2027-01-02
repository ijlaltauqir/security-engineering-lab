"""Command line interface. It reads one file, and never contacts AWS."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Iterable, Sequence

from rolecall import __version__
from rolecall.account import Account, parse_account
from rolecall.find import find_identity, find_statements
from rolecall.match import FIELDS_OF_AN_ARN, Request
from rolecall.reader import ExportError, parse_json
from rolecall.show import describe, describe_statements, printable

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

LARGEST_FILE = 200_000_000
LONGEST_ARN = 2048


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
    statements = commands.add_parser(
        "statements",
        help="print all statements that are about one request",
        description="Print all statements that are about one request: WHO does ACTION to RESOURCE. "
        "This is not yet an answer to 'may he do this?'.",
        allow_abbrev=False,
    )
    for command in (show, statements):
        command.add_argument(
            "file", metavar="FILE", help="the saved account, or - for standard input"
        )
    statements.add_argument("who", metavar="WHO", help="user/NAME, role/NAME, or the ARN of one")
    statements.add_argument("action", metavar="ACTION", type=action, help="such as s3:GetObject")
    statements.add_argument(
        "resource",
        metavar="RESOURCE",
        type=resource,
        help="an ARN, or '*' for an action that has no resource, such as s3:ListAllMyBuckets",
    )
    return parser


def action(text: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]+:[A-Za-z0-9]+", text):
        raise argparse.ArgumentTypeError(f"'{text}' is not one action, such as s3:GetObject")
    return text


def resource(text: str) -> str:
    # With a star, it would be a question about many resources, and they can have many answers.
    complete = text.startswith("arn:") and text.count(":") >= FIELDS_OF_AN_ARN - 1
    if text != "*" and (not complete or "*" in text or "?" in text or len(text) > LONGEST_ARN):
        raise argparse.ArgumentTypeError(
            f"'{text}' is not the ARN of one resource, such as arn:aws:s3:::shop/logo.png"
        )
    return text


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
    lines: Iterable[str] = describe(account)
    if args.command == "statements":
        who = find_identity(account, args.who)
        if who is None:
            # Not "nothing fits". This would look like an answer about somebody.
            say(f"'{args.who}' is not a user or role in '{args.file}'")
            return EXIT_USAGE
        request = Request(who, args.action, args.resource)
        lines = describe_statements(request, find_statements(account, request))
    try:
        for line in lines:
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
