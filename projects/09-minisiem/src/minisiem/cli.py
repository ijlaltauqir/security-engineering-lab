"""Command line interface. Events go to standard output, messages to standard error."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from minisiem import __version__
from minisiem.reader import Summary, read_events
from minisiem.schema import SchemaError, time
from minisiem.search import Query, search
from minisiem.storage import WrongFile, add, open_database, prune

EXIT_OK = 0
EXIT_BAD_LINES = 1
EXIT_USAGE = 2
EXIT_FAILED = 3

MEGABYTE = 1_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisiem",
        description="Keep the events of many programs in one place, and search them.",
        epilog="Exit codes: 0 everything is fine, 1 stored, but some lines are no events, 2 usage "
        "error, 3 it did not work.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    to_add = commands.add_parser(
        "add",
        help="store events",
        description="Store the events of a file. Each line is one event as JSON, with the names of "
        "the Elastic Common Schema. The database is created if it does not exist.",
        allow_abbrev=False,
    )
    to_add.add_argument("files", type=Path, nargs="+", metavar="FILE", help="a file with events")
    to_add.add_argument(
        "--max-mb",
        type=whole_number(1, 1_000_000),
        default=10_000,
        metavar="N",
        help="refuse new events when the database has this size (default: %(default)s)",
    )

    to_search = commands.add_parser(
        "search",
        help="find events",
        description="Print the events that fit all of the conditions, the newest one first.",
        allow_abbrev=False,
    )
    to_search.add_argument(
        "words",
        nargs="*",
        metavar="WORD",
        help="a word that is somewhere in the event, several words in this order "
        "('failed password'), or the beginning of a word ('fail*')",
    )
    to_search.add_argument(
        "--where",
        type=condition,
        action="append",
        default=[],
        metavar="FIELD=VALUE",
        help="this field has exactly this value. Use it again for more fields",
    )
    to_search.add_argument("--since", type=moment, metavar="TIME", help="2026-12-30T18:00:00Z")
    to_search.add_argument("--until", type=moment, metavar="TIME", help="only before this time")
    to_search.add_argument(
        "--limit",
        type=whole_number(1, 100_000),
        default=100,
        metavar="N",
        help="print only the newest ones (default: %(default)s)",
    )

    to_prune = commands.add_parser(
        "prune",
        help="delete old events",
        description="Delete all events that arrived more than some days ago. Nobody can get them "
        "back.",
        allow_abbrev=False,
    )
    # No default, because this deletes something.
    to_prune.add_argument(
        "--days", type=whole_number(1, 36_500), required=True, metavar="N", help="keep this many"
    )
    for command in (to_add, to_search, to_prune):
        command.add_argument(
            "--db", type=Path, required=True, metavar="FILE", help="the SQLite database"
        )
    return parser


def whole_number(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        # Not int() alone. It also takes " 1_0 ", and digits of other scripts.
        if value.isascii() and value.isdigit() and low <= int(value) <= high:
            return int(value)
        raise argparse.ArgumentTypeError(f"must be a whole number from {low} to {high}")

    return parse


def condition(argument: str) -> tuple[str, str]:
    name, equals, value = argument.partition("=")
    if not equals:
        raise argparse.ArgumentTypeError("must be FIELD=VALUE, such as user.name=root")
    return name, value


def moment(argument: str) -> str:
    try:
        return time(argument)
    except SchemaError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with closing(open_database(args.db, create=args.command == "add")) as db:
            if args.command == "add":
                return add_files(db, args.files, args.max_mb * MEGABYTE)
            if args.command == "search":
                query = Query(args.words, args.where, args.since, args.until, args.limit)
                return print_events(db, query)
            return delete_old(db, args.days)
    except (sqlite3.Error, WrongFile) as error:
        say(f"cannot use the database {str(args.db)!a}: {error}")
    except OSError as error:
        say(f"cannot use the database {str(args.db)!a}: {error.strerror}")
    return EXIT_FAILED


def add_files(db: sqlite3.Connection, files: Sequence[Path], max_bytes: int) -> int:
    code = EXIT_OK
    for path in files:
        summary = Summary()
        try:
            with open(path, "rb") as file:
                count = add(db, read_events(file, summary, now), max_bytes)
        except OSError as error:
            say(f"cannot read {str(path)!a}: {error.strerror}. Nothing of it is stored")
            return EXIT_FAILED
        say(f"{str(path)!a}: {count:,} events stored")
        for number, reason in summary.problems:
            say(f"{str(path)!a}: line {number}: {reason}")
        if summary.bad:
            say(f"{str(path)!a}: lines that are NOT stored: {summary.bad:,}")
            code = EXIT_BAD_LINES
    return code


def print_events(db: sqlite3.Connection, query: Query) -> int:
    try:
        result = search(db, query)
    except SchemaError as error:
        say(str(error))
        return EXIT_USAGE
    try:
        for event in result.events:
            print(json.dumps(event))
        sys.stdout.flush()
    except BrokenPipeError:
        # "minisiem search | head" has seen enough. Without this, Python tries to write the rest
        # when it ends, and complains.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    if not result.events:
        say("no such event")
    if result.more:
        say(f"there are more. These are the newest {query.limit:,}. Use --limit or --until")
    return EXIT_OK


def delete_old(db: sqlite3.Connection, days: int) -> int:
    pruned = prune(db, before=now() - timedelta(days=days))
    say(f"{pruned.events:,} events deleted")
    if not pruned.gone:
        say("another program is reading, so a copy is still in the -wal file. Try it again later")
        return EXIT_FAILED
    return EXIT_OK


def now() -> datetime:
    return datetime.now(UTC)


def say(message: str) -> None:
    # If standard error is closed (2>&-), it is None, and print() would use standard output.
    if sys.stderr is not None:
        print(f"minisiem: {message}", file=sys.stderr)
