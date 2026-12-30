"""Command line interface. Events go to standard output, messages to standard error."""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import os
import signal
import socket
import sqlite3
import sys
from collections.abc import Callable, Sequence
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

from minisiem import __version__
from minisiem.collect import Collector, open_socket
from minisiem.health import judge, load_health
from minisiem.reader import Summary, read_events
from minisiem.schema import SchemaError, time
from minisiem.search import Query, search
from minisiem.sources import SettingsError, Source, load_sources
from minisiem.storage import WrongFile, add, open_database, prune

EXIT_OK = 0
EXIT_NOT_OK = 1
EXIT_USAGE = 2
EXIT_FAILED = 3

MEGABYTE = 1_000_000

HEALTH_TABLE = "{:<20} {:<8} {:>12} {:>9} {:>9}  {:<20}  {}"
HEALTH_TITLES = ("SOURCE", "STATE", "STORED", "REFUSED", "LOST", "LAST EVENT (UTC)", "WHY")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisiem",
        description="Keep the events of many programs in one place, and search them.",
        epilog="Exit codes: 0 everything is fine, 1 some lines are no events, or a source is not "
        "healthy, 2 usage error, 3 it did not work.",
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

    to_collect = commands.add_parser(
        "collect",
        help="read logs all the time",
        description="Read log files, syslog and JSON lines from the network, and store them until "
        "Ctrl+C. The settings are a TOML file. The README shows one.",
        allow_abbrev=False,
    )
    to_collect.add_argument(
        "--config", type=Path, required=True, metavar="FILE", help="the settings of the sources"
    )
    for command in (to_add, to_collect):
        command.add_argument(
            "--max-mb",
            type=whole_number(1, 1_000_000),
            default=10_000,
            metavar="N",
            help="refuse new events when the database has this size (default: %(default)s)",
        )

    to_health = commands.add_parser(
        "health",
        help="show if every source works",
        description="Show the sources of 'collect'. The exit code is 1 if one of them is not ok.",
        allow_abbrev=False,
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
    for command in (to_add, to_collect, to_health, to_search, to_prune):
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
        if args.command == "collect":
            return collect(args.config, args.db, args.max_mb * MEGABYTE)
        with closing(open_database(args.db, create=args.command == "add")) as db:
            if args.command == "add":
                return add_files(db, args.files, args.max_mb * MEGABYTE)
            if args.command == "health":
                return show_health(db)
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
            code = EXIT_NOT_OK
    return code


def collect(config: Path, database: Path, max_bytes: int) -> int:
    try:
        sources = load_sources(config)
    except SettingsError as error:
        say(str(error))
        return EXIT_USAGE
    inputs: list[tuple[Source, socket.socket | None]] = []
    # Two collectors would store every line of a file twice. Not a lock on the database itself,
    # because SQLite has its own locks there. Linux removes the lock when the program ends.
    lock = os.open(f"{database}-collector", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            say(f"another collector already writes to {str(database)!a}")
            return EXIT_FAILED
        for source in sources:
            try:
                inputs.append((source, None if source.kind == "file" else open_socket(source)))
            except OSError as error:
                say(f"[{source.name}] cannot listen on {source.describe()}: {error.strerror}")
                return EXIT_FAILED
        with closing(open_database(database, create=True)) as db:
            asyncio.run(collect_until_signal(Collector(inputs, db, max_bytes, now, say), inputs))
    finally:
        for _, sock in inputs:
            if sock is not None:
                sock.close()
        os.close(lock)
    say("stopped")
    return EXIT_OK


async def collect_until_signal(
    collector: Collector, inputs: Sequence[tuple[Source, socket.socket | None]]
) -> None:
    stop = asyncio.Event()
    # Ctrl+C is SIGINT. kill, systemd and docker use SIGTERM.
    for number in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    # Only now, because somebody who reads this may stop the program right away.
    for source, sock in inputs:
        # Port 0 is "any free port", so ask which one it is.
        port = f" (port {sock.getsockname()[1]})" if sock is not None and not source.port else ""
        say(f"[{source.name}] reading {source.format} from {source.describe()!a}{port}")
    await collector.run(stop)


def show_health(db: sqlite3.Connection) -> int:
    found = load_health(db)
    if not found:
        say("no source has ever been collected into this database")
        return EXIT_NOT_OK
    code = EXIT_OK
    lines = [HEALTH_TABLE.format(*HEALTH_TITLES)]
    for name, health in found.items():
        verdict = judge(health, now())
        if verdict.state != "ok":
            code = EXIT_NOT_OK
        # Linux counts lost datagrams. For a file and for TCP, there is no such number.
        lost = f"{health.lost:,}" if health.reads.startswith("udp") else "-"
        lines.append(
            HEALTH_TABLE.format(
                name,
                verdict.state,
                f"{health.stored:,}",
                f"{health.refused:,}",
                lost,
                health.last_event[:19].replace("T", " ") or "never",
                verdict.why,
            ).rstrip()
        )
    print("\n".join(lines))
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
