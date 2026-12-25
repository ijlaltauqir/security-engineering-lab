"""Command line interface.

Text from the log is never printed as it is. In JSON and in the reports a user name with
terminal codes or HTML in it is escaped, so it cannot hide or fake output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, date, datetime
from typing import BinaryIO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from loghunter import __version__
from loghunter.config import Config, ConfigError, load_config
from loghunter.detect import Limits, detect
from loghunter.reader import Summary, read_events
from loghunter.report import as_json, as_text, describe, make_report, text_summary
from loghunter.sshd import Event
from loghunter.timestamps import LogClock
from loghunter.webpage import as_html

EXIT_OK = 0
EXIT_ATTACK = 1  # Python also exits with 1 when it crashes, so a crash is never a pass
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

FORMATS = {"text": as_text, "json": as_json, "html": as_html}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghunter",
        description="Find attacks in OpenSSH logs.",
        epilog="Exit codes: 0 the whole log was understood and no attack was found, "
        "1 attack found, 2 usage error, 3 a part of the log could not be read or trusted. "
        "With 3, attacks that were found are still printed.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    detector = commands.add_parser(
        "detect",
        parents=[log_options()],
        help="report every attack in the log",
        description="Finds brute force, password spraying, and logins after many failures.",
        allow_abbrev=False,
    )
    detector.add_argument(
        "--config",
        type=parse_config,
        default=Config(Limits(), allowlist=()),
        metavar="FILE",
        help="TOML file with limits and an allowlist. Never read without this option",
    )
    detector.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="of the report (default: text). HTML is one page without scripts or other files",
    )
    commands.add_parser(
        "events",
        parents=[log_options()],
        help="print every login event as one line of JSON",
        description="Shows what loghunter understands of a log, without judging it.",
        allow_abbrev=False,
    )
    return parser


def log_options() -> argparse.ArgumentParser:
    """The options that every command has."""
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument(
        "log",
        metavar="FILE",
        help="auth.log, or the output of journalctl with -o json, short or short-iso. "
        "Use - for standard input",
    )
    options.add_argument(
        "--ends",
        type=parse_day,
        metavar="YYYY-MM-DD",
        help="last day in the log, to find the year of lines without one (default: today)",
    )
    options.add_argument(
        "--timezone",
        type=parse_zone,
        metavar="NAME",
        help="zone of lines without one, such as Asia/Karachi (default: of this computer)",
    )
    return options


def parse_day(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a date such as 2026-12-31") from None


def parse_zone(text: str) -> ZoneInfo:
    try:
        return ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError, OSError):  # OSError: "America" is a folder
        raise argparse.ArgumentTypeError("unknown time zone") from None


def parse_config(path: str) -> Config:
    try:
        return load_config(path)
    except ConfigError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    clock = LogClock.ending(args.ends, args.timezone)
    summary = Summary()
    try:
        log = open_log(args.log)
    except OSError as error:
        return fail(f"cannot read {args.log!r}: {error.strerror}", EXIT_INCOMPLETE)
    try:
        with log as stream:
            events = read_events(stream, clock, summary)
            if args.command == "detect":
                return print_report(args, events, summary)
            return print_events(events, summary)
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"stopped after {summary.lines:,} lines: {error.strerror}", EXIT_INCOMPLETE)


def open_log(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def print_events(events: Iterable[Event], summary: Summary) -> int:
    for event in events:
        print(json.dumps(event_as_dict(event)))
    sys.stdout.flush()  # now, while an error can still be reported
    # On stderr, so that the output stays pure JSON.
    for line in describe(summary):
        print(f"loghunter: {line}", file=sys.stderr)
    return EXIT_OK if summary.complete else EXIT_INCOMPLETE


def event_as_dict(event: Event) -> dict[str, object]:
    return {**vars(event), "time": event.time.isoformat(), "address": str(event.address)}


def print_report(args: argparse.Namespace, events: Iterable[Event], summary: Summary) -> int:
    limits, allowlist = args.config.limits, args.config.allowlist
    # First of all, because the summary is complete only after the last event was read.
    attacks = detect(events, limits, allowlist)
    name = "standard input" if args.log == "-" else args.log
    report = make_report(name, datetime.now(UTC), limits, summary, attacks)
    print(FORMATS[args.format](report))
    sys.stdout.flush()
    if args.format != "text":
        # This report goes to a file or a program. A person should still see the result.
        print(text_summary(report), file=sys.stderr)
    if not summary.complete:
        return EXIT_INCOMPLETE
    return EXIT_ATTACK if report.alerts else EXIT_OK


def fail(message: str, code: int) -> int:
    print(f"loghunter: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
