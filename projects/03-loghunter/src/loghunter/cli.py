"""Command line interface.

Events are printed as JSON. JSON escapes control characters, so a user name with terminal
codes in it cannot hide or fake output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from contextlib import AbstractContextManager, nullcontext
from datetime import date
from typing import BinaryIO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from loghunter import __version__
from loghunter.reader import Summary, read_events
from loghunter.sshd import Event
from loghunter.timestamps import LogClock

EXIT_OK = 0
# 1 is kept for "attack found". Python also exits with 1 when it crashes.
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghunter",
        description="Find attacks in OpenSSH logs.",
        epilog="Exit codes: 0 the whole log was understood, 2 usage error, "
        "3 a part of the log could not be read or trusted.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    events = commands.add_parser(
        "events",
        help="print every login event as one line of JSON",
        description="Reads auth.log, or the output of journalctl with -o json, short or short-iso.",
        allow_abbrev=False,
    )
    events.add_argument("log", metavar="FILE", help="the log, or - for standard input")
    events.add_argument(
        "--ends",
        type=parse_day,
        metavar="YYYY-MM-DD",
        help="last day in the log, to find the year of lines without one (default: today)",
    )
    events.add_argument(
        "--timezone",
        type=parse_zone,
        metavar="NAME",
        help="zone of lines without one, such as Asia/Karachi (default: of this computer)",
    )
    return parser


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
            print_events(stream, clock, summary)
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"stopped after {summary.lines:,} lines: {error.strerror}", EXIT_INCOMPLETE)
    return report(summary)


def open_log(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def print_events(stream: BinaryIO, clock: LogClock, summary: Summary) -> None:
    for event in read_events(stream, clock, summary):
        print(json.dumps(as_dict(event)))
    sys.stdout.flush()  # now, while an error can still be reported


def as_dict(event: Event) -> dict[str, object]:
    return {**vars(event), "time": event.time.isoformat(), "address": str(event.address)}


def report(summary: Summary) -> int:
    """Say what happened to all lines. On stderr, so that the output stays pure JSON."""
    print(
        f"loghunter: lines {summary.lines:,}, login events {summary.events:,}, "
        f"other from sshd {summary.other_sshd:,}, other programs {summary.other:,}, "
        f"bad {summary.bad:,}",
        file=sys.stderr,
    )
    if summary.complete:
        return EXIT_OK
    if not summary.bad:
        return fail("nothing from sshd. Is this the right log?", EXIT_INCOMPLETE)
    lines = ["the result is incomplete, because of bad lines:"]
    lines += [f"  line {number}: {reason}" for number, reason in summary.problems]
    if summary.bad > len(summary.problems):
        lines.append(f"  and {summary.bad - len(summary.problems):,} more")
    return fail("\n".join(lines), EXIT_INCOMPLETE)


def fail(message: str, code: int) -> int:
    print(f"loghunter: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
