"""Command line interface.

Events and alerts are printed as JSON. JSON escapes control characters, so a user name with
terminal codes in it cannot hide or fake output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager, nullcontext
from datetime import date
from typing import BinaryIO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from loghunter import __version__
from loghunter.config import Config, ConfigError, load_config
from loghunter.detect import TECHNIQUES, Alert, Limits, Rule, Severity, detect
from loghunter.reader import Summary, read_events
from loghunter.sshd import Event
from loghunter.timestamps import LogClock

EXIT_OK = 0
EXIT_ATTACK = 1  # Python also exits with 1 when it crashes, so a crash is never a pass
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

# An attacker can try a million names. An alert shows the ones tried most, and counts all.
MAX_USERS_SHOWN = 10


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
        help="print every attack as one line of JSON",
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
    alerts: list[Alert] = []
    hidden = 0
    try:
        log = open_log(args.log)
    except OSError as error:
        return fail(f"cannot read {args.log!r}: {error.strerror}", EXIT_INCOMPLETE)
    try:
        with log as stream:
            events = read_events(stream, clock, summary)
            if args.command == "detect":
                found = detect(events, args.config.limits, args.config.allowlist)
                alerts = [alert for alert in found if not alert.allowed]
                hidden = len(found) - len(alerts)
                print_lines(alert_as_dict(alert) for alert in alerts)
            else:
                print_lines(event_as_dict(event) for event in events)
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"stopped after {summary.lines:,} lines: {error.strerror}", EXIT_INCOMPLETE)
    code = report(summary)
    if args.command == "detect":
        print(describe(alerts, hidden), file=sys.stderr)
    return EXIT_ATTACK if alerts and code == EXIT_OK else code


def open_log(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def print_lines(rows: Iterable[dict[str, object]]) -> None:
    for row in rows:
        print(json.dumps(row))
    sys.stdout.flush()  # now, while an error can still be reported


def event_as_dict(event: Event) -> dict[str, object]:
    return {**vars(event), "time": event.time.isoformat(), "address": str(event.address)}


def alert_as_dict(alert: Alert) -> dict[str, object]:
    return {
        "severity": alert.severity,
        "source": str(alert.source),
        "rules": {rule: TECHNIQUES[rule] for rule in Rule if rule in alert.rules},
        "first": alert.first.time.isoformat(),
        "last": alert.last.time.isoformat(),
        "first_line": alert.first.line,  # where to find the evidence
        "last_line": alert.last.line,
        "failures": alert.failures,
        "accounts": len(alert.users),
        "users": [user for user, _ in alert.users.most_common(MAX_USERS_SHOWN)],
        # Never shortened. These are the accounts that need help now.
        "logins": [
            {
                "user": login.user,
                "kind": login.kind,
                "time": login.time.isoformat(),
                "line": login.line,
            }
            for login in alert.logins.values()
        ],
        "hosts": sorted(alert.hosts),
    }


def describe(alerts: list[Alert], hidden: int) -> str:
    """Such as: alerts 3 (critical 1, medium 2), hidden by the allowlist 1."""
    counts = Counter(alert.severity for alert in alerts)
    parts = [f"{severity} {counts[severity]:,}" for severity in Severity if counts[severity]]
    levels = f" ({', '.join(parts)})" if parts else ""
    return f"loghunter: alerts {len(alerts):,}{levels}, hidden by the allowlist {hidden:,}"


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
