"""Command line interface. Events go to the log file, messages to standard error."""

from __future__ import annotations

import argparse
import asyncio
import os
import resource
import signal
import sys
from collections.abc import Callable, Sequence
from ipaddress import IPv4Address, ip_address
from pathlib import Path

from honeytrap import __version__
from honeytrap.connection import Limits
from honeytrap.eventlog import EventLog, LogFailed
from honeytrap.httptrap import http
from honeytrap.server import Honeypot, Listener, Trap, listen
from honeytrap.silent import silent
from honeytrap.sshtrap import ssh

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_FAILED = 3

# For the log, the listeners and Python itself.
SPARE_FILES = 50
# The socket of the client. The SSH trap also needs a pair of its own.
FILES_FOR_A_CLIENT = {http: 1, silent: 1, ssh: 3}

TRAPS: dict[str, tuple[Trap, str]] = {
    "http": (http, "a port with a false web server"),
    "ssh": (ssh, "a port with a false SSH server"),
    "tcp": (silent, "a port that never answers"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="honeytrap",
        description="A server that nobody should use. It records who connects, and what they send.",
        epilog="Exit codes: 0 stopped with Ctrl+C or SIGTERM, 2 usage error, 3 could not start, "
        "or stopped because an event could not be written.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser(
        "run",
        help="open the ports and wait for clients",
        description="Open the ports and wait for clients. Stop it with Ctrl+C.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        allow_abbrev=False,
    )
    run.add_argument(
        "--log",
        type=Path,
        required=True,
        metavar="FILE",
        default=argparse.SUPPRESS,
        help="add the events to this file, one line of JSON for each",
    )
    ports = run.add_argument_group(
        "ports", "At least one. Use an option again for more ports. 0 means any free port."
    )
    for name, (_, purpose) in TRAPS.items():
        ports.add_argument(
            f"--{name}",
            type=whole_number(0, 65535),
            action="append",
            metavar="PORT",
            default=argparse.SUPPRESS,
            help=purpose,
        )
    # Not a name, because a name can have more than one address, or suddenly another one.
    run.add_argument(
        "--host",
        type=ip_address,
        default=IPv4Address("127.0.0.1"),
        metavar="ADDRESS",
        help="the address to listen on. Only this computer can reach the default",
    )
    for option, low, high, default, purpose in (
        ("--max-connections", 1, 10_000, Limits.connections, "open at the same time"),
        ("--max-per-address", 1, 10_000, Limits.per_address, "of these, from one address"),
        ("--max-per-minute", 1, 1_000_000, Limits.per_minute, "new ones from one address"),
        ("--idle-seconds", 1, 3600, Limits.idle_seconds, "end a client that sends nothing"),
        ("--max-seconds", 1, 86_400, Limits.total_seconds, "end every client after this time"),
        ("--max-bytes", 1, 1_048_576, Limits.received_bytes, "read this much from a client"),
        ("--max-log-mb", 1, 1_000_000, 1000, "stop when the log has this size"),
    ):
        run.add_argument(
            option, type=whole_number(low, high), default=default, metavar="N", help=purpose
        )
    return parser


def whole_number(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        # Not int() alone. It also takes " 1_0 ", and digits of other scripts.
        if text.isascii() and text.isdigit() and low <= int(text) <= high:
            return int(text)
        raise argparse.ArgumentTypeError(f"must be a whole number from {low} to {high}")

    return parse


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    wanted = [(trap, port) for name, (trap, _) in TRAPS.items() for port in getattr(args, name, [])]
    if not wanted:
        options = " or ".join(f"--{name}" for name in TRAPS)
        parser.error(f"nothing to do. Give at least one port with {options}")
    limits = Limits(
        connections=args.max_connections,
        per_address=args.max_per_address,
        per_minute=args.max_per_minute,
        idle_seconds=args.idle_seconds,
        total_seconds=args.max_seconds,
        received_bytes=args.max_bytes,
    )
    # Better now than in the middle of an attack, when the files run out.
    files, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = limits.connections * max(FILES_FOR_A_CLIENT[trap] for trap, _ in wanted) + SPARE_FILES
    if files != resource.RLIM_INFINITY and files < needed:
        say(
            f"{limits.connections} connections need {needed} open files, but the limit is "
            f"{files}. Use fewer connections, or raise it with ulimit -n"
        )
        return EXIT_USAGE

    listeners: list[Listener] = []
    try:
        for trap, port in wanted:
            try:
                listeners.append(listen(args.host, port, trap))
            except OSError as error:
                say(f"cannot listen on {args.host} port {port}: {error.strerror}")
                return EXIT_FAILED
        try:
            log = EventLog(args.log, args.max_log_mb * 1_000_000)
        except OSError as error:
            say(f"cannot open the log {str(args.log)!r}: {error.strerror}")
            return EXIT_FAILED
        warn(args.host.is_loopback)
        try:
            asyncio.run(run_until_signal(Honeypot(log, limits), listeners))
        except LogFailed as error:
            say(f"stopped: {error}")
            return EXIT_FAILED
        finally:
            log.close()
    finally:
        for listener in listeners:
            listener.socket.close()
    say("stopped")
    return EXIT_OK


def warn(only_local: bool) -> None:
    if os.geteuid() == 0:
        say("warning: this runs as root. Use a normal user, so that a bug cannot give more")
    if not only_local:
        say("warning: other computers can reach this address. Do this only where you are allowed")


async def run_until_signal(honeypot: Honeypot, listeners: Sequence[Listener]) -> None:
    stop = asyncio.Event()
    # kill, systemd and docker use SIGTERM, Ctrl+C is SIGINT. Both end with a "stopped" event.
    # So a log without this event means a crash, or a kill -9.
    for number in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    # Only now, because somebody who reads this may stop the program right away.
    for listener in listeners:
        say(f"{listener.trap.__name__} trap on {listener.address} port {listener.port}")
    await honeypot.run(listeners, stop)


def say(message: str) -> None:
    # If standard error is closed (2>&-), it is None, and print() would use standard output.
    if sys.stderr is not None:
        print(f"honeytrap: {message}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
