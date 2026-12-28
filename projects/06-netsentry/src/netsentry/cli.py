"""Command line interface.

Flows, alerts and reports go to standard output. Everything else goes to standard error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager, nullcontext
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import BinaryIO

from netsentry import __version__
from netsentry.arp import ArpWatch
from netsentry.detect import detect
from netsentry.flows import Flow, Traffic, collect_flows
from netsentry.packets import FLAGS
from netsentry.reader import Summary, read_packets
from netsentry.report import (
    KINDS,
    Report,
    as_json,
    as_lines,
    count_kinds,
    describe_packets,
    describe_problems,
    notes,
)
from netsentry.webpage import as_html

EXIT_OK = 0
EXIT_ATTACK = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

FORMATS = {"lines": as_lines, "json": as_json, "html": as_html}
MAC = re.compile(r"[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}", re.IGNORECASE)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="Find attacks in packet captures. It only reads files, never the network.",
        epilog="Exit codes: 0 the whole capture was understood and no attack was found, "
        "1 an attack or a password without encryption was found, 2 usage error, 3 a part of the "
        "capture could not be read or trusted. 3 wins over 1.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    for name, purpose in (
        (
            "detect",
            "find port scans, ARP spoofing, DNS tunnels, beacons and passwords without encryption",
        ),
        ("flows", "print every conversation as one line of JSON"),
    ):
        command = commands.add_parser(
            name,
            help=purpose,
            description=f"{purpose[0].upper()}{purpose[1:]}. "
            "Reads a pcap or pcapng file, as written by tcpdump and Wireshark.",
            allow_abbrev=False,
        )
        command.add_argument("capture", metavar="FILE", help="the capture, or - for standard input")
        if name == "detect":
            command.add_argument(
                "--gateway",
                metavar="ADDRESS=MAC",
                action="append",
                default=[],
                type=parse_gateway,
                help="the real MAC address of your router, for example from its label. "
                "Use it again for a second router or a second MAC address",
            )
            command.add_argument(
                "--format",
                choices=FORMATS,
                default="lines",
                help="lines: one line of JSON for each alert (default). json: one object that also "
                "says if the whole capture was read. html: one page with a timeline, for a browser",
            )
    return parser


def parse_gateway(text: str) -> tuple[IPv4Address, bytes]:
    address, _, mac = text.partition("=")
    if not MAC.fullmatch(mac):
        raise argparse.ArgumentTypeError("this must look like 192.0.2.1=02:00:00:00:00:01")
    try:
        # macOS writes 2:0:0:0:0:1, and Windows writes 02-00-00-00-00-01.
        return IPv4Address(address), bytes(int(part, 16) for part in re.split("[:-]", mac))
    except ValueError:
        raise argparse.ArgumentTypeError("ARP needs an IPv4 address before the =") from None


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    run = run_detect if args.command == "detect" else run_flows
    try:
        with open_capture(args.capture) as stream:
            report, output = run(stream, args)
    except OSError as error:
        return fail(f"cannot read {args.capture!r}: {error.strerror}")
    try:
        for part in output:
            print(part, end="")
        sys.stdout.flush()  # now, while an error can still be reported
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the result: {error.strerror}")

    # The rest goes to standard error, so that the output stays pure JSON or HTML.
    if args.command == "detect":
        say(", ".join(f"{KINDS[kind]} {found:,}" for kind, found in count_kinds(report).items()))
        for note in notes(report):
            say(note)
    say(describe_packets(report))
    if problems := describe_problems(report.summary):
        return fail("\n  ".join(["the result is incomplete:", *problems]))
    return EXIT_ATTACK if report.alerts else EXIT_OK


def open_capture(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def run_detect(stream: BinaryIO, args: argparse.Namespace) -> tuple[Report, Iterable[str]]:
    gateways: defaultdict[IPv4Address, set[bytes]] = defaultdict(set)
    for address, mac in args.gateway:
        gateways[address].add(mac)
    name = "standard input" if args.capture == "-" else args.capture
    report = detect(stream, name, gateways)
    return report, [FORMATS[args.format](report)]


def run_flows(stream: BinaryIO, args: argparse.Namespace) -> tuple[Report, Iterable[str]]:
    summary = Summary()
    # ArpWatch counts the ARP messages and takes them out. They are in no flow.
    flows = collect_flows(ArpWatch(summary).follow(read_packets(stream, summary)), summary)
    report = Report(args.capture, datetime.now(UTC), summary, len(flows), alerts=[])
    # One line at a time. The text of a million flows would need a lot of memory.
    return report, (json.dumps(flow_as_dict(flow)) + "\n" for flow in flows)


def flow_as_dict(flow: Flow) -> dict[str, object]:
    return {
        "protocol": flow.protocol,
        "source": str(flow.source),
        "source_port": flow.source_port,
        "destination": str(flow.destination),
        "destination_port": flow.destination_port,
        "start": flow.start.isoformat(),
        "seconds": (flow.end - flow.start).total_seconds(),
        "sent": traffic_as_dict(flow.sent, flow.protocol),
        "received": traffic_as_dict(flow.received, flow.protocol),
    }


def traffic_as_dict(traffic: Traffic, protocol: str) -> dict[str, object]:
    result: dict[str, object] = {"packets": traffic.packets, "bytes": traffic.bytes}
    if protocol == "tcp":
        # Other protocols have no flags. An empty list here means TCP packets without any,
        # and no normal program sends such packets.
        result["flags"] = [name for name, bit in FLAGS.items() if traffic.flags & bit]
    return result


def say(message: str) -> None:
    # If standard error is closed (2>&-), it is None, and print() would write into the result.
    if sys.stderr is not None:
        print(f"netsentry: {message}", file=sys.stderr)


def fail(message: str) -> int:
    say(message)
    return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
