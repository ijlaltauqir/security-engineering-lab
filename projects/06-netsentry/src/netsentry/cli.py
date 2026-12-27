"""Command line interface.

Flows go to standard output, one JSON object per line. Everything else goes to standard error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from contextlib import AbstractContextManager, nullcontext
from typing import BinaryIO

from netsentry import __version__
from netsentry.flows import Flow, Traffic, collect_flows
from netsentry.packets import FLAGS, Skipped
from netsentry.reader import Summary, read_packets

EXIT_OK = 0
# 1 is kept for "attack found". Python also exits with 1 when it crashes.
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="Find attacks in packet captures. It only reads files, never the network.",
        epilog="Exit codes: 0 the whole capture was understood, 2 usage error, "
        "3 a part of the capture could not be read or trusted.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    flows = commands.add_parser(
        "flows",
        help="print every conversation as one line of JSON",
        description="Reads a pcap or pcapng file, as written by tcpdump and Wireshark.",
        allow_abbrev=False,
    )
    flows.add_argument("capture", metavar="FILE", help="the capture, or - for standard input")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    summary = Summary()
    try:
        with open_capture(args.capture) as stream:
            flows = collect_flows(read_packets(stream, summary), summary)
    except OSError as error:
        return fail(f"cannot read {args.capture!r}: {error.strerror}", EXIT_INCOMPLETE)
    try:
        for flow in flows:
            print(json.dumps(as_dict(flow)))
        sys.stdout.flush()  # now, while an error can still be reported
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the flows: {error.strerror}", EXIT_INCOMPLETE)
    return report(summary, len(flows))


def open_capture(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def as_dict(flow: Flow) -> dict[str, object]:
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


def report(summary: Summary, flows: int) -> int:
    """Say what happened to all packets. On stderr, so that the output stays pure JSON."""
    print(
        f"netsentry: packets {summary.packets:,}, in {flows:,} flows {summary.in_flows:,}, "
        f"not IP {summary.skipped[Skipped.NOT_IP]:,}, "
        f"later fragments {summary.skipped[Skipped.LATER_FRAGMENT]:,}, bad {summary.bad:,}",
        file=sys.stderr,
    )
    if summary.complete:
        return EXIT_OK
    if not summary.bad and summary.stopped is None:
        return fail("no IP packets. Is this the right capture?", EXIT_INCOMPLETE)
    if not summary.packets:
        return fail(f"no packet could be read: {summary.stopped}", EXIT_INCOMPLETE)
    lines = ["the result is incomplete:"]
    lines += [f"  packet {number}: {reason}" for number, reason in summary.problems]
    if summary.bad > len(summary.problems):
        lines.append(f"  and {summary.bad - len(summary.problems):,} more bad packets")
    if summary.stopped is not None:
        lines.append(f"  stopped after packet {summary.packets:,}: {summary.stopped}")
    return fail("\n".join(lines), EXIT_INCOMPLETE)


def fail(message: str, code: int) -> int:
    print(f"netsentry: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
