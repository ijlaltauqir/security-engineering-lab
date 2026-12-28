"""Command line interface.

Flows and alerts go to standard output, one JSON object per line. Everything else goes to
standard error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from contextlib import AbstractContextManager, nullcontext
from ipaddress import IPv4Address
from itertools import chain
from typing import BinaryIO

from netsentry import __version__
from netsentry.arp import TECHNIQUE as ARP_TECHNIQUE
from netsentry.arp import ArpWatch, Lie, Spoofing
from netsentry.beacons import TECHNIQUE as BEACON_TECHNIQUE
from netsentry.beacons import Beacon, find_beacons, longest_interval
from netsentry.beacons import Limits as BeaconLimits
from netsentry.cleartext import TECHNIQUE as CLEARTEXT_TECHNIQUE
from netsentry.cleartext import CleartextWatch, Service
from netsentry.dns import show_name
from netsentry.flows import Flow, Traffic, collect_flows
from netsentry.packets import FLAGS, Skipped
from netsentry.reader import Summary, read_packets
from netsentry.scans import TECHNIQUE, Scan, Target, find_scans
from netsentry.tunnels import DnsWatch, Tunnel, entropy

EXIT_OK = 0
EXIT_ATTACK = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

# A scanned computer can say "open" for all 65,535 ports, to waste the time of the scanner.
MAX_OPEN_SHOWN = 100
MAX_ADDRESSES_SHOWN = 100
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
            "find port scans, ARP spoofing, DNS tunnels, beacons and passwords without "
            "encryption, and print each of them as one line of JSON",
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
    detect = args.command == "detect"
    summary = Summary()
    gateways: defaultdict[IPv4Address, set[bytes]] = defaultdict(set)
    for address, mac in args.gateway if detect else []:
        gateways[address].add(mac)
    arp = ArpWatch(summary, gateways)
    dns = DnsWatch(summary)
    cleartext = CleartextWatch(summary)
    try:
        with open_capture(args.capture) as stream:
            packets = arp.follow(read_packets(stream, summary))
            if detect:
                packets = cleartext.follow(dns.follow(packets))
            flows = collect_flows(packets, summary)
    except OSError as error:
        return fail(f"cannot read {args.capture!r}: {error.strerror}", EXIT_INCOMPLETE)

    alerts: dict[str, list[dict[str, object]]] = {}
    if detect:
        alerts = {
            "port scans": list(map(scan_as_dict, find_scans(flows))),
            "ARP spoofing": list(map(spoofing_as_dict, arp.find_spoofing())),
            "DNS tunnels": list(map(tunnel_as_dict, dns.find_tunnels())),
            "beacons": list(map(beacon_as_dict, find_beacons(flows))),
            "cleartext passwords": list(map(service_as_dict, cleartext.find_services())),
        }
    try:
        print_json(chain(*alerts.values()) if detect else map(flow_as_dict, flows))
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the result: {error.strerror}", EXIT_INCOMPLETE)
    if detect:
        counts = ", ".join(f"{name} {len(found):,}" for name, found in alerts.items())
        print(f"netsentry: {counts}", file=sys.stderr)
        explain_silence(summary, flows)
    found = any(alerts.values())
    return report(summary, len(flows)) or (EXIT_ATTACK if found else EXIT_OK)


def explain_silence(summary: Summary, flows: Sequence[Flow]) -> None:
    """Say what this capture cannot show. "0" must not sound like "I looked, and it is fine"."""
    if not summary.arp:
        print("netsentry: no ARP in this capture, so nobody can see spoofing", file=sys.stderr)
    if not summary.dns:
        print("netsentry: no DNS in this capture, so nobody can see tunnels", file=sys.stderr)
    if flows:
        duration = max(flow.end for flow in flows) - min(flow.start for flow in flows)
        slowest = longest_interval(duration)
        if slowest < BeaconLimits.shortest:
            print("netsentry: this capture is too short to see beacons", file=sys.stderr)
        else:
            print(
                "netsentry: this capture is long enough for beacons that call every "
                f"{BeaconLimits.shortest:.0f} to {slowest:,.0f} seconds",
                file=sys.stderr,
            )


def open_capture(name: str) -> AbstractContextManager[BinaryIO]:
    # nullcontext: standard input is not ours to close.
    return nullcontext(sys.stdin.buffer) if name == "-" else open(name, "rb")


def print_json(lines: Iterable[dict[str, object]]) -> None:
    for line in lines:
        print(json.dumps(line))
    sys.stdout.flush()  # now, while an error can still be reported


def scan_as_dict(scan: Scan) -> dict[str, object]:
    # Dictionaries keep their order, so with two equal numbers this is always the first one.
    host, ports = Counter(host for host, _ in scan.targets).most_common(1)[0]
    port, hosts = Counter(port for _, port in scan.targets).most_common(1)[0]
    is_open = [target for target, answer in scan.targets.items() if answer]
    # If it was one address, name it. The whole network is only right if there were more.
    source = scan.source if len(scan.addresses) > 1 else next(iter(scan.addresses))
    return {
        "alert": "port_scan",
        "technique": TECHNIQUE,
        "rules": sorted(scan.rules),
        "source": str(source),
        "source_addresses": len(scan.addresses),
        "first": scan.first.time.isoformat(),
        "last": scan.last.time.isoformat(),
        "probes": dict(scan.kinds),
        "most_ports": {"host": str(host), "ports": ports},
        "most_hosts": {"port": port, "hosts": hosts},
        "open": [target_as_dict(target) for target in is_open[:MAX_OPEN_SHOWN]],
        "open_total": len(is_open),
    }


def target_as_dict(target: Target) -> dict[str, object]:
    host, port = target
    return {"host": str(host), "port": port}


def spoofing_as_dict(spoofing: Spoofing) -> dict[str, object]:
    claims = [lie.claim for lie in spoofing.lies]
    return {
        "alert": "arp_spoofing",
        "technique": ARP_TECHNIQUE,
        "rules": sorted(set().union(*(lie.rules for lie in spoofing.lies))),
        "suspect": spoofing.mac.hex(":"),
        "sent_by": [mac.hex(":") for mac in dict.fromkeys(m for c in claims for m in c.sent_by)],
        "first": min(claim.first for claim in claims).isoformat(),
        "last": max(claim.last for claim in claims).isoformat(),
        "gets_traffic": spoofing.gets_traffic,
        "addresses": [lie_as_dict(lie) for lie in spoofing.lies[:MAX_ADDRESSES_SHOWN]],
        "addresses_total": len(spoofing.lies),
    }


def lie_as_dict(lie: Lie) -> dict[str, object]:
    return {
        "address": str(lie.claim.address),
        "rules": sorted(lie.rules),
        "owners": [mac.hex(":") for mac in lie.owners],
        "claims": lie.claim.times,
        "unasked": lie.claim.unasked,
        "told": [str(address) for address in lie.claim.told],
    }


def tunnel_as_dict(tunnel: Tunnel) -> dict[str, object]:
    # Something that is not DNS has no names.
    name = tunnel.example.name
    return {
        "alert": "dns_tunnel",
        "technique": tunnel.rule.technique,
        "rules": [tunnel.rule],
        "domain": None if name is None else show_name(tunnel.topic),
        "sources": list(map(str, tunnel.sources)),
        "servers": list(map(str, tunnel.servers)),
        "first": tunnel.first.isoformat(),
        "last": tunnel.last.isoformat(),
        "messages": tunnel.messages,
        "bytes": tunnel.data,
        "longest_label": None if name is None else tunnel.longest_label,
        "entropy": None if name is None else round(entropy(tunnel.characters), 2),
        "example": None if name is None else show_name(name),
    }


def beacon_as_dict(beacon: Beacon) -> dict[str, object]:
    client, server, port = beacon.line
    return {
        "alert": "beacon",
        "technique": BEACON_TECHNIQUE,
        "rules": ["regular"],
        "source": str(client),
        "server": str(server),
        "port": port,
        "first": beacon.calls[0].time.isoformat(),
        "last": beacon.calls[-1].time.isoformat(),
        "interval": round(beacon.interval, 1),
        "connections": len(beacon.calls),
        "answered": sum(call.answered for call in beacon.calls),
    }


def service_as_dict(service: Service) -> dict[str, object]:
    return {
        "alert": "cleartext_password",
        "technique": CLEARTEXT_TECHNIQUE,
        "rules": sorted(service.rules),
        "sources": list(map(str, service.clients)),
        "server": str(service.server),
        "port": service.port,
        "first": service.first.isoformat(),
        "last": service.last.isoformat(),
        "logins": service.logins,
        "users": list(service.users),
    }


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


def report(summary: Summary, flows: int) -> int:
    """Say what happened to all packets. On stderr, so that the output stays pure JSON."""
    print(
        f"netsentry: packets {summary.packets:,}, in {flows:,} flows {summary.in_flows:,}, "
        f"ARP {summary.arp:,}, not IP {summary.skipped[Skipped.NOT_IP]:,}, "
        f"later fragments {summary.skipped[Skipped.LATER_FRAGMENT]:,}, bad {summary.bad:,}",
        file=sys.stderr,
    )
    if summary.complete:
        return EXIT_OK
    if not summary.problems and summary.stopped is None:
        return fail("no IP or ARP packets. Is this the right capture?", EXIT_INCOMPLETE)
    if not summary.packets:
        return fail(f"no packet could be read: {summary.stopped}", EXIT_INCOMPLETE)
    lines = ["the result is incomplete:"]
    lines += [f"  packet {number}: {reason}" for number, reason in summary.problems]
    more = summary.bad + summary.unread - len(summary.problems)
    if more:
        lines.append(f"  and {more:,} more bad packets")
    if summary.stopped is not None:
        lines.append(f"  stopped after packet {summary.packets:,}: {summary.stopped}")
    return fail("\n".join(lines), EXIT_INCOMPLETE)


def fail(message: str, code: int) -> int:
    print(f"netsentry: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
