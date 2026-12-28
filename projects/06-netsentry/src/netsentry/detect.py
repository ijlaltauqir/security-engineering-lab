"""Run all detections over one capture."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import BinaryIO

from netsentry.alerts import (
    beacon_as_dict,
    scan_as_dict,
    service_as_dict,
    spoofing_as_dict,
    tunnel_as_dict,
)
from netsentry.arp import ArpWatch
from netsentry.beacons import find_beacons
from netsentry.cleartext import CleartextWatch
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets
from netsentry.report import Report
from netsentry.scans import find_scans
from netsentry.tunnels import DnsWatch


def detect(
    stream: BinaryIO, name: str, gateways: Mapping[IPv4Address, set[bytes]] | None = None
) -> Report:
    summary = Summary()
    arp = ArpWatch(summary, gateways)
    dns = DnsWatch(summary)
    cleartext = CleartextWatch(summary)
    # Every packet goes through this chain once, so the size of the file does not matter.
    packets = arp.follow(read_packets(stream, summary))
    flows = collect_flows(cleartext.follow(dns.follow(packets)), summary)
    alerts = [
        *map(scan_as_dict, find_scans(flows)),
        *map(spoofing_as_dict, arp.find_spoofing()),
        *map(tunnel_as_dict, dns.find_tunnels()),
        *map(beacon_as_dict, find_beacons(flows)),
        *map(service_as_dict, cleartext.find_services()),
    ]
    return Report(name, datetime.now(UTC), summary, len(flows), alerts)
