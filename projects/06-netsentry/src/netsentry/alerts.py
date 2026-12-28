"""Turn every result into the same kind of thing: a dictionary that JSON can write.

All alerts have the keys alert, technique, rules, first and last. The README explains the others.
"""

from __future__ import annotations

from collections import Counter

from netsentry.arp import TECHNIQUE as ARP_TECHNIQUE
from netsentry.arp import Lie, Spoofing
from netsentry.beacons import TECHNIQUE as BEACON_TECHNIQUE
from netsentry.beacons import Beacon
from netsentry.cleartext import TECHNIQUE as CLEARTEXT_TECHNIQUE
from netsentry.cleartext import Service
from netsentry.dns import show_name
from netsentry.scans import TECHNIQUE, Scan, Target
from netsentry.tunnels import Tunnel, entropy

# A scanned computer can say "open" for all 65,535 ports, to waste the time of the scanner.
MAX_OPEN_SHOWN = 100
MAX_ADDRESSES_SHOWN = 100

Alert = dict[str, object]


def scan_as_dict(scan: Scan) -> Alert:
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


def spoofing_as_dict(spoofing: Spoofing) -> Alert:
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


def tunnel_as_dict(tunnel: Tunnel) -> Alert:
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


def beacon_as_dict(beacon: Beacon) -> Alert:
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


def service_as_dict(service: Service) -> Alert:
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
