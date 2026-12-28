"""The result of one capture, as lines or as one JSON object. The HTML page is in webpage.py.

A report can be read much later, and by somebody who never saw the capture. So it always says
if the whole capture was read, and what this capture cannot show. Without that, "no alert" would
mean nothing.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from netsentry import __version__
from netsentry.alerts import Alert
from netsentry.beacons import Limits as BeaconLimits
from netsentry.beacons import longest_interval
from netsentry.packets import Skipped
from netsentry.reader import Summary

# The names of all kinds of alerts, as they are in the JSON and in a sentence.
KINDS = {
    "port_scan": "port scans",
    "arp_spoofing": "ARP spoofing",
    "dns_tunnel": "DNS tunnels",
    "beacon": "beacons",
    "cleartext_password": "cleartext passwords",
}


@dataclass(frozen=True)
class Report:
    capture: str  # name of the file
    created: datetime
    summary: Summary
    flows: int
    alerts: list[Alert]  # one kind after the other, and each kind in the order of time


def as_lines(report: Report) -> str:
    return "".join(json.dumps(alert) + "\n" for alert in report.alerts)


def as_json(report: Report) -> str:
    """One object and not one line per alert: if the file is cut off, it is not valid JSON."""
    summary = report.summary
    result = {
        "capture": report.capture,
        "netsentry": __version__,
        "created": report.created.isoformat(timespec="seconds"),
        "complete": summary.complete,
        "problems": [{"packet": number, "reason": why} for number, why in summary.problems],
        "stopped": summary.stopped,
        "first": summary.first and summary.first.isoformat(),
        "last": summary.last and summary.last.isoformat(),
        "packets": {
            "all": summary.packets,
            "in_flows": summary.in_flows,
            "arp": summary.arp,
            "not_ip": summary.skipped[Skipped.NOT_IP],
            "later_fragments": summary.skipped[Skipped.LATER_FRAGMENT],
            "bad": summary.bad,
        },
        "flows": report.flows,
        "notes": notes(report),
        "found": count_kinds(report),
        "alerts": report.alerts,
    }
    return json.dumps(result, indent=2) + "\n"


def count_kinds(report: Report) -> dict[str, int]:
    """Count every kind, also those with 0. A missing kind could mean that nobody looked."""
    counts = Counter(alert["alert"] for alert in report.alerts)
    return {kind: counts[kind] for kind in KINDS}


def headline(report: Report) -> str:
    """The result in one sentence. It never says "no alert" about a capture it could not read."""
    found = len(report.alerts)
    if report.summary.complete:
        return f"Alerts: {found:,}" if found else "No alert"
    gap = "INCOMPLETE: a part of the capture could not be read"
    return f"{gap}. Alerts: {found:,}, maybe more" if found else f"{gap}. An attack may be missing"


def notes(report: Report) -> list[str]:
    """Say what this capture cannot show. "0" must not sound like "I looked, and it is fine"."""
    summary = report.summary
    result = []
    if not summary.arp:
        result.append("no ARP in this capture, so nobody can see spoofing")
    if not summary.dns:
        result.append("no DNS in this capture, so nobody can see tunnels")
    if report.flows and summary.first and summary.last:
        slowest = longest_interval(summary.last - summary.first)
        if slowest < BeaconLimits.shortest:
            result.append("this capture is too short to see beacons")
        else:
            result.append(
                "this capture is long enough for beacons that call every "
                f"{BeaconLimits.shortest:.0f} to {slowest:,.0f} seconds"
            )
    return result


def describe_packets(report: Report) -> str:
    """Say what happened to all packets."""
    summary = report.summary
    return (
        f"packets {summary.packets:,}, in {report.flows:,} flows {summary.in_flows:,}, "
        f"ARP {summary.arp:,}, not IP {summary.skipped[Skipped.NOT_IP]:,}, "
        f"later fragments {summary.skipped[Skipped.LATER_FRAGMENT]:,}, bad {summary.bad:,}"
    )


def describe_problems(summary: Summary) -> list[str]:
    """Say why the result is not complete. Empty if it is."""
    if summary.complete:
        return []
    if not summary.problems and summary.stopped is None:
        return ["no IP or ARP packets. Is this the right capture?"]
    if not summary.packets:
        return [f"no packet could be read: {summary.stopped}"]
    lines = [f"packet {number}: {reason}" for number, reason in summary.problems]
    more = summary.bad + summary.unread - len(summary.problems)
    if more:
        lines.append(f"and {more:,} more bad packets")
    if summary.stopped is not None:
        lines.append(f"stopped after packet {summary.packets:,}: {summary.stopped}")
    return lines
