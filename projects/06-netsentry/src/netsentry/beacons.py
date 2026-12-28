"""Find beacons: a program that calls the same server again and again, at regular times.

An attacker cannot open a connection into a network, because the firewall blocks it. So his
program inside calls him, for example once a minute, and asks for new orders. People open
websites at random times, but a program sleeps for the same time after each call.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from statistics import median, median_low
from typing import NamedTuple

from netsentry.flows import Flow
from netsentry.packets import FLAGS
from netsentry.scans import Address

TECHNIQUE = "T1071"  # MITRE ATT&CK: Application Layer Protocol, for command and control


@dataclass(frozen=True)
class Limits:
    """When it is regular. The README shows how these numbers were measured."""

    pauses: int = 20  # that are compared with each other
    regular: int = 16  # so many of them must be close to the middle one
    close: float = 0.3  # at most 30% longer or shorter
    burst: float = 1.0  # seconds. One visit can open several connections at once
    shortest: float = 5.0  # seconds. A faster one is mostly a program with many downloads


class Line(NamedTuple):
    """Who calls whom."""

    client: Address
    server: Address
    port: int


class Call(NamedTuple):
    time: datetime
    answered: bool


@dataclass(frozen=True)
class Beacon:
    line: Line
    interval: float  # seconds. The middle one of the pauses between two calls
    calls: list[Call]  # from the first regular one to the last


def find_beacons(flows: Iterable[Flow], limits: Limits | None = None) -> list[Beacon]:
    """Return one beacon for each client and service, the oldest first."""
    limits = limits or Limits()
    calls: defaultdict[Line, list[Call]] = defaultdict(list)
    for flow in flows:
        source = flow.source, flow.source_port
        destination = flow.destination, flow.destination_port
        # Look from both sides, as in scans.py. A false answer can turn the flow around.
        for (client, _), server, asked, reply in (
            (source, destination, flow.sent, flow.received),
            (destination, source, flow.received, flow.sent),
        ):
            if asked.question and asked.question.flags & FLAGS["SYN"]:
                calls[Line(client, *server)].append(Call(asked.question.time, reply.accepted))
    beacons = [_find_beacon(line, sorted(made), limits) for line, made in calls.items()]
    found = [beacon for beacon in beacons if beacon]
    return sorted(found, key=lambda beacon: beacon.calls[0].time)


def _find_beacon(line: Line, calls: list[Call], limits: Limits) -> Beacon | None:
    """Move a window over the pauses between the calls.

    Not all of them at once. The user can open a website on the same server during the day, and
    then only the night is regular.
    """
    visits = [calls[0].time]
    for before, after in pairwise(calls):
        if (after.time - before.time).total_seconds() >= limits.burst:
            visits.append(after.time)
    pauses = [(end - start).total_seconds() for start, end in pairwise(visits)]

    intervals = {}  # of the regular windows, by the visit where the window starts
    for start in range(len(pauses) - limits.pauses + 1):
        window = pauses[start : start + limits.pauses]
        interval = median(window)
        if interval >= limits.shortest and _is_regular(window, interval, limits):
            intervals[start] = interval
    if not intervals:
        return None
    first, last = visits[min(intervals)], visits[max(intervals) + limits.pauses]
    # The low one, because the program can change its sleep time. The middle between the old and
    # the new time would be a number that never happened.
    interval = median_low(intervals.values())
    return Beacon(line, interval, [call for call in calls if first <= call.time <= last])


def _is_regular(pauses: list[float], interval: float, limits: Limits) -> bool:
    """Are most pauses close to the middle one?

    Most and not all: a call can be missing, or the user opened the same server too. And not the
    same: programs of attackers sleep a random time on purpose, for example 50 to 60 seconds.
    """
    close = [abs(pause - interval) <= limits.close * interval for pause in pauses]
    return sum(close) >= limits.regular


def longest_interval(duration: timedelta) -> float:
    """Return the slowest beacon, in seconds, that a capture of this length can show."""
    return duration.total_seconds() / Limits.pauses
