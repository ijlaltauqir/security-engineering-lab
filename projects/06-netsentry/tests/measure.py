"""How many alerts of netsentry are false? Measured on working days that are made in code.

python tests/measure.py          10 days
python tests/measure.py 100      100 days. This takes some minutes
"""

from __future__ import annotations

import io
import sys
from collections import Counter
from collections.abc import Sequence
from multiprocessing import Pool
from random import Random

import captures
import office

from netsentry.arp import ArpWatch
from netsentry.beacons import Limits as BeaconLimits
from netsentry.beacons import find_beacons
from netsentry.detect import detect
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets
from netsentry.report import KINDS
from netsentry.scans import Limits as ScanLimits
from netsentry.scans import find_scans
from netsentry.tunnels import DnsWatch
from netsentry.tunnels import Limits as DnsLimits

Frames = list[tuple[float, bytes]]
Day = dict[str, Counter[str]]  # what was in the traffic, and the alerts of each kind

# The first ones are the limits of netsentry. With the others, it would find smaller attacks.
SCANS = {f"port scans, {n} ports or hosts": ScanLimits(ports=n, hosts=n) for n in (10, 5)}
TUNNELS = {f"DNS tunnels, {n} bytes": DnsLimits(names=n) for n in (250, 100)}
BEACONS = {f"beacons, {n} of 20 pauses": BeaconLimits(regular=n) for n in (14, 12, 10)}


def alerts_in(frames: Frames) -> Counter[str]:
    """Count the alerts of each kind."""
    report = detect(io.BytesIO(as_capture(frames)), "office")
    # "No alert" in a capture that was not read would look like a very good result.
    assert report.summary.complete, report.summary.problems
    return Counter(alert["alert"] for alert in report.alerts)


def as_capture(frames: Frames) -> bytes:
    return captures.pcap(sorted(frames, key=lambda frame: frame[0]))


def with_smaller_limits(frames: Frames) -> Day:
    """Is the traffic too easy? If smaller limits give no false alert either, it proves nothing."""
    summary = Summary()
    packets = ArpWatch(summary).follow(read_packets(io.BytesIO(as_capture(frames)), summary))
    watches = {name: DnsWatch(summary, limits) for name, limits in TUNNELS.items()}
    for watch in watches.values():
        packets = watch.follow(packets)
    flows = collect_flows(packets, summary)
    found = {name: find_scans(flows, limits) for name, limits in SCANS.items()}
    found |= {name: watch.find_tunnels() for name, watch in watches.items()}
    found |= {name: find_beacons(flows, limits) for name, limits in BEACONS.items()}
    return {name: Counter(["alerts"] * len(alerts)) for name, alerts in found.items()}


def measure_day(seed: int) -> list[Day]:
    chance = Random(seed)  # noqa: S311  the same seed gives the same day again
    people = office.day(chance)
    attack = captures.later(chance.uniform(0, office.DAY - 3600), captures.incident())
    return [
        {
            "only people": alerts_in(people),
            "people, and the attack": alerts_in(people + attack),
        },
        {program.__name__: alerts_in(program(chance)) for program in office.PROGRAMS},
        with_smaller_limits(people),
    ]


def measure(seeds: range) -> str:
    with Pool() as pool:
        days = pool.map(measure_day, seeds)
    people, programs, smaller_limits = zip(*days, strict=True)
    return "\n\n".join(
        [
            as_table("20 people, 8 hours", people),
            as_table("one good program, 8 hours", programs),
            as_table("only people, smaller limits", smaller_limits),
        ]
    )


def as_table(title: str, days: Sequence[Day]) -> str:
    rows = [f"{title:<31}{'days with an alert':<20}alerts for each day"]
    for name in days[0]:
        counts = [day[name] for day in days]
        share = f"{sum(map(bool, counts))} of {len(days)}"
        average = [
            f"{KINDS.get(kind, kind)} {found / len(days):.3g}"
            for kind, found in sum(counts, Counter()).items()
        ]
        rows.append(f"{name:<31}{share:<20}{', '.join(average) or 'none'}")
    return "\n".join(rows)


if __name__ == "__main__":
    print(measure(range(1, 1 + int(sys.argv[1] if sys.argv[1:] else 10))))
