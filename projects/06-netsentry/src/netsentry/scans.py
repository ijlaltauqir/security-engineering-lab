"""Find port scans in flows.

A scanner asks many ports "are you open?" and does not want to talk to them. So two things
are needed: which flows are only a question (a probe), and how many of them come from one
source in a short time.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, IPv6Network

from netsentry.flows import Flow, Traffic
from netsentry.packets import FLAGS

Address = IPv4Address | IPv6Address
Source = IPv4Address | IPv6Network
Target = tuple[Address, int]  # host and port

TECHNIQUE = "T1046"  # MITRE ATT&CK: Network Service Discovery
SYN, FIN, PSH, URG = (FLAGS[name] for name in ("SYN", "FIN", "PSH", "URG"))


class Kind(StrEnum):
    """What the question looked like."""

    SYN = "syn"
    FIN = "fin"
    NULL = "null"  # no flag at all
    XMAS = "xmas"  # FIN, PSH and URG. Many lights are on, like on a Christmas tree
    OTHER = "other"  # a mix without a name, such as only PSH, or SYN and FIN together
    UNSEEN = "unseen"  # only the answer is in the capture


# Without SYN, a closed port must answer and an open port must be silent (RFC 9293, 3.10.7).
# This works with every mix of the other three flags. So everything that is not in this list is
# OTHER, and not normal.
NAMES = {0: Kind.NULL, FIN: Kind.FIN, FIN | PSH | URG: Kind.XMAS}


class Rule(StrEnum):
    VERTICAL = "vertical"  # many ports of one host
    HORIZONTAL = "horizontal"  # one port of many hosts
    STRANGE_FLAGS = "strange_flags"  # a packet that no normal program sends


@dataclass(frozen=True)
class Limits:
    """When it is a scan. A normal program can also ask a few ports without success."""

    window: timedelta = timedelta(minutes=5)
    ports: int = 15
    hosts: int = 25
    quiet: timedelta = timedelta(minutes=60)  # after this it is a new scan. At least window


@dataclass(frozen=True, slots=True)
class Probe:
    """A flow that was only a question."""

    time: datetime
    address: Address  # who asked
    target: Target
    kind: Kind
    is_open: bool  # the port said yes


@dataclass
class Scan:
    """One scan from one source, with everything that belongs to it."""

    source: Source
    first: Probe
    last: Probe
    rules: set[Rule] = field(default_factory=set)
    kinds: Counter[Kind] = field(default_factory=Counter)
    # Dictionaries keep the order, so the same capture always gives the same report.
    addresses: dict[Address, None] = field(default_factory=dict)
    targets: dict[Target, bool] = field(default_factory=dict)  # True if the port is open

    def add(self, probe: Probe) -> None:
        self.last = probe
        self.kinds[probe.kind] += 1
        self.addresses[probe.address] = None
        self.targets[probe.target] = self.targets.get(probe.target, False) or probe.is_open


class Window:
    """The probes of the last minutes, with running totals.

    Counting everything again for each probe would be simpler. But then a scan of all 65,535
    ports would also make this program stand still.
    """

    def __init__(self, length: timedelta) -> None:
        self.length = length
        self.probes: deque[Probe] = deque()
        self.asked: Counter[Target] = Counter()
        self.ports_of: Counter[Address] = Counter()  # how many different ports of this host
        self.hosts_with: Counter[int] = Counter()  # how many different hosts for this port

    def slide_to(self, now: datetime) -> None:
        """Forget what is too old."""
        while self.probes and now - self.probes[0].time > self.length:
            self._count(self.probes.popleft().target, -1)

    def add(self, probe: Probe) -> None:
        self.probes.append(probe)
        self._count(probe.target, +1)

    def _count(self, target: Target, step: int) -> None:
        before = self.asked[target]
        self.asked[target] += step
        # The same port again is not a new port. Only the first and the last one matter.
        if 0 in (before, self.asked[target]):
            host, port = target
            self.ports_of[host] += step
            self.hosts_with[port] += step


def find_scans(flows: Iterable[Flow], limits: Limits | None = None) -> list[Scan]:
    """Return all scans, the oldest first."""
    limits = limits or Limits()
    by_source: defaultdict[Source, list[Probe]] = defaultdict(list)
    # Sorted, because the clock can be set back during the capture. A window that only looks
    # forward would then be empty, or never forget.
    for probe in sorted(find_probes(flows), key=lambda probe: probe.time):
        by_source[source_of(probe.address)].append(probe)
    scans: list[Scan] = []
    for source, probes in by_source.items():
        scans += _scans_of(source, probes, limits)
    return sorted(scans, key=lambda scan: scan.first.time)


def find_probes(flows: Iterable[Flow]) -> Iterator[Probe]:
    for flow in flows:
        source = flow.source, flow.source_port
        destination = flow.destination, flow.destination_port
        # Look from both sides. An attacker can begin with a false answer, and then his victim
        # is the source of the flow.
        for (address, _), target, asked, reply in (
            (source, destination, flow.sent, flow.received),
            (destination, source, flow.received, flow.sent),
        ):
            kind = kind_of_probe(asked, reply)
            if kind is not None:
                # Not always the start of the flow. That could be an older packet, sent to
                # make a fast scan look slow.
                time = asked.question.time if asked.question else flow.start
                yield Probe(time, address, target, kind, is_open=reply.accepted)


def kind_of_probe(asked: Traffic, reply: Traffic) -> Kind | None:
    """Return None if this side asked nothing, or if it really talked to the other one.

    What the asker sends proves nothing, because he may want to look normal. So this mostly
    believes the reply.
    """
    flags = asked.question.flags & (SYN | FIN | PSH | URG) if asked.question else None
    # A SYN with data can have PSH too. SYN with FIN or URG has no meaning.
    if flags is not None and flags not in (SYN, SYN | PSH):
        return NAMES.get(flags, Kind.OTHER)

    # Without an ACK after the yes, the asker never took the connection. Then his data came
    # together with the SYN, as with nmap --data-length.
    if reply.data or (reply.accepted and asked.flags & FLAGS["ACK"] and asked.data):
        return None
    if flags is not None:
        return Kind.SYN
    if reply.question:
        return None  # the other side asked, so his "answer" was false
    # There is an answer, so there was a question. Maybe it was refused as a bad packet, which
    # happens with nmap -f, or the capture has only one direction.
    if reply.refused or reply.accepted:
        return Kind.UNSEEN
    return None


def source_of(address: Address) -> Source:
    """Return what one attacker controls: an IPv4 address, or a whole IPv6 network.

    A normal IPv6 customer gets a /64, which is 2**64 addresses. An attacker can use a new
    one for every question, and would never reach a limit per address.
    """
    if isinstance(address, IPv4Address):
        return address
    return IPv6Network((address, 64), strict=False)


def _scans_of(source: Source, probes: list[Probe], limits: Limits) -> list[Scan]:
    """Go through the probes of one source, and put all that belong together in one scan."""
    scans: list[Scan] = []
    window = Window(limits.window)
    scan: Scan | None = None  # the one that is going on
    for probe in probes:
        window.slide_to(probe.time)
        window.add(probe)
        if scan and probe.time - scan.last.time > limits.quiet:
            scan = None
        rules = _broken_rules(probe, window, limits)
        if scan:
            scan.add(probe)
        elif rules:
            scan = Scan(source, first=window.probes[0], last=probe)
            for earlier in window.probes:  # this probe is in the window too
                scan.add(earlier)
            scans.append(scan)
        if scan:
            scan.rules |= rules
    return scans


def _broken_rules(probe: Probe, window: Window, limits: Limits) -> set[Rule]:
    """Only the host and the port of this probe can have reached a limit just now."""
    host, port = probe.target
    rules = set()
    if window.ports_of[host] >= limits.ports:
        rules.add(Rule.VERTICAL)
    if window.hosts_with[port] >= limits.hosts:
        rules.add(Rule.HORIZONTAL)
    if probe.kind not in (Kind.SYN, Kind.UNSEEN):
        rules.add(Rule.STRANGE_FLAGS)
    return rules
