"""Find ARP spoofing: a device that says it has the IP address of another one.

ARP answers the question "which network card has this address?". Nobody checks the answer. So
everybody in the local network can say "I have the address of the router", and then all the
others send their packets to him.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address

from netsentry.packets import ArpMessage, Packet
from netsentry.reader import Summary

TECHNIQUE = "T1557.002"  # MITRE ATT&CK: ARP Cache Poisoning

# Every device and every address needs memory, and an attacker can invent as many as he wants.
MAX_KNOWN = 500_000
MAX_TOLD = 100  # for each claim

NOBODY = IPv4Address("0.0.0.0")  # noqa: S104  nothing listens here


class Rule(StrEnum):
    TWO_OWNERS = "two_owners"  # two devices say they have the same address
    GATEWAY = "gateway"  # and it is the address of the router
    UNASKED = "unasked"  # many answers, and nobody asked


@dataclass(frozen=True)
class Limits:
    window: timedelta = timedelta(minutes=5)
    answer: timedelta = timedelta(seconds=5)  # a later answer does not belong to the question
    unasked: int = 10  # in one window
    routed: int = 5  # different addresses behind one device make it a router


@dataclass(slots=True)
class Claim:
    """One device says that it has one address, maybe many times."""

    address: IPv4Address
    mac: bytes
    first: datetime
    last: datetime
    times: int = 0
    unasked: int = 0
    newest_unasked: list[datetime] = field(default_factory=list)
    rules: set[Rule] = field(default_factory=set)
    # Dictionaries keep the order, so the same capture always gives the same report.
    told: dict[IPv4Address, None] = field(default_factory=dict)
    sent_by: dict[bytes, None] = field(default_factory=dict)


@dataclass(frozen=True)
class Lie:
    """A claim that is most likely false."""

    claim: Claim
    rules: set[Rule]
    owners: list[bytes]  # who most likely has this address. Empty if nobody else was seen


@dataclass(frozen=True)
class Spoofing:
    """Everything that one device did."""

    mac: bytes
    lies: list[Lie]
    gets_traffic: bool | None  # others send it packets as if it was a router. None: unknown


class ArpWatch:
    """Remembers what every device says about its address, and who gets the packets."""

    def __init__(
        self,
        summary: Summary,
        gateways: Mapping[IPv4Address, set[bytes]] | None = None,
        limits: Limits | None = None,
        max_known: int = MAX_KNOWN,
    ) -> None:
        self.summary = summary
        self.gateways = gateways or {}  # what the user knows for sure
        self.limits = limits or Limits()
        self.max_known = max_known
        self.questions: dict[tuple[IPv4Address, IPv4Address], datetime] = {}
        self.claims: dict[tuple[IPv4Address, bytes], Claim] = {}
        self.newest: dict[IPv4Address, Claim] = {}
        self.behind: defaultdict[bytes, set[IPv4Address]] = defaultdict(set)

    def follow(self, packets: Iterable[Packet | ArpMessage]) -> Iterator[Packet]:
        """Learn from every packet, and pass on those that are not ARP."""
        for packet in packets:
            if len(self.questions) + len(self.claims) + len(self.behind) >= self.max_known:
                self.summary.stopped = "there are too many devices and ARP questions"
                return
            if isinstance(packet, ArpMessage):
                self.summary.arp += 1
                self._hear(packet)
            else:
                self._look_at_receiver(packet)
                yield packet

    def _look_at_receiver(self, packet: Packet) -> None:
        # Only IPv4. One normal computer can have many IPv6 addresses, and it is no router.
        if packet.next_hop is None or not isinstance(packet.destination, IPv4Address):
            return
        behind = self.behind[packet.next_hop]
        if len(behind) < self.limits.routed:  # more would only need memory
            behind.add(packet.destination)

    def _is_router(self, mac: bytes) -> bool:
        """Do others hand it packets for many addresses?

        In ARP everybody can say anything. This shows what the others really do.
        """
        return len(self.behind.get(mac, ())) >= self.limits.routed

    def _hear(self, message: ArpMessage) -> None:
        is_announcement = message.address == message.target  # "I am here", said to everybody
        if message.is_question:
            self.questions[message.address, message.target] = message.time
        if message.address == NOBODY:
            return  # a new device asks if an address is free, and claims nothing yet

        key = message.address, message.mac
        claim = self.claims.get(key)
        if claim is None:
            claim = self.claims[key] = Claim(*key, first=message.time, last=message.time)
        self._compare_owners(claim, message.time)
        claim.last = message.time
        claim.times += 1
        if len(claim.sent_by) < MAX_TOLD:
            claim.sent_by[message.sent_by] = None
        if not is_announcement and len(claim.told) < MAX_TOLD:
            claim.told[message.target] = None
        if not message.is_question and not is_announcement and not self._was_asked(message):
            self._count_unasked(claim, message.time)

    def _compare_owners(self, claim: Claim, now: datetime) -> None:
        """Did another device have this address until now?"""
        before = self.newest.get(claim.address)
        self.newest[claim.address] = claim
        # After a long silence this is normal: DHCP gave the address to somebody else. But a
        # router does not leave, so for a router the silence does not matter.
        # abs, because the clock of the computer can be set back during the capture.
        if (
            before is not None
            and before is not claim
            and (abs(now - before.last) <= self.limits.window or self._is_router(before.mac))
        ):
            before.rules.add(Rule.TWO_OWNERS)  # who of the two is lying is decided at the end
            claim.rules.add(Rule.TWO_OWNERS)
        known = self.gateways.get(claim.address)
        if known and claim.mac not in known:
            claim.rules.add(Rule.GATEWAY)

    def _was_asked(self, answer: ArpMessage) -> bool:
        asked = self.questions.get((answer.target, answer.address))
        return asked is not None and abs(answer.time - asked) <= self.limits.answer

    def _count_unasked(self, claim: Claim, now: datetime) -> None:
        claim.unasked += 1
        claim.newest_unasked.append(now)
        del claim.newest_unasked[: -self.limits.unasked]
        if (
            len(claim.newest_unasked) == self.limits.unasked
            and abs(now - claim.newest_unasked[0]) <= self.limits.window
        ):
            claim.rules.add(Rule.UNASKED)

    def find_spoofing(self) -> list[Spoofing]:
        """Return one result for each device that lies, the oldest first."""
        suspicious: defaultdict[IPv4Address, list[Claim]] = defaultdict(list)
        for claim in self.claims.values():
            if claim.rules:
                suspicious[claim.address].append(claim)
        addresses = Counter(claim.mac for claims in suspicious.values() for claim in claims)

        lies: defaultdict[bytes, list[Lie]] = defaultdict(list)
        for address, claims in suspicious.items():
            if known := self.gateways.get(address):
                owners = sorted(known)
                false = [claim for claim in claims if claim.mac not in known]
            elif len(claims) == 1:
                owners, false = [], claims
            else:
                # Not simply "the first one is right". If the capture began during the attack,
                # that is the attacker, and the real router would get the blame.
                claims.sort(key=lambda claim: (claim.unasked, addresses[claim.mac], claim.first))
                owners, false = [claims[0].mac], claims[1:]
            # The real owner decides if this is the address of a router. The liar gets the
            # packets of others too, as soon as his attack works.
            gateway = {Rule.GATEWAY for owner in owners if self._is_router(owner)}
            for claim in false:
                lies[claim.mac].append(Lie(claim, claim.rules | gateway, owners))

        result = []
        for mac, found in lies.items():
            found.sort(key=lambda lie: lie.claim.first)
            # Some captures never say who received a packet, and then "no" would be a guess.
            gets_traffic = self._is_router(mac) if self.behind else None
            result.append(Spoofing(mac, found, gets_traffic))
        return sorted(result, key=lambda spoofing: spoofing.lies[0].claim.first)
