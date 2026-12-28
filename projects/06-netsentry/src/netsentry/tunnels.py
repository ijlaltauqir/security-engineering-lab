"""Find DNS tunnels: data that is hidden in the names of DNS questions.

Nearly every network lets DNS out. Whoever owns example.com gets every question for a name that
ends with example.com. So a program can write a stolen file into such names, piece by piece,
and the DNS server of the victim itself carries it out.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from netsentry.dns import PORT, Name, NotDns, read_names
from netsentry.packets import Packet
from netsentry.reader import Summary
from netsentry.scans import Address, Source, source_of

# An attacker can invent as many names as he wants, and each one needs memory.
MAX_KNOWN = 200_000  # in one window
MAX_ADDRESSES = 100  # for each tunnel

# Normally the last two labels are what somebody can own, such as example.com. Under these
# endings it is one more. Each one is in the Public Suffix List, so no attacker can own it.
COUNTRY_ENDINGS = """
    ac.id ac.in ac.jp ac.uk co.id co.il co.in co.jp co.kr co.nz co.th co.uk co.za com.ar com.au
    com.bd com.br com.cn com.co com.eg com.hk com.mx com.my com.ng com.pk com.sa com.sg com.tr
    com.tw com.ua com.vn edu.au edu.cn edu.pk go.jp gov.au gov.cn gov.in gov.pk gov.uk ne.jp
    net.au net.br net.cn net.in net.pk or.jp org.au org.br org.cn org.pk org.uk
"""
LABELS_OF_OWNER = {tuple(ending.encode().split(b".")): 3 for ending in COUNTRY_ENDINGS.split()}
# "Which name has this address?" Here the owner has a network: a /16, or a /32 in IPv6.
LABELS_OF_OWNER |= {(b"in-addr", b"arpa"): 4, (b"ip6", b"arpa"): 10}

Topic = Name | Address  # a domain, or a server that gets something that is not DNS


class Rule(StrEnum):
    NAMES = "names"  # the names carry too much data
    NOT_DNS = "not_dns"  # the port of DNS is used for something else

    @property
    def technique(self) -> str:
        """MITRE ATT&CK: Application Layer Protocol: DNS, and Non-Standard Port."""
        return "T1071.004" if self is Rule.NAMES else "T1571"


@dataclass(frozen=True)
class Limits:
    """How many bytes one client may tell one domain or server in one window."""

    window: timedelta = timedelta(minutes=5)
    names: int = 1_000  # iodine needs 1,400 only to connect
    # Higher, because a long DNS message over TCP has several packets, and only the first one
    # can be read here.
    not_dns: int = 10_000


@dataclass(frozen=True, slots=True)
class Message:
    time: datetime
    source: Address
    server: Address
    name: Name | None  # None if it is not DNS
    data: int  # how many bytes it can carry


@dataclass(slots=True)
class Talk:
    """What one client said about one topic in the last minutes."""

    messages: deque[Message] = field(default_factory=deque)
    names: set[Name] = field(default_factory=set)
    data: int = 0

    def add(self, message: Message) -> None:
        self.messages.append(message)
        self.data += message.data
        if message.name is not None:
            self.names.add(message.name)

    def forget_oldest(self) -> None:
        message = self.messages.popleft()
        self.data -= message.data
        if message.name is not None:
            self.names.remove(message.name)


@dataclass
class Tunnel:
    """Everything that went to one domain or server, from all clients that broke the limit."""

    topic: Topic
    rule: Rule
    first: datetime
    last: datetime
    clients: set[Source] = field(default_factory=set)
    # Dictionaries keep the order, so the same capture always gives the same report.
    sources: dict[Address, None] = field(default_factory=dict)
    servers: dict[Address, None] = field(default_factory=dict)
    messages: int = 0
    data: int = 0
    characters: Counter[int] = field(default_factory=Counter)
    longest_label: int = 0
    example: Message | None = None  # the one with the most data

    def add(self, message: Message) -> None:
        self.first = min(self.first, message.time)
        self.last = max(self.last, message.time)
        for known, address in (self.sources, message.source), (self.servers, message.server):
            if len(known) < MAX_ADDRESSES:
                known[address] = None
        self.messages += 1
        self.data += message.data
        if self.example is None or message.data > self.example.data:
            self.example = message
        if message.name is not None:
            said, _ = split_name(message.name)
            self.characters.update(b"".join(said))
            self.longest_label = max(self.longest_label, *map(len, said), 0)


class DnsWatch:
    """Adds up how much every client tells every domain, in a window that slides."""

    def __init__(
        self, summary: Summary, limits: Limits | None = None, max_known: int = MAX_KNOWN
    ) -> None:
        self.summary = summary
        self.limits = limits or Limits()
        self.max_known = max_known
        self.talks: dict[tuple[Source, Topic], Talk] = {}
        # All messages of all talks, the oldest first. So nothing old is ever kept.
        self.recent: deque[tuple[datetime, tuple[Source, Topic]]] = deque()
        self.tunnels: dict[Topic, Tunnel] = {}

    def follow(self, packets: Iterable[Packet]) -> Iterator[Packet]:
        """Learn from the messages to DNS servers, and pass on every packet."""
        for packet in packets:
            if len(self.recent) >= self.max_known:
                self.summary.stopped = "there are too many DNS names"
                return
            # Without a payload, it only opens or closes a TCP connection.
            if packet.destination_port == PORT and (packet.payload or packet.is_cut):
                self.summary.dns += 1
                self._read(packet)
            yield packet

    def _read(self, packet: Packet) -> None:
        ends = packet.time, packet.source, packet.destination
        try:
            names = read_names(packet)
        except NotDns as reason:
            self.summary.unread_dns += 1
            if packet.is_cut:
                self.summary.add_problem("a DNS message is cut, so a name can be hidden")
                return
            self.summary.add_problem(f"port {PORT}, but {reason}")
            # Nobody knows what this is, so all of it can be data.
            message = Message(*ends, name=None, data=len(packet.payload))
            self._hear(packet.destination, Rule.NOT_DNS, self.limits.not_dns, message)
            return
        for name in names:
            said, domain = split_name(name)
            message = Message(*ends, name, data_in(b"".join(said)))
            self._hear(domain, Rule.NAMES, self.limits.names, message)

    def _hear(self, topic: Topic, rule: Rule, limit: int, message: Message) -> None:
        self._forget_before(message.time)
        client = source_of(message.source)
        tunnel = self.tunnels.get(topic)
        if tunnel and client in tunnel.clients:
            tunnel.add(message)
            return
        talk = self.talks.setdefault((client, topic), Talk())
        # The same name again says nothing new. And the server of the victim knows the answer
        # already, so it does not ask the owner of the domain a second time.
        if message.name in talk.names:
            return
        talk.add(message)
        self.recent.append((message.time, (client, topic)))
        if talk.data >= limit:
            if tunnel is None:
                tunnel = Tunnel(topic, rule, first=message.time, last=message.time)
                self.tunnels[topic] = tunnel
            tunnel.clients.add(client)
            for earlier in talk.messages:  # this message is one of them
                tunnel.add(earlier)

    def _forget_before(self, now: datetime) -> None:
        # abs, because the clock of the computer can be set back during the capture.
        while self.recent and abs(now - self.recent[0][0]) > self.limits.window:
            _, key = self.recent.popleft()
            talk = self.talks[key]
            talk.forget_oldest()
            if not talk.messages:
                del self.talks[key]

    def find_tunnels(self) -> list[Tunnel]:
        """Return one result for each domain or server, the oldest first."""
        return sorted(self.tunnels.values(), key=lambda tunnel: tunnel.first)


def split_name(name: Name) -> tuple[Name, Name]:
    """Return what the client chose, and the domain. The owner of the domain hears it."""
    # DNS does not care about upper and lower case. Without lower(), a client could write the
    # domain in a new way each time, and it would look like many domains.
    size = LABELS_OF_OWNER.get(tuple(label.lower() for label in name[-2:]), 2)
    return name[:-size], tuple(label.lower() for label in name[-size:])


def data_in(text: bytes) -> int:
    """Estimate how many bytes of information are in a text: its length times its entropy.

    "aaaaaaaa" says almost nothing, and "x7Kq92Lm" can be 8 characters of a stolen file. But the
    result is never 0, because a client that only counts names also tells something.
    """
    return max(1, math.ceil(len(text) * entropy(Counter(text)) / 8))


def entropy(characters: Counter[int]) -> float:
    """Shannon entropy: how many bits one character says on average."""
    total = characters.total()
    return sum(count / total * math.log2(total / count) for count in characters.values())
