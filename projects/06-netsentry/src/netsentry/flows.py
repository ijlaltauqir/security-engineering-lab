"""Group packets into flows. A flow is one conversation between two programs.

Attacks are easier to see in flows than in packets. A port scan is one computer with many
flows to different ports, and almost nothing in each of them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import NamedTuple

from netsentry.packets import FLAGS, Packet
from netsentry.reader import Summary

# After a pause, the same addresses and ports are most likely used by a new conversation.
IDLE = timedelta(minutes=5)
# Every flow needs memory, and somebody who sends false addresses can make as many as he wants.
MAX_FLOWS = 1_000_000


class Question(NamedTuple):
    """A TCP packet that wants to begin something."""

    time: datetime
    flags: int
    sequence: int  # its first number. Every new connection begins with a random one


@dataclass(slots=True)
class Traffic:
    """Everything that went in one direction."""

    packets: int = 0
    bytes: int = 0
    flags: int = 0  # every TCP flag that was seen at least once
    data: int = 0  # bytes that are not headers. Only counted for TCP
    # The sum of all flags cannot tell this. SYN and then ACK looks the same as one SYN+ACK.
    question: Question | None = None  # the first one
    accepted: bool = False  # said "this port is open"
    refused: bool = False  # said "this port is closed"

    def add(self, packet: Packet) -> None:
        self.packets += 1
        self.bytes += packet.size
        self.flags |= packet.flags
        self.data += packet.data
        if packet.is_question and self.question is None:
            self.question = Question(packet.time, packet.flags, packet.sequence)
        if packet.is_answer and packet.flags & FLAGS["RST"]:
            self.refused = True
        elif packet.is_answer:
            self.accepted = True


@dataclass(slots=True)
class Flow:
    protocol: str
    source: IPv4Address | IPv6Address  # the side that began
    source_port: int | None
    destination: IPv4Address | IPv6Address
    destination_port: int | None
    start: datetime
    end: datetime
    sent: Traffic = field(default_factory=Traffic)  # from source to destination
    received: Traffic = field(default_factory=Traffic)


def collect_flows(
    packets: Iterable[Packet], summary: Summary, max_flows: int = MAX_FLOWS
) -> list[Flow]:
    """Return all flows, in the order of their first packet."""
    flows: list[Flow] = []
    newest: dict[tuple[str, frozenset], Flow] = {}
    for packet in packets:
        sender = packet.source, packet.source_port
        receiver = packet.destination, packet.destination_port
        # A set has no order, so the answer finds the same flow as the question.
        key = packet.protocol, frozenset((sender, receiver))
        flow = newest.get(key)
        # abs, because the clock of the computer can be set back during the capture.
        if flow is None or abs(packet.time - flow.end) > IDLE or _opens_again(packet, flow):
            if len(flows) == max_flows:
                summary.stopped = f"there are more than {max_flows:,} flows"
                break
            flow = newest[key] = _begin_flow(packet)
            flows.append(flow)
        flow.start = min(flow.start, packet.time)
        flow.end = max(flow.end, packet.time)
        from_source = sender == (flow.source, flow.source_port)
        (flow.sent if from_source else flow.received).add(packet)
        summary.in_flows += 1
    return flows


def _opens_again(packet: Packet, flow: Flow) -> bool:
    """Is this a new connection, but with the same ports as the last one?

    Without this, a program that always uses the same port would have only one long flow. If no
    answer comes, a computer sends the same SYN again, and then the number is the same too.
    """
    if not (packet.is_question and packet.flags & FLAGS["SYN"]):
        return False
    from_source = (packet.source, packet.source_port) == (flow.source, flow.source_port)
    before = (flow.sent if from_source else flow.received).question
    return before is not None and before.sequence != packet.sequence


def _begin_flow(packet: Packet) -> Flow:
    source = packet.source, packet.source_port
    destination = packet.destination, packet.destination_port
    if packet.is_answer:
        # The question is missing. Maybe the capture began too late, or the question was
        # refused as a bad packet. Without this line, a scanned server looks like the attacker.
        source, destination = destination, source
    return Flow(packet.protocol, *source, *destination, start=packet.time, end=packet.time)
