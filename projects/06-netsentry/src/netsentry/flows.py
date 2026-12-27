"""Group packets into flows. A flow is one conversation between two programs.

Attacks are easier to see in flows than in packets. A port scan is one computer with many
flows to different ports, and almost nothing in each of them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address

from netsentry.packets import Packet
from netsentry.reader import Summary

# After a pause, the same addresses and ports are most likely used by a new conversation.
IDLE = timedelta(minutes=5)
# Every flow needs memory, and somebody who sends false addresses can make as many as he wants.
MAX_FLOWS = 1_000_000


@dataclass(slots=True)
class Traffic:
    """Everything that went in one direction."""

    packets: int = 0
    bytes: int = 0
    flags: int = 0  # every TCP flag that was seen at least once

    def add(self, packet: Packet) -> None:
        self.packets += 1
        self.bytes += packet.size
        self.flags |= packet.flags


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
        if flow is None or abs(packet.time - flow.end) > IDLE:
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


def _begin_flow(packet: Packet) -> Flow:
    source = packet.source, packet.source_port
    destination = packet.destination, packet.destination_port
    if packet.is_answer:
        # The question is missing. Maybe the capture began too late, or the question was
        # refused as a bad packet. Without this line, a scanned server looks like the attacker.
        source, destination = destination, source
    return Flow(packet.protocol, *source, *destination, start=packet.time, end=packet.time)
