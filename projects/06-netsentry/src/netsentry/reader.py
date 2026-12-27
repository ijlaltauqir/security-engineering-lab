"""Read a whole capture, and count what happened to every packet in it."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from netsentry.capture import BadPacket, CaptureError, read_frames
from netsentry.packets import ArpMessage, Packet, Skipped, decode

MAX_PROBLEMS_KEPT = 10


@dataclass
class Summary:
    packets: int = 0
    in_flows: int = 0
    arp: int = 0
    skipped: Counter[Skipped] = field(default_factory=Counter)
    bad: int = 0
    # Only the first ones, because a file can have millions of bad packets.
    problems: list[tuple[int, str]] = field(default_factory=list)
    stopped: str | None = None  # why the rest of the file was not read

    @property
    def complete(self) -> bool:
        # A capture without any IP or ARP packet is most likely the wrong file.
        return self.in_flows + self.arp > 0 and not self.bad and self.stopped is None


def read_packets(stream: BinaryIO, summary: Summary) -> Iterator[Packet | ArpMessage]:
    try:
        for frame in read_frames(stream):
            # The same number as in Wireshark, so a person can look at the packet there.
            summary.packets += 1
            try:
                if isinstance(frame, BadPacket):
                    raise frame
                packet = decode(frame)
            except BadPacket as reason:
                summary.bad += 1
                if len(summary.problems) < MAX_PROBLEMS_KEPT:
                    summary.problems.append((summary.packets, str(reason)))
                continue
            if isinstance(packet, Skipped):
                summary.skipped[packet] += 1
                continue
            yield packet
    except CaptureError as error:
        summary.stopped = str(error)
