"""Read a whole capture, and count what happened to every packet in it."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO

from netsentry.capture import BadPacket, CaptureError, read_frames
from netsentry.packets import ArpMessage, Packet, Skipped, decode

MAX_PROBLEMS_KEPT = 10


@dataclass
class Summary:
    packets: int = 0
    in_flows: int = 0
    arp: int = 0
    dns: int = 0  # packets with a message to a DNS server. They are in flows too
    unread: int = 0  # good packets, but nobody can read what the program said in them
    skipped: Counter[Skipped] = field(default_factory=Counter)
    bad: int = 0
    # The first of the bad and unread ones. A file can have millions of them.
    problems: list[tuple[int, str]] = field(default_factory=list)
    stopped: str | None = None  # why the rest of the file was not read
    first: datetime | None = None  # the time of the oldest and the newest packet
    last: datetime | None = None

    @property
    def complete(self) -> bool:
        # A capture without any IP or ARP packet is most likely the wrong file.
        found_something = self.in_flows + self.arp > 0
        return found_something and not self.problems and self.stopped is None

    def add_problem(self, reason: str, number: int | None = None) -> None:
        """A packet could not be read, normally the newest one. The caller counts it."""
        if len(self.problems) < MAX_PROBLEMS_KEPT:
            self.problems.append((self.packets if number is None else number, reason))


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
                summary.add_problem(str(reason))
                continue
            if isinstance(packet, Skipped):
                summary.skipped[packet] += 1
                continue
            # Not simply the first and the last one in the file. The clock can be set back.
            summary.first = min(summary.first or packet.time, packet.time)
            summary.last = max(summary.last or packet.time, packet.time)
            yield packet
    except CaptureError as error:
        summary.stopped = str(error)
