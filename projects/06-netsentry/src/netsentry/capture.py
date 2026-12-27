"""Read the frames out of a capture file, in the formats pcap and pcapng.

A file can be damaged by accident or on purpose. For a security tool, "I saw nothing" must not
look like "there was nothing". So a packet that cannot be read is reported and never skipped,
and a file that ends too early is an error.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import BinaryIO

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MICROSECONDS = 1_000_000  # per second
NANOSECONDS = 1_000_000_000

# The first four bytes of a pcap file say in which byte order the computer wrote its numbers
# ("<" is little-endian, ">" is big-endian), and how exact its clock was.
PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", MICROSECONDS),
    b"\xa1\xb2\xc3\xd4": (">", MICROSECONDS),
    b"\x4d\x3c\xb2\xa1": ("<", NANOSECONDS),
    b"\xa1\xb2\x3c\x4d": (">", NANOSECONDS),
}
GZIP = b"\x1f\x8b"

# A pcapng file is a list of blocks. The type of the first one is the same in both byte orders.
SECTION = b"\x0a\x0d\x0d\x0a"
BYTE_ORDERS = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
INTERFACE_BLOCK, OLD_PACKET_BLOCK, SIMPLE_PACKET_BLOCK, PACKET_BLOCK = 1, 2, 3, 6
OPTION_END, OPTION_RESOLUTION, OPTION_OFFSET = 0, 9, 14

# A length in the file is only a claim. Without these limits, 16 bytes could ask for 4 GB.
MAX_PACKET = 262_144  # the most that tcpdump saves of one packet
MAX_BLOCK = 16 * 1024 * 1024  # the same limit as in Wireshark


class CaptureError(ValueError):
    """The file is damaged, and nobody knows where the next packet begins."""


class BadPacket(ValueError):
    """This packet cannot be read or trusted, but the next one can."""


@dataclass(frozen=True, slots=True)
class Frame:
    time: datetime
    link_type: int  # which kind of header the data begins with
    data: bytes
    length: int  # in the network. More than len(data) if only the beginning was saved


@dataclass(frozen=True, slots=True)
class Interface:
    """A network card. One pcapng file can have packets from several of them."""

    link_type: int
    ticks_per_second: int
    offset: int  # seconds to add to every time


def read_frames(stream: BinaryIO) -> Iterator[Frame | BadPacket]:
    """Yield every packet in the file.

    A bad one is yielded and not raised, because a generator cannot continue after it raised.
    """
    magic = stream.read(4)
    if magic in PCAP_FORMATS:
        yield from _read_pcap(stream, *PCAP_FORMATS[magic])
    elif magic == SECTION:
        yield from _read_pcapng(stream)
    elif magic.startswith(GZIP):
        raise CaptureError("the file is compressed. Unpack it first, for example with zcat")
    else:
        raise CaptureError("this is not a pcap or pcapng file")


def _read_pcap(stream: BinaryIO, order: str, ticks_per_second: int) -> Iterator[Frame | BadPacket]:
    major, minor, link = struct.unpack(order + "HH12xI", _read(stream, 20))
    if (major, minor) != (2, 4):
        raise CaptureError(f"pcap version {major}.{minor} is not supported")
    # The upper half of the number can say how many bytes of checksum follow each packet.
    interface = Interface(link & 0xFFFF, ticks_per_second, offset=0)

    while header := stream.read(16):
        if len(header) < 16:
            raise CaptureError("the file ends in the middle of a packet")
        seconds, fraction, saved, length = struct.unpack(order + "IIII", header)
        if saved > MAX_PACKET:
            raise CaptureError(f"a packet claims to have {saved:,} bytes")
        data = _read(stream, saved)
        if fraction >= ticks_per_second:
            yield BadPacket("impossible time")
        else:
            yield _frame(interface, seconds * ticks_per_second + fraction, data, length)


def _read_pcapng(stream: BinaryIO) -> Iterator[Frame | BadPacket]:
    interfaces: list[Interface] = []
    for order, block_type, body in _read_blocks(stream):
        if block_type == int.from_bytes(SECTION):
            major = struct.unpack_from(order + "H", body, 4)[0]
            if major != 1:
                raise CaptureError(f"pcapng version {major} is not supported")
            interfaces = []  # a new section describes its own interfaces
        elif block_type == INTERFACE_BLOCK:
            interfaces.append(_read_interface(order, body))
        elif block_type == PACKET_BLOCK:
            yield _read_packet_block(order, body, interfaces)
        elif block_type == SIMPLE_PACKET_BLOCK:
            yield BadPacket("saved without a time")
        elif block_type == OLD_PACKET_BLOCK:
            yield BadPacket("saved in the old packet block, which is not supported")
        # Other blocks hold comments, names or statistics. The format says: skip them.


def _read_blocks(stream: BinaryIO) -> Iterator[tuple[str, int, bytes]]:
    """Yield the byte order, the type and the content of every block."""
    order = "<"
    header = SECTION + _read(stream, 4)
    while header:
        if len(header) < 8:
            raise CaptureError("the file ends in the middle of a block")
        beginning, smallest = b"", 12
        if header.startswith(SECTION):
            # Every section can have another byte order, and this is needed to read its length.
            beginning, smallest = _read(stream, 4), 28
            if beginning not in BYTE_ORDERS:
                raise CaptureError("a section has an unknown byte order")
            order = BYTE_ORDERS[beginning]
        block_type, length = struct.unpack(order + "II", header)
        if length % 4 or not smallest <= length <= MAX_BLOCK:
            raise CaptureError(f"a block claims to have {length:,} bytes")
        body = beginning + _read(stream, length - 12 - len(beginning))
        if _read(stream, 4) != header[4:]:
            raise CaptureError("a block has two different lengths")
        yield order, block_type, body
        header = stream.read(8)


def _read_interface(order: str, body: bytes) -> Interface:
    ticks_per_second, offset = MICROSECONDS, 0
    try:
        link_type = struct.unpack_from(order + "H", body)[0]
        position = 8
        while position < len(body):
            code, size = struct.unpack_from(order + "HH", body, position)
            value = body[position + 4 : position + 4 + size]
            if code == OPTION_END:
                break
            if code == OPTION_RESOLUTION:
                # 6 means 10^6 ticks per second. With the highest bit set, it is a power of 2.
                exponent = struct.unpack("B", value)[0]
                ticks_per_second = 2 ** (exponent & 0x7F) if exponent & 0x80 else 10**exponent
            elif code == OPTION_OFFSET:
                offset = struct.unpack(order + "q", value)[0]
            position += 4 + size + (-size % 4)  # every option is filled up to 4 bytes
    except struct.error:
        # Every packet of this interface would have a wrong time or type.
        raise CaptureError("the description of an interface is damaged") from None
    return Interface(link_type, ticks_per_second, offset)


def _read_packet_block(order: str, body: bytes, interfaces: list[Interface]) -> Frame | BadPacket:
    if len(body) < 20:
        return BadPacket("the packet block is too short")
    number, high, low, saved, length = struct.unpack_from(order + "IIIII", body)
    if number >= len(interfaces):
        return BadPacket("it belongs to an interface that is not in the file")
    data = body[20 : 20 + saved]
    if len(data) < saved:
        return BadPacket("it is longer than its block")
    return _frame(interfaces[number], high << 32 | low, data, length)


def _frame(interface: Interface, ticks: int, data: bytes, length: int) -> Frame | BadPacket:
    try:
        # Only whole numbers. A float is not exact enough for a date in nanoseconds.
        microseconds = ticks * MICROSECONDS // interface.ticks_per_second
        time = EPOCH + timedelta(seconds=interface.offset, microseconds=microseconds)
    except OverflowError:
        return BadPacket("impossible time")
    return Frame(time, interface.link_type, data, length)


def _read(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) < size:
        raise CaptureError("the file ends in the middle of a packet")
    return data
