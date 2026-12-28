"""Turn a frame into a typed packet: who sent how much to whom.

Every field was written by the sender, and the sender may be the attacker. So a length is
believed only if it fits to the bytes that are really there.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from ipaddress import IPv4Address, IPv6Address

from netsentry.capture import BadPacket, Frame

IPV4, IPV6, ARP = 0x0800, 0x86DD, 0x0806
VLAN_TAGS = {0x8100, 0x88A8}

ETHERNET = 1
# Link types that say what comes next: the position of this type, the length of the header, and
# the position of the MAC address of the sender.
TYPED_LINKS = {
    ETHERNET: (12, 14, 6),
    113: (14, 16, 6),  # Linux "cooked", from tcpdump -i any
    276: (0, 20, 12),  # the newer version of it
}
# Link types that begin with the IP header, after this number of bytes.
IP_LINKS = {12: 0, 101: 0, 228: 0, 229: 0, 0: 4, 108: 4}

# The headers. B, H and I are numbers with 1, 2 and 4 bytes, 4s is 4 bytes as they are, and
# x is a byte that is not needed here.
IPV4_HEADER = struct.Struct(">BxH2xHxB2x4s4s")
IPV6_HEADER = struct.Struct(">4xHBx16s16s")
EXTENSION_HEADER = struct.Struct(">BBH4x")
TCP_HEADER = struct.Struct(">HHI4xH6x")
UDP_HEADER = struct.Struct(">HHH2x")
ARP_MESSAGE = struct.Struct(">HHBBH6s4s6x4s")

# ARP for IPv4 in a normal network. Linux believes a message of both hardware types.
ARP_HARDWARE = {1, 6}
ARP_QUESTION, ARP_ANSWER = 1, 2

TCP, UDP = 6, 17
PROTOCOLS = {1: "icmp", 2: "igmp", 47: "gre", 50: "esp", 58: "icmpv6"}
HOP_BY_HOP, ROUTING, FRAGMENT, AUTHENTICATION, OPTIONS = 0, 43, 44, 51, 60
EXTENSIONS = {HOP_BY_HOP, ROUTING, FRAGMENT, AUTHENTICATION, OPTIONS}

FLAGS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
    "ECE": 0x40,
    "CWR": 0x80,
    "AE": 0x100,
}
SYN_ACK = FLAGS["SYN"] | FLAGS["ACK"]
RST_ACK = FLAGS["RST"] | FLAGS["ACK"]

# The largest packet on a normal network. Bigger ones exist only inside a computer, before the
# network card splits them.
NORMAL_PACKET = 1500


class Skipped(Enum):
    """A packet that is fine, but that does not belong to any flow."""

    NOT_IP = "not IP"
    # Only the first fragment has the port numbers.
    LATER_FRAGMENT = "later fragments"


@dataclass(frozen=True, slots=True)
class Packet:
    time: datetime
    protocol: str
    source: IPv4Address | IPv6Address
    source_port: int | None  # only TCP and UDP have ports
    destination: IPv4Address | IPv6Address
    destination_port: int | None
    size: int  # with the IP header, but without the Ethernet header
    flags: int = 0  # of TCP
    data: int = 0  # bytes after the TCP header
    sequence: int = 0  # the number of the first of these bytes, or of the SYN
    is_question: bool = False  # wants to begin something with TCP
    is_answer: bool = False  # surely sent by the side that did not begin
    next_hop: bytes | None = None  # the MAC address that this packet was handed to
    payload: bytes = b""  # what the program sent. Only TCP and UDP
    is_cut: bool = False  # the end is in another fragment, or was not saved


@dataclass(frozen=True, slots=True)
class ArpMessage:
    """ "I have the IP address `address`, and my network card is `mac`."

    A question says this too, so that the other side can answer. Nothing in it is ever checked.
    """

    time: datetime
    mac: bytes
    address: IPv4Address
    target: IPv4Address  # who should hear it, or in a question: who is wanted
    is_question: bool
    sent_by: bytes  # the MAC address in the frame around it. Normally the same as mac


@dataclass(frozen=True, slots=True)
class IpPacket:
    source: IPv4Address | IPv6Address
    destination: IPv4Address | IPv6Address
    size: int
    protocol: int
    content: bytes
    length: int  # of the content, with the bytes that were not saved
    whole: bool  # False if a part of it is in another fragment, or was not saved


def decode(frame: Frame) -> Packet | ArpMessage | Skipped:
    """Raises BadPacket if the headers are damaged, or if they contradict each other."""
    network, data = _network_layer(frame)
    if network == ARP:
        return _decode_arp(frame, data)
    if network not in (IPV4, IPV6):
        return Skipped.NOT_IP
    if data and _version(data) != (4 if network == IPV4 else 6):
        raise BadPacket("wrong IP version")
    missing = max(0, frame.length - len(frame.data))  # bytes that the capture did not save
    ip = _decode_ipv4(data, missing) if network == IPV4 else _decode_ipv6(data, missing)
    if ip is None:
        return Skipped.LATER_FRAGMENT
    # Only Ethernet says who receives the frame. An Ethernet frame begins with it.
    next_hop = frame.data[:6] if frame.link_type == ETHERNET else None
    if ip.protocol == TCP:
        return _decode_tcp(frame.time, ip, next_hop)
    if ip.protocol == UDP:
        return _decode_udp(frame.time, ip, next_hop)
    name = PROTOCOLS.get(ip.protocol, f"ip-{ip.protocol}")
    ends = ip.source, None, ip.destination, None
    return Packet(frame.time, name, *ends, ip.size, next_hop=next_hop)


def _version(data: bytes) -> int:
    """The first four bits of every IP packet."""
    return data[0] >> 4


def _network_layer(frame: Frame) -> tuple[int, bytes]:
    """Remove the header of the link, and say what comes after it."""
    data = frame.data
    if frame.link_type in IP_LINKS:
        data = data[IP_LINKS[frame.link_type] :]
        # If it is neither 4 nor 6, decode refuses the packet.
        return IPV4 if data and _version(data) == 4 else IPV6, data
    if frame.link_type not in TYPED_LINKS:
        raise BadPacket(f"link type {frame.link_type} is not supported")

    type_position, position, _ = TYPED_LINKS[frame.link_type]
    try:
        network = struct.unpack_from(">H", data, type_position)[0]
        while network in VLAN_TAGS:
            network = struct.unpack_from(">H", data, position + 2)[0]
            position += 4
    except struct.error:
        raise BadPacket("the link header is not complete") from None
    return network, data[position:]


def _decode_arp(frame: Frame, data: bytes) -> ArpMessage:
    if len(data) < ARP_MESSAGE.size:
        raise BadPacket("the ARP message is not complete")
    hardware, network, mac_size, address_size, kind, mac, address, target = ARP_MESSAGE.unpack_from(
        data
    )
    if (
        hardware not in ARP_HARDWARE
        or (network, mac_size, address_size) != (IPV4, 6, 4)
        or kind not in (ARP_QUESTION, ARP_ANSWER)
    ):
        raise BadPacket("an unknown kind of ARP message")
    position = TYPED_LINKS[frame.link_type][2]
    return ArpMessage(
        frame.time,
        mac,
        IPv4Address(address),
        IPv4Address(target),
        is_question=kind == ARP_QUESTION,
        sent_by=frame.data[position : position + 6],
    )


def _decode_ipv4(data: bytes, missing: int) -> IpPacket | None:
    """Return None for a later fragment."""
    if len(data) < IPV4_HEADER.size:
        raise BadPacket("the IP header is not complete")
    first, length, fragment, protocol, source, destination = IPV4_HEADER.unpack_from(data)
    header = (first & 0x0F) * 4  # the second four bits count in steps of 4 bytes
    if header < IPV4_HEADER.size:
        raise BadPacket("the length in the IP header is wrong")
    available = len(data) + missing
    size = available if _is_unsplit(length, available) else length
    if not header <= size <= available:
        raise BadPacket("the length in the IP header is wrong")
    offset, more_follow = (fragment & 0x1FFF) * 8, fragment & 0x2000
    if offset:
        _check_later_fragment(protocol, offset)
        return None
    return IpPacket(
        IPv4Address(source),
        IPv4Address(destination),
        size,
        protocol,
        content=data[header:size],
        length=size - header,
        whole=not missing and not more_follow,
    )


def _decode_ipv6(data: bytes, missing: int) -> IpPacket | None:
    """Return None for a later fragment."""
    if len(data) < IPV6_HEADER.size:
        raise BadPacket("the IP header is not complete")
    length, protocol, source, destination = IPV6_HEADER.unpack_from(data)
    position = IPV6_HEADER.size
    available = len(data) + missing
    # In IPv6, the length does not count this header.
    size = available if _is_unsplit(length, available) else position + length
    if size > available:
        raise BadPacket("the length in the IP header is wrong")
    data = data[:size]
    more_follow = 0

    # There can be more headers before the content, and each one names the next.
    while protocol in EXTENSIONS:
        if len(data) < position + EXTENSION_HEADER.size:
            raise BadPacket("the IP header is not complete")
        following, steps, fragment = EXTENSION_HEADER.unpack_from(data, position)
        if protocol == FRAGMENT:
            offset, more_follow = fragment & 0xFFF8, fragment & 1
            if offset:
                # What comes now is the middle of a message. It must not be read as a header,
                # because the sender could write any port number there.
                _check_later_fragment(following, offset)
                return None
            position += 8
        elif protocol == AUTHENTICATION:
            position += (steps + 2) * 4
        else:
            position += (steps + 1) * 8
        protocol = following

    return IpPacket(
        IPv6Address(source),
        IPv6Address(destination),
        size,
        protocol,
        content=data[position:],
        length=size - position,
        whole=not missing and not more_follow,
    )


def _check_later_fragment(protocol: int, offset: int) -> None:
    """Refuse a fragment that begins inside the TCP header.

    It can replace the flags of the first fragment, after a firewall has read them. This is an
    old attack, see RFC 1858, and no normal program makes such small fragments.
    """
    if protocol == TCP and offset < TCP_HEADER.size:
        raise BadPacket("a later fragment has a part of the TCP header")


def _is_unsplit(length: int, available: int) -> bool:
    """Is this a large packet that the network card will split? Then its length may be 0."""
    return length == 0 and available > NORMAL_PACKET


def _decode_tcp(time: datetime, ip: IpPacket, next_hop: bytes | None) -> Packet:
    _check_header("TCP", TCP_HEADER, ip)
    source_port, destination_port, sequence, rest = TCP_HEADER.unpack_from(ip.content)
    header = (rest >> 12) * 4
    _check_length("TCP", TCP_HEADER, ip, header)
    flags = rest & 0x1FF

    # "Yes, the port is open", or "no, it is closed". A reset can also end an old connection,
    # and then it can come from both sides. But only the answer to a packet without ACK has the
    # sequence number 0, see RFC 9293, 3.5.2.
    accepted = flags & SYN_ACK == SYN_ACK
    refused = flags & RST_ACK == RST_ACK and sequence == 0
    return Packet(
        time,
        "tcp",
        ip.source,
        source_port,
        ip.destination,
        destination_port,
        ip.size,
        flags,
        data=max(0, ip.length - header),  # 0 if the header goes on in the next fragment
        sequence=sequence,
        # In a conversation, every packet has ACK. Without it, somebody knocks at the door.
        is_question=not flags & RST_ACK,
        is_answer=accepted or refused,
        next_hop=next_hop,
        payload=ip.content[header:],
        is_cut=not ip.whole,
    )


def _decode_udp(time: datetime, ip: IpPacket, next_hop: bytes | None) -> Packet:
    _check_header("UDP", UDP_HEADER, ip)
    source_port, destination_port, length = UDP_HEADER.unpack_from(ip.content)
    _check_length("UDP", UDP_HEADER, ip, length)
    return Packet(
        time,
        "udp",
        ip.source,
        source_port,
        ip.destination,
        destination_port,
        ip.size,
        next_hop=next_hop,
        payload=ip.content[UDP_HEADER.size : length],
        is_cut=not ip.whole,
    )


def _check_header(name: str, header: struct.Struct, ip: IpPacket) -> None:
    if len(ip.content) >= header.size:
        return
    if ip.whole:
        raise BadPacket(f"the {name} header is not complete")
    raise BadPacket(f"the {name} header is cut, so ports or flags are hidden")


def _check_length(name: str, header: struct.Struct, ip: IpPacket, claimed: int) -> None:
    if claimed < header.size or (ip.whole and claimed > len(ip.content)):
        raise BadPacket(f"the length in the {name} header is wrong")
