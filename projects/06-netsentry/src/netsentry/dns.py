"""Read the names that a client sends to a DNS server.

A name is a list of labels. In a message, www.example.com is 3www 7example 3com 0: first the
length of a label, then its text. The text can have every byte, also a dot or a line break.
"""

from __future__ import annotations

import struct
from string import ascii_letters, digits

from netsentry.packets import Packet

Name = tuple[bytes, ...]  # the labels, such as (b"www", b"example", b"com")

PORT = 53
HEADER = struct.Struct(">4xH6x")  # only the number of questions is needed
MAX_LABEL, MAX_NAME = 63, 255  # RFC 1035, 2.3.4. The name with all its length bytes
TYPE_AND_CLASS = 4  # bytes after the name

# Tunnels also use + / and =. Everything else can be a trick, such as a dot inside a label.
PLAIN = frozenset((ascii_letters + digits + "-_+/=").encode())


class NotDns(Exception):
    """These bytes are not a question to a DNS server."""


def read_names(packet: Packet) -> list[Name]:
    """Return the name of every question in this packet. Raises NotDns."""
    if packet.protocol == "udp":
        return [read_name(packet.payload)]
    # One TCP packet can have several messages, so there can be more in the missing part.
    if packet.is_cut:
        raise NotDns("the packet is cut")
    # TCP has no borders between messages, so two bytes before each one say how long it is.
    names, rest = [], packet.payload
    while rest:
        end = 2 + int.from_bytes(rest[:2])
        names.append(read_name(rest[2:end]))
        rest = rest[end:]
    return names


def read_name(message: bytes) -> Name:
    """Return the name in the question of one DNS message. Raises NotDns."""
    if len(message) < HEADER.size:
        raise NotDns("the DNS header is not complete")
    if HEADER.unpack_from(message) != (1,):
        raise NotDns("a DNS message without exactly one question")
    labels = []
    position = HEADER.size
    while length := _byte_at(message, position):
        # A larger number is a pointer to an earlier name, but there is no earlier name.
        if length > MAX_LABEL:
            raise NotDns("the DNS name has a wrong label")
        labels.append(message[position + 1 : position + 1 + length])
        position += 1 + length
        if position - HEADER.size >= MAX_NAME:
            raise NotDns("the DNS name is too long")
    if len(message) < position + 1 + TYPE_AND_CLASS:
        raise NotDns("the DNS question is not complete")
    return tuple(labels)


def _byte_at(message: bytes, position: int) -> int:
    if position >= len(message):
        raise NotDns("the DNS question is not complete")
    return message[position]


def show_name(name: Name) -> str:
    return ".".join(map(show_text, name)) or "."


def show_text(text: bytes) -> str:
    """Write a strange byte as a backslash and its number (RFC 1035, 5.1)."""
    return "".join(map(_show_byte, text))


def _show_byte(byte: int) -> str:
    return chr(byte) if byte in PLAIN else f"\\{byte:03}"
