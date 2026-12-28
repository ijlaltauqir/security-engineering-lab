"""Find passwords that are sent without encryption, in HTTP and FTP.

Everybody on the way can read them: a computer in the same Wi-Fi, the router, the provider. This
module can read them too, so it must not make it worse: a password is never in a result.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import unquote_to_bytes

from netsentry.dns import show_text
from netsentry.packets import FLAGS, Packet
from netsentry.reader import Summary
from netsentry.scans import Address

TECHNIQUE = "T1040"  # MITRE ATT&CK: Network Sniffing. This is what an attacker could do here

# Bytes of one message that are looked at. A login is short, and a message can be a whole film.
MAX_SIZE = 16_384
MAX_MESSAGES = 50_000  # that are kept at the same time
MAX_SHOWN = 100  # clients and users of one service

HTTP_PORT, FTP_PORT = 80, 21
# How a packet begins that begins a message. On any port, because web servers are everywhere.
START = re.compile(
    rb"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|PROPFIND|USER) ", re.IGNORECASE
)
FTP_LOGIN = re.compile(rb"USER ([^\r\n]*)\r?\nPASS ([^\r\n]+)", re.IGNORECASE)
WITHOUT_PASSWORD = {b"anonymous", b"ftp"}  # public FTP servers. The "password" can be anything

REQUEST = re.compile(rb"\S+ (\S+) HTTP/1\.[01]")
BASIC = re.compile(rb"^(?:Proxy-)?Authorization:[ \t]*Basic[ \t]+(\S+)", re.IGNORECASE | re.M)
CONTENT = re.compile(rb"^Content-Type:[ \t]*(\S+)", re.IGNORECASE | re.M)
JSON_TEXT = re.compile(rb'"([^"\\]+)"\s*:\s*"((?:[^"\\]|\\.)+)"')
# The names of fields in a form, such as password, new_password2, user[pwd] or pass. But not
# compass, and not password_hint.
PASSWORD_FIELD = re.compile(rb"(.*(password|passwd|pwd)|(.*[^a-z])?pass)\d?\W?", re.IGNORECASE)
USER_FIELD = re.compile(rb".*(user|login|mail).*", re.IGNORECASE)


class Rule(StrEnum):
    """How the password was sent."""

    BASIC = "basic"  # in the header of an HTTP request. Base64 is not encryption
    FORM = "form"  # in the body of an HTTP request
    URL = "url"  # in the address. Then it is also in the history and in the log of the server
    FTP = "ftp"  # the commands USER and PASS. The mail protocol POP3 has the same ones


Login = tuple[Rule, bytes | None]  # and the name of the user, if there is one
Connection = tuple[Address, int | None, Address, int | None]


@dataclass(slots=True)
class Message:
    """What one side said in one TCP connection, from the start of a request."""

    time: datetime
    number: int  # of its first packet, the same as in Wireshark
    client: Address
    server: Address
    port: int
    start: int  # the TCP number of its first byte
    pieces: dict[int, bytes] = field(default_factory=dict)  # by their position in the message
    size: int = 0
    is_cut: bool = False

    def add(self, packet: Packet) -> None:
        # After 2**32, TCP begins again with 0.
        position = (_first_number(packet) - self.start) % 2**32
        if position >= MAX_SIZE:
            return  # too late in the message, or from before it
        self.is_cut |= packet.is_cut
        piece = packet.payload[: MAX_SIZE - position]
        old = self.pieces.get(position, b"")
        if len(piece) <= len(old):
            return  # sent twice, because the first one was lost on the way
        self.size += len(piece) - len(old)
        if self.size > 2 * MAX_SIZE:
            # Pieces that overlap everywhere. Only an attacker sends this, to fill the memory.
            self.is_cut = True
            return
        self.pieces[position] = piece

    def text(self) -> bytes:
        """Put the pieces in the right order. If one is missing, end there and remember it."""
        text = b""
        for position, piece in sorted(self.pieces.items()):
            if position > len(text):
                self.is_cut = True
                break
            text += piece[len(text) - position :]
        return text


@dataclass
class Service:
    """A server that gets passwords without encryption."""

    server: Address
    port: int
    first: datetime
    last: datetime
    rules: set[Rule] = field(default_factory=set)
    logins: int = 0
    # Dictionaries keep the order, so the same capture always gives the same report.
    clients: dict[Address, None] = field(default_factory=dict)
    users: dict[str, None] = field(default_factory=dict)

    def add(self, message: Message, login: Login) -> None:
        rule, user = login
        self.first = min(self.first, message.time)
        self.last = max(self.last, message.time)
        self.rules.add(rule)
        self.logins += 1
        if len(self.clients) < MAX_SHOWN:
            self.clients[message.client] = None
        if user and len(self.users) < MAX_SHOWN:
            self.users[hide(user)] = None


class CleartextWatch:
    """Collects the beginning of every HTTP request and FTP login, and looks for passwords."""

    def __init__(self, summary: Summary, max_messages: int = MAX_MESSAGES) -> None:
        self.summary = summary
        self.max_messages = max_messages
        self.messages: dict[Connection, Message] = {}
        # There are never more of them than flows, and the number of flows has a limit.
        self.services: dict[tuple[Address, int], Service] = {}

    def follow(self, packets: Iterable[Packet]) -> Iterator[Packet]:
        """Learn from the TCP packets that have data, and pass on every packet."""
        for packet in packets:
            if packet.data:  # only TCP packets have this number
                self._read(packet)
            yield packet

    def _read(self, packet: Packet) -> None:
        connection = packet.source, packet.source_port, packet.destination, packet.destination_port
        message = self.messages.get(connection)
        start = _first_number(packet)
        # With the same number, it is the same request, and it was only sent twice.
        if START.match(packet.payload) and (message is None or message.start != start):
            if message is not None:
                self._finish(connection)
            elif len(self.messages) >= self.max_messages:
                self._finish(next(iter(self.messages)))  # the oldest one
            message = self.messages[connection] = Message(
                packet.time,
                self.summary.packets,
                packet.source,
                packet.destination,
                packet.destination_port,
                start,
            )
        if message is not None:
            message.add(packet)
        elif packet.is_cut and packet.destination_port in (HTTP_PORT, FTP_PORT):
            self._report_unread(self.summary.packets)

    def _finish(self, connection: Connection) -> None:
        """Look for passwords in a message, and forget it."""
        message = self.messages.pop(connection)
        for login in find_logins(message.text()):
            key = message.server, message.port
            if key not in self.services:
                self.services[key] = Service(*key, first=message.time, last=message.time)
            self.services[key].add(message, login)
        if message.is_cut:
            self._report_unread(message.number)

    def _report_unread(self, number: int) -> None:
        self.summary.unread += 1
        self.summary.add_problem("a request is cut, so a password can be hidden", number)

    def find_services(self) -> list[Service]:
        """Return one result for each server and port, the oldest first."""
        for connection in list(self.messages):
            self._finish(connection)
        return sorted(self.services.values(), key=lambda service: service.first)


def _first_number(packet: Packet) -> int:
    """Return the number of the first byte. A SYN counts as one byte, and data can follow it."""
    return packet.sequence + bool(packet.flags & FLAGS["SYN"])


def find_logins(text: bytes) -> Iterator[Login]:
    """Find the passwords in one message, but return only who they belong to."""
    if login := FTP_LOGIN.match(text):
        if login[1].strip().lower() not in WITHOUT_PASSWORD:
            yield Rule.FTP, login[1]
        return
    head, _, body = text.partition(b"\r\n\r\n")
    request_line, _, headers = head.partition(b"\r\n")
    request = REQUEST.fullmatch(request_line)
    if request is None:
        return
    if basic := BASIC.search(headers):
        yield Rule.BASIC, _user_of_basic(basic[1])
    _, _, query = request[1].partition(b"?")
    yield from _find_in_fields(Rule.URL, _split_form(query))
    content = CONTENT.search(headers)
    if content and b"urlencoded" in content[1].lower():
        yield from _find_in_fields(Rule.FORM, _split_form(body))
    elif body.lstrip().startswith((b"{", b"[")):
        # JSON. The header does not help here: a browser often says "text/plain" for it.
        # Not json.loads, because the body can be cut, or have thousands of brackets.
        yield from _find_in_fields(Rule.FORM, JSON_TEXT.findall(body))


def _user_of_basic(value: bytes) -> bytes | None:
    try:
        user, colon, _ = base64.b64decode(value, validate=True).partition(b":")
    except binascii.Error:
        return None  # cut or damaged. But somebody sent a password, so it is still reported
    return user if colon else None  # without the colon, this could be the password


def _split_form(text: bytes) -> list[tuple[bytes, bytes]]:
    """Split user=alice&password=... into names and values. An empty value is left out."""
    # Not parse_qsl from the standard library. In the first versions of Python 3.11 and 3.12, it
    # stops the program at a byte that is not ASCII.
    parts = [part.partition(b"=") for part in text.split(b"&")]
    return [(unquote_to_bytes(name), unquote_to_bytes(value)) for name, _, value in parts if value]


def _find_in_fields(rule: Rule, fields: list[tuple[bytes, bytes]]) -> Iterator[Login]:
    """Return at most one login. Many forms have the new password twice."""
    others = [(name, value) for name, value in fields if not PASSWORD_FIELD.fullmatch(name)]
    if len(others) < len(fields):
        # Only from the others. The name userPassword has "user" in it too, and then the
        # beginning of the password would be in the alert.
        yield rule, next((value for name, value in others if USER_FIELD.fullmatch(name)), None)


def hide(user: bytes) -> str:
    """Show only the beginning of a user name.

    It can be a secret itself. Some services take a key as the user name, and people write their
    password into the wrong field. The stars do not say how long it is.
    """
    return show_text(user[:2]) + "***"
