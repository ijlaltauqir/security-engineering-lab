"""A false web server. It takes one request, records what it wants, and gives a fixed answer."""

from __future__ import annotations

import base64
import hmac
import re
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qsl

from honeytrap.connection import Connection
from honeytrap.decoys import BAD_REQUEST, answer_for, classify

# With "\n" alone too. It is wrong, but real servers take it, and simple attack tools send it.
END_OF_HEAD = re.compile(rb"\r?\n\r?\n")
REQUEST_LINE = re.compile(r"([A-Z]+) (.+?)(?: HTTP/[0-9.]+)?")
# Not int() alone, because it raises an error for a number with 5,000 digits.
LENGTH = re.compile(r"[0-9]{1,9}")
# Not json.loads, because the body can be cut, or have thousands of brackets.
JSON_TEXT = re.compile(r'"([^"\\]+)"\s*:\s*"((?:[^"\\]|\\.)*)"')

USER_FIELDS = {"username", "user", "login", "log", "email", "j_username", "pma_username"}
PASSWORD_FIELDS = {"password", "pass", "passwd", "pwd", "psd", "j_password", "pma_password"}

# The event "request" is only for a quick look. The event "data" has everything.
SHOWN = 200
KEY = secrets.token_bytes(32)


@dataclass(frozen=True)
class Request:
    method: str
    target: str
    headers: dict[str, str]
    length: int  # of the body, as the client says it. More can come, or less
    body: str


async def http(connection: Connection) -> None:
    is_whole = False
    try:
        await _read_request(connection)
        is_whole = True
    finally:
        # Also if the client left in the middle, or was too slow. Half a request can be enough to
        # see what it wanted.
        if connection.data:
            reply = _record_and_decide(connection, is_whole)
    await connection.send_last(reply)
    # Do not close yet. If there are bytes that nobody has read, the system sends a reset, and
    # the client can lose the answer. And what a client says after the answer is interesting.
    while True:
        await connection.read()


async def _read_request(connection: Connection) -> None:
    """Wait for a whole request, or for enough to see that it is none."""
    data = connection.data
    head = None
    while head is None:
        before = len(data)
        await connection.read()
        if not data[:1].isupper():
            return  # TLS, Remote Desktop and others. HTTP begins with a word such as GET
        # Only in what is new. A client that sends single bytes must not make us read all again
        # each time. The 3 bytes are for an end that comes in two parts.
        head = END_OF_HEAD.search(data, max(0, before - 3))

    request = parse(bytes(data))
    while request and len(data) < head.end() + request.length:
        await connection.read()


def _record_and_decide(connection: Connection, is_whole: bool) -> bytes:
    request = parse(bytes(connection.data))
    method = target = agent = username = password = None
    kind = "malformed"
    answer = BAD_REQUEST
    if request:
        method, target = request.method, request.target
        agent = request.headers.get("user-agent")
        username, password = find_login(request)
        kind = classify(method, target)
        answer = answer_for(method, target)

    bait = bait_for(connection.source)
    reply = answer.encode(bait, with_body=method != "HEAD")
    fields = {
        "kind": kind,
        "method": method,
        "target": target,
        "agent": agent,
        "username": username,
        "password": password,
        "bait": bait if is_whole and bait.encode() in reply else None,
    }
    connection.record(
        "request",
        status=answer.status if is_whole else None,  # null means that there was no answer
        **{name: value and value[:SHOWN] for name, value in fields.items()},
    )
    return reply


def bait_for(source: str) -> str:
    """The false password for this client. If it is used somewhere, we know who read it.

    It is not random. A client that asks twice must see the same file twice.
    """
    return hmac.digest(KEY, source.encode(), "sha256").hex()[:16]


def parse(data: bytes) -> Request | None:
    """Split a request into its parts. It can end anywhere. None means that it is not HTTP."""
    # In latin-1, every byte is one character. So this never fails.
    head, *rest = (part.decode("latin-1") for part in END_OF_HEAD.split(data, maxsplit=1))
    # Not splitlines(), because it also splits at characters such as \x85.
    first, *lines = head.split("\n")
    match = REQUEST_LINE.fullmatch(first.rstrip("\r"))
    if match is None:
        return None
    headers: dict[str, str] = {}
    for line in lines:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), value.strip())
    # Without a good number, there is no body for us. A body in chunks has no number too: it is
    # only in the event "data". If we took what is there, the result would depend on the network.
    said = headers.get("content-length", "")
    length = int(said) if LENGTH.fullmatch(said) else 0
    return Request(match[1], match[2], headers, length, "".join(rest)[:length])


def find_login(request: Request) -> tuple[str | None, str | None]:
    """Find a user name and a password in the header, the address, or the body."""
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "basic":
        try:
            username, colon, password = base64.b64decode(value).decode("latin-1").partition(":")
            if colon:
                return username, password
        except ValueError:
            pass  # not Base64. The event "data" has it

    query = request.target.partition("?")[2]
    fields = [
        # An empty password is an attempt too.
        *parse_qsl(query, keep_blank_values=True, encoding="latin-1"),
        *parse_qsl(request.body, keep_blank_values=True, encoding="latin-1"),
        *JSON_TEXT.findall(request.body),
    ]
    username = next((value for name, value in fields if name.lower() in USER_FIELDS), None)
    password = next((value for name, value in fields if name.lower() in PASSWORD_FIELDS), None)
    return username, password
