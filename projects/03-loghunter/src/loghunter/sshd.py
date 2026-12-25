"""Turn the messages of OpenSSH into typed events.

The danger here is that the client chooses the user name. It can hold spaces and even a
full fake address. This is a real line, and the login came from 192.0.2.10:

    Failed password for invalid user root from 198.51.100.7 port 22 ssh2 from 192.0.2.10
    port 45077 ssh2

A parser that believes the first address blames, and maybe blocks, somebody innocent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, ip_address

from loghunter.records import BadLine, Record


class Kind(StrEnum):
    ACCEPTED = "accepted"  # logged in
    PARTIAL = "partial"  # one factor was right, another one is still needed
    FAILED = "failed"  # one wrong attempt
    # sshd says this once per connection, before any attempt. Not an attempt by itself.
    INVALID_USER = "invalid_user"


@dataclass(frozen=True)
class Event:
    line: int  # where to find the evidence in the log
    time: datetime
    host: str
    pid: int | None
    kind: Kind
    user: str  # chosen by the client, so never trust or print it raw
    valid_user: bool  # False also for a real user that AllowUsers keeps out
    address: IPv4Address | IPv6Address
    port: int | None
    method: str | None
    count: int  # syslog can fold equal lines into one


# sshd cannot make a message longer than 1024 characters. The limit has a reason: on a
# message of 60,000 characters, made for this purpose, the patterns below need 2 seconds.
MAX_MESSAGE = 2048

# In all patterns ".*" takes as much as it can, so the address is the last one that fits.
_ORIGIN = r" from (?P<address>\S+) port (?P<port>\d{1,5})"
_RESULT = re.compile(
    r"(?P<kind>Accepted|Partial|Failed) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*)" + _ORIGIN + r" ssh2(?:: .*)?(?: \[preauth\])?",
    re.ASCII,
)
_INVALID_USER = re.compile(r"Invalid user (?P<user>.*)" + _ORIGIN + r"(?: \[preauth\])?", re.ASCII)
# A list, not ".*": "for" is also a normal word in one of these texts.
_PAM_FAILURE = re.compile(
    r"error: PAM: (?:Authentication failure|Permission denied"
    r"|User not known to the underlying authentication module"
    r"|Have exhausted maximum number of retries for service)"
    r" for (?P<invalid>illegal user )?(?P<user>.*) from (?P<address>\S+)",
    re.ASCII,
)
_REPEATED = re.compile(r"message repeated (?P<count>\d{1,9}) times: \[ (?P<message>.*)\]", re.ASCII)

# A message that starts like a login result but fits no pattern must not disappear quietly.
_LOOKS_LIKE_LOGIN = re.compile(
    r"(?:Accepted|Partial|Failed) \S+ for |Invalid user |error: PAM: .* from |"
    r"message repeated "
)
_ORIGIN_THEN_DETAILS = re.compile(r" from \S+ port \d{1,5} ssh2: ", re.ASCII)


def parse_event(number: int, record: Record) -> Event | None:
    """Return the login event in a record from sshd, or None if it is about something else."""
    message, count = record.message, 1
    if len(message) > MAX_MESSAGE:
        raise BadLine("longer than any message from sshd")
    if repeated := _REPEATED.fullmatch(message):
        message, count = repeated["message"], int(repeated["count"])

    if match := _RESULT.fullmatch(message):
        _refuse_two_origins(match)
        if match["kind"] == "Failed" and match["method"] == "keyboard-interactive/pam":
            return None  # the same attempt is always logged as "error: PAM" too
        kind, method = Kind(match["kind"].lower()), match["method"]
        valid_user, port = not match["invalid"], int(match["port"])
    elif match := _INVALID_USER.fullmatch(message):
        kind, method, valid_user, port = Kind.INVALID_USER, None, False, int(match["port"])
    elif match := _PAM_FAILURE.fullmatch(message):
        kind, method, valid_user, port = Kind.FAILED, "pam", not match["invalid"], None
    elif _LOOKS_LIKE_LOGIN.match(message):
        raise BadLine("looks like a login result, but the format is unknown or cut off")
    else:
        return None

    # Any user can run: logger -t sshd "Accepted password for root from ...". The program
    # name is then false, but the uid from journald is not. sshd itself runs as root.
    if record.writer_uid not in (None, 0):
        raise BadLine(f"login result written by uid {record.writer_uid}, not by sshd")
    try:
        address = ip_address(match["address"])
    except ValueError as error:
        raise BadLine("the source is not an IP address") from error

    return Event(
        line=number,
        time=record.time,
        host=record.host,
        pid=record.pid,
        kind=kind,
        user=match["user"],
        valid_user=valid_user,
        address=address,
        port=port,
        method=method,
        count=count,
    )


def _refuse_two_origins(match: re.Match[str]) -> None:
    """Stop if the client could have written the last address on the line.

    After the address, sshd adds details of the key. For a certificate they include its
    name, which the client chooses. So text from the client can stand on both sides of
    the real address, and nothing in the line tells which one is real. A password has no
    details, so there the last address is always from sshd.
    """
    if match["method"] != "password" and _ORIGIN_THEN_DETAILS.search(match["user"]):
        raise BadLine("two possible source addresses, one of them may be fake")
