"""Understand the messages of OpenSSH, with loghunter (project 03).

    Failed password for root from 198.51.100.7 port 40101 ssh2

For syslog, this is only a text. A correlation cannot count the attempts of 198.51.100.7, because
the address is not in a field of its own.

To find the address looks easy, but the attacker chooses the user name, and can write a false
address into it. loghunter knows this trick. So it reads the message, and here it gets our names.
"""

from __future__ import annotations

from datetime import datetime

from loghunter.records import SSHD_PROGRAMS, BadLine, Record
from loghunter.sshd import Event as Login
from loghunter.sshd import Kind, parse_event

from minisiem.schema import LAST_PORT

# "message repeated 4 times: [ Failed password for root ... ]" is one line for four attempts. A rule
# counts events, so it must become four. But the number comes from outside, and could be a billion.
MOST_COPIES = 100


def translate(fields: dict[str, object]) -> list[dict[str, object]]:
    """Add what a login message means to the fields of a syslog line.

    One line can be several events. What is not from sshd, or not about a login, stays as it is.
    """
    if fields.get("process.name") not in SSHD_PROGRAMS:
        return [fields]
    record = Record(
        time=datetime.fromisoformat(str(fields["@timestamp"])),
        host=str(fields.get("host.name", "")),
        pid=None,
        message=str(fields["message"]),
    )
    try:
        login = parse_event(0, record)
        if login and (login.port or 0) > LAST_PORT:
            raise BadLine("there is no such port")
    except BadLine as error:
        # It begins like a login, but nobody knows what it says. Maybe because an attacker wants
        # this. So the event says it, and there is a rule for it.
        return [fields | {"event.module": "sshd", "labels.not_understood": str(error)}]
    if login is None:
        return [fields]
    # At least one. A false "repeated 0 times" must not make a line disappear.
    copies = max(1, min(login.count, MOST_COPIES))
    return [fields | _named(login)] * copies


def _named(login: Login) -> dict[str, object]:
    fields = {
        "event.module": "sshd",
        "event.category": "authentication",
        "event.action": f"ssh-{login.kind.replace('_', '-')}",
        "event.outcome": _outcome(login),
        "user.name": login.user,
        "source.ip": str(login.address),
        "source.port": login.port,
        "labels.method": login.method,
    }
    if login.count != 1:
        fields["labels.repeated"] = str(login.count)
    return fields


def _outcome(login: Login) -> str | None:
    if login.kind is Kind.ACCEPTED:
        return "success"
    # The method "none" is only the question which methods there are. Every client begins with it.
    if login.kind is Kind.FAILED and login.method != "none":
        return "failure"
    # "Invalid user" comes before the first attempt, and "Partial" before the second factor. If they
    # were failures, one attempt would count twice.
    return None
