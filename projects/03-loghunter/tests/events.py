"""Build an event in one short line, so each test shows only what matters for it."""

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

from loghunter.sshd import Event, Kind

START = datetime(2026, 1, 2, 10, 0, 0, tzinfo=UTC)
ATTACKER = "203.0.113.7"
OTHER = "198.51.100.20"


def event(kind, minute, user="root", source=ATTACKER, method="password", **more):
    return Event(
        time=START + timedelta(minutes=minute),
        pid=77,
        kind=kind,
        user=user,
        address=ip_address(source),
        port=4242,
        method=method,
        **{"line": 1, "host": "web1", "valid_user": True, "count": 1, **more},
    )


def failed(minute, user="root", source=ATTACKER, **more):
    return event(Kind.FAILED, minute, user, source, **more)


def accepted(minute, user="root", source=ATTACKER, **more):
    return event(Kind.ACCEPTED, minute, user, source, **more)
