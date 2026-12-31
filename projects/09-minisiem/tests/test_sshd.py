import json
import random
from datetime import UTC

import pytest
from samples import NOON

from minisiem.reader import understand
from minisiem.sshd import MOST_COPIES

HEAD = "2026-12-30T08:14:01Z web01 sshd[4120]: "


def read(message, head=HEAD):
    return understand((head + message).encode(), "syslog", NOON, UTC)


def short(event):
    names = ("event.outcome", "user.name", "source.ip", "source.port")
    return tuple(event.get(name) for name in names)


def test_a_login_gets_fields():
    message = "Failed password for root from 198.51.100.7 port 40101 ssh2"
    [event] = read(message)
    del event["event.ingested"]
    assert event == {
        "@timestamp": "2026-12-30T08:14:01.000000Z",
        "host.name": "web01",
        "process.name": "sshd",
        "process.pid": 4120,
        # The original stays. It is the evidence, and some rules look at it.
        "message": message,
        "event.module": "sshd",
        "event.category": ["authentication"],
        "event.action": "ssh-failed",
        "event.outcome": "failure",
        "user.name": "root",
        "source.ip": "198.51.100.7",
        "source.port": 40101,
        "labels.method": "password",
    }


@pytest.mark.parametrize(
    ("message", "action", "outcome", "user"),
    [
        ("Accepted password for bob from 192.0.2.7 port 1 ssh2", "accepted", "success", "bob"),
        ("Accepted none for bob from 192.0.2.7 port 1 ssh2", "accepted", "success", "bob"),
        ("Failed publickey for bob from 192.0.2.7 port 1 ssh2", "failed", "failure", "bob"),
        ("Failed password for invalid user x from 192.0.2.7 port 1 ssh2", "failed", "failure", "x"),
        ("error: PAM: Authentication failure for bob from 192.0.2.7", "failed", "failure", "bob"),
        # None of these is an attempt. If they were a failure, a rule would count too many.
        ("Invalid user x from 192.0.2.7 port 1", "invalid-user", None, "x"),
        ("Failed none for bob from 192.0.2.7 port 1 ssh2", "failed", None, "bob"),
        ("Partial publickey for bob from 192.0.2.7 port 1 ssh2", "partial", None, "bob"),
    ],
)
def test_what_is_an_attempt(message, action, outcome, user):
    [event] = read(message)
    assert event["event.action"] == f"ssh-{action}"
    assert (event.get("event.outcome"), event["user.name"]) == (outcome, user)
    assert event["source.ip"] == "192.0.2.7"


@pytest.mark.parametrize("program", ["sshd", "sshd-session", "sshd-auth"])
def test_all_programs_of_openssh(program):
    head = f"2026-12-30T08:14:01Z web01 {program}[4120]: "
    [event] = read("Accepted password for bob from 192.0.2.7 port 1 ssh2", head)
    assert event["event.module"] == "sshd"


@pytest.mark.parametrize(
    ("head", "message"),
    [
        # Every user can write such a line with "logger", but not with the name of sshd.
        (
            "2026-12-30T08:14:01Z web01 app: ",
            "Accepted password for root from 192.0.2.7 port 1 ssh2",
        ),
        (
            "2026-12-30T08:14:01Z web01 sshd2: ",
            "Accepted password for x from 192.0.2.7 port 1 ssh2",
        ),
        ("", "Accepted password for root from 192.0.2.7 port 1 ssh2"),
        (HEAD, "Server listening on 0.0.0.0 port 22."),
        (HEAD, ""),
    ],
)
def test_other_messages_stay_as_they_are(head, message):
    [event] = read(message, head)
    assert event["message"] == message
    assert not {"event.module", "event.outcome", "source.ip"} & set(event)
    assert not any(name.startswith("labels.") for name in event)


def test_a_false_address_in_the_user_name():
    # Everything before the last "from" comes from the attacker. 192.0.2.20 has done nothing.
    name = "root from 192.0.2.20 port 22 ssh2"
    [event] = read(f"Failed password for invalid user {name} from 203.0.113.50 port 40200 ssh2")
    assert short(event) == ("failure", name, "203.0.113.50", 40200)


def test_an_address_in_its_long_form():
    [event] = read("Failed password for root from ::ffff:198.51.100.7 port 40101 ssh2")
    assert event["source.ip"] == "198.51.100.7"


@pytest.mark.parametrize(
    ("message", "why"),
    [
        # A key can have a name, and it stands after the address. So there are two addresses.
        (
            "Accepted publickey for x from 192.0.2.7 port 22 ssh2: RSA-CERT ID x "
            "from 203.0.113.50 port 40101 ssh2: RSA SHA256:abc",
            "two possible source addresses, one of them may be fake",
        ),
        ("Failed password for root", "looks like a login result, but the format is unknown or"),
        ("Failed password for root from UNKNOWN port 1 ssh2", "the source is not an IP address"),
        ("Failed password for root from 192.0.2.7 port 65536 ssh2", "there is no such port"),
        ("Failed password for " + "x" * 3000, "longer than any message from sshd"),
        ("Failed password for a\nb from 192.0.2.7 port 1 ssh2", "looks like a login result"),
    ],
)
def test_a_login_that_nobody_understands_is_not_silent(message, why):
    [event] = read(message)
    assert event["message"] == message
    assert event["labels.not_understood"].startswith(why)
    assert event["event.module"] == "sshd"
    assert "source.ip" not in event


def test_the_last_port():
    [event] = read("Failed password for root from 192.0.2.7 port 65535 ssh2")
    assert event["source.port"] == 65535


@pytest.mark.parametrize(
    ("said", "stored"),
    [
        (0, 1),
        (1, 1),
        (4, 4),
        (MOST_COPIES, MOST_COPIES),
        (MOST_COPIES + 1, MOST_COPIES),
        (10**9 - 1, 100),
    ],
)
def test_one_line_for_many_attempts(said, stored):
    # rsyslog does this. Five attempts would be two lines, and no rule would see an attack. The
    # number can be false, but the line never disappears.
    again = "Failed password for root from 198.51.100.7 port 40101 ssh2"
    events = read(f"message repeated {said} times: [ {again}]")
    assert len(events) == stored
    assert {short(event) for event in events} == {("failure", "root", "198.51.100.7", 40101)}
    assert {event.get("labels.repeated") for event in events} == {str(said) if said != 1 else None}


def test_random_damage_never_loses_a_message():
    chance = random.Random(9)  # noqa: S311  not for a secret
    lines = [
        HEAD + "Failed password for invalid user a b from 198.51.100.7 port 40101 ssh2",
        HEAD + "Accepted publickey for bob from 2001:db8::7 port 65535 ssh2: ED25519 SHA256:abc",
        HEAD + "message repeated 3 times: [ Failed password for x from 192.0.2.7 port 9 ssh2]",
        HEAD + "error: PAM: Authentication failure for illegal user x from 192.0.2.7",
    ]
    pieces = [b"9", b"\0", b"\xff", b" from ", b" port ", b"::", b"[", b"\n", b"%", b" " * 50]
    for _ in range(20_000):
        line = bytearray(chance.choice(lines).encode())
        for _ in range(chance.randint(1, 4)):
            at = chance.randrange(len(line))
            line[at : at + chance.randint(0, 5)] = chance.choice(pieces)
        events = understand(bytes(line), "syslog", NOON, UTC)
        assert 1 <= len(events) <= MOST_COPIES
        json.dumps(events)
