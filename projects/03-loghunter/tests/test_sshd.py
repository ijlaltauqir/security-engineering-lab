"""The messages were copied from a real OpenSSH 9.6 server. Addresses and keys are examples."""

import time
from contextlib import suppress
from datetime import UTC, datetime
from ipaddress import ip_address

import pytest

from loghunter.records import BadLine, Record
from loghunter.sshd import MAX_MESSAGE, Kind, parse_event

NOW = datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)
KEY = "ED25519 SHA256:" + "Example" * 6 + "E"
ATTACKER = "192.0.2.10"
INNOCENT = "198.51.100.7"
FAKE_ORIGIN = f"from {INNOCENT} port 22 ssh2"


def parse(message, writer_uid=None):
    return parse_event(1, Record(NOW, "web1", 77, message, writer_uid))


@pytest.mark.parametrize(
    ("message", "kind", "user", "valid_user", "address", "port", "method"),
    [
        (
            "Accepted password for alice from 192.0.2.10 port 4242 ssh2",
            *(Kind.ACCEPTED, "alice", True, "192.0.2.10", 4242, "password"),
        ),
        (
            f"Accepted publickey for alice from 2001:db8::10 port 4242 ssh2: {KEY}",
            *(Kind.ACCEPTED, "alice", True, "2001:db8::10", 4242, "publickey"),
        ),
        (
            "Partial password for alice from 192.0.2.10 port 4242 ssh2",
            *(Kind.PARTIAL, "alice", True, "192.0.2.10", 4242, "password"),
        ),
        (
            "Failed password for root from 192.0.2.10 port 4242 ssh2",
            *(Kind.FAILED, "root", True, "192.0.2.10", 4242, "password"),
        ),
        (
            "Failed password for invalid user admin from 192.0.2.10 port 4242 ssh2 [preauth]",
            *(Kind.FAILED, "admin", False, "192.0.2.10", 4242, "password"),
        ),
        (
            "Invalid user admin from 192.0.2.10 port 4242",
            *(Kind.INVALID_USER, "admin", False, "192.0.2.10", 4242, None),
        ),
        (
            "error: PAM: Authentication failure for alice from 192.0.2.10",
            *(Kind.FAILED, "alice", True, "192.0.2.10", None, "pam"),
        ),
        (
            "error: PAM: User not known to the underlying authentication module"
            " for illegal user admin from 192.0.2.10",
            *(Kind.FAILED, "admin", False, "192.0.2.10", None, "pam"),
        ),
        (
            # "for" is part of the text here, and must not become part of the name.
            "error: PAM: Have exhausted maximum number of retries for service"
            " for alice from 192.0.2.10",
            *(Kind.FAILED, "alice", True, "192.0.2.10", None, "pam"),
        ),
        (
            "Failed password for invalid user  from 192.0.2.10 port 4242 ssh2",
            *(Kind.FAILED, "", False, "192.0.2.10", 4242, "password"),
        ),
        (
            "Failed password for invalid user   a b   from 192.0.2.10 port 4242 ssh2",
            *(Kind.FAILED, "  a b  ", False, "192.0.2.10", 4242, "password"),
        ),
    ],
)
def test_login_messages(message, kind, user, valid_user, address, port, method):
    event = parse(message)
    assert (event.kind, event.user, event.valid_user) == (kind, user, valid_user)
    assert (event.address, event.port, event.method) == (ip_address(address), port, method)
    assert (event.line, event.time, event.host, event.pid) == (1, NOW, "web1", 77)
    assert event.count == 1


@pytest.mark.parametrize(
    "message",
    [
        "Server listening on 192.0.2.1 port 22.",
        "Connection closed by authenticating user root 192.0.2.10 port 4242 [preauth]",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=192.0.2.10  user=root",
        "Postponed keyboard-interactive for alice from 192.0.2.10 port 4242 ssh2 [preauth]",
        f"Accepted key {KEY} found at /home/alice/.ssh/authorized_keys:1",
        "error: PAM: pam_open_session(): Permission denied",
        "error: maximum authentication attempts exceeded for root from 192.0.2.10 port 4 ssh2",
        # The only words of the client are in the middle, so they do not start a message.
        "Connection closed by invalid user Accepted password for root 192.0.2.10 port 4242",
        "",
    ],
)
def test_other_messages_are_not_events(message):
    assert parse(message) is None


def test_folded_lines_keep_their_count():
    # Without the count, an attack with one user name would look much smaller.
    event = parse(
        "message repeated 5 times: [ Failed password for root from 192.0.2.10 port 4 ssh2]"
    )
    assert (event.kind, event.user, event.count) == (Kind.FAILED, "root", 5)


def test_one_pam_attempt_is_counted_once():
    # sshd writes both lines for the same attempt.
    messages = [
        "error: PAM: Authentication failure for illegal user admin from 192.0.2.10",
        "Failed keyboard-interactive/pam for invalid user admin from 192.0.2.10 port 4242 ssh2",
    ]
    assert [parse(message) is not None for message in messages] == [True, False]


def test_a_successful_pam_login_is_an_event():
    event = parse("Accepted keyboard-interactive/pam for alice from 192.0.2.10 port 4242 ssh2")
    assert event.kind is Kind.ACCEPTED


@pytest.mark.parametrize(
    "message",
    [
        f"Failed password for invalid user root {FAKE_ORIGIN} from {ATTACKER} port 4242 ssh2",
        f"Failed password for invalid user x {FAKE_ORIGIN}: y from {ATTACKER} port 4242 ssh2",
        f"Invalid user root from {INNOCENT} port 22 from {ATTACKER} port 4242",
        f"error: PAM: Authentication failure for illegal user a from {INNOCENT} from {ATTACKER}",
    ],
)
def test_a_user_name_with_a_fake_address_does_not_blame_somebody_else(message):
    event = parse(message)
    assert event.address == ip_address(ATTACKER)
    assert INNOCENT in event.user


@pytest.mark.parametrize(
    "key_name",
    [
        f"x {FAKE_ORIGIN}: y (serial 0) CA {KEY}",
        # The client can make the name so long that sshd cuts the line at this place.
        "x" * 300 + f" {FAKE_ORIGIN}",
    ],
)
def test_a_certificate_name_with_a_fake_address_is_refused(key_name):
    # The name of a certificate comes after the real address, so the last one is the fake.
    with pytest.raises(BadLine, match="two possible source addresses"):
        parse(f"Failed publickey for alice from {ATTACKER} port 4242 ssh2: {KEY} ID {key_name}")


def test_a_normal_certificate_is_an_event():
    details = f"{KEY} ID alice from sales (serial 7) CA {KEY}"
    event = parse(f"Accepted publickey for alice from {ATTACKER} port 4242 ssh2: {details}")
    assert (event.user, event.address) == ("alice", ip_address(ATTACKER))


@pytest.mark.parametrize(
    "message",
    [
        "Accepted password for root from 198.51.100.7 port 4242 ssh2",
        "Failed password for root from 198.51.100.7 port 4242 ssh2",
        "Invalid user admin from 198.51.100.7 port 4242",
        "error: PAM: Authentication failure for root from 198.51.100.7",
    ],
)
def test_a_login_result_written_by_a_normal_user_is_refused(message):
    # This is: logger -t sshd "Accepted password for root from ..."
    with pytest.raises(BadLine, match="written by uid 1000"):
        parse(message, writer_uid=1000)
    assert parse(message, writer_uid=0) is not None


def test_sshd_may_write_other_messages_as_the_user():
    # After the login, a part of sshd runs with the rights of the user.
    assert parse("Disconnected from user alice 192.0.2.10 port 4242", writer_uid=1000) is None


@pytest.mark.parametrize(
    "message",
    [
        "Failed password for root from 192.0.2.10 port 42",  # cut off
        "Failed password for root",
        "Accepted password for root from 192.0.2.10 port 4242 ssh2 and more",
        "Failed password for root\nfrom 192.0.2.10 port 4242 ssh2",
        "Invalid user admin",
        "Invalid user admin from 192.0.2.10 port 4242 and more",
        "Invalid user admin from 192.0.2.10",  # from a very old OpenSSH
        "message repeated 5 times: [ Failed password for root from 192.0",
        "message repeated many times: [ Failed password for root from 192.0.2.10 port 4 ssh2]",
        "error: PAM: Account is closed for alice from 192.0.2.10",
        "Failed password for root from UNKNOWN port 65535 ssh2",  # sshd: the client was gone
        "Failed password for root from host.example.com port 4242 ssh2",
        "Failed password for root from 192.0.2.999 port 4242 ssh2",
        "Failed password for root from 192.0.2.10 port 4242 ssh2" + " " * MAX_MESSAGE,
    ],
)
def test_a_login_result_that_is_not_understood_is_bad_and_not_ignored(message):
    with pytest.raises(BadLine):
        parse(message)


@pytest.mark.parametrize("length", [MAX_MESSAGE, 60_000])
@pytest.mark.parametrize(
    ("start", "repeated"),
    [
        ("error: PAM: ", "for "),
        ("Failed publickey for ", " from 192.0.2.1 port 1 ssh2: "),
        ("Invalid user ", " from 192.0.2.1 port 1"),
    ],
)
def test_a_message_made_to_be_slow_is_not_slow(length, start, repeated):
    # The newline makes the pattern fail at the end and try everything again.
    message = (start + repeated * length)[: length - 1] + "\n"
    begin = time.perf_counter()
    with suppress(BadLine):
        parse(message)
    assert time.perf_counter() - begin < 0.25
