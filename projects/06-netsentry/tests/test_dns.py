import random
from datetime import UTC, datetime
from ipaddress import ip_address

import pytest
from captures import CLIENT, RESOLVER, dns

from netsentry.dns import NotDns, read_name, read_names, show_name
from netsentry.packets import Packet

NOW = datetime(2026, 1, 1, tzinfo=UTC)
WWW = (b"www", b"example", b"com")


def sent(payload, protocol="tcp"):
    ends = ip_address(CLIENT), 50000, ip_address(RESOLVER), 53
    return Packet(NOW, protocol, *ends, size=len(payload) + 40, payload=payload)


def over_tcp(*messages):
    return b"".join(len(message).to_bytes(2) + message for message in messages)


def reason(call, *args):
    with pytest.raises(NotDns) as error:
        call(*args)
    return str(error.value)


@pytest.mark.parametrize(
    "name",
    [
        WWW,
        (),  # the root. Every resolver asks for it when it starts
        (b"\0\xff.\n",),  # every byte is allowed
        (b"x" * 63, b"com"),
        tuple([b"x"] * 127),  # 255 bytes, the longest name that is allowed
        (b"x" * 63, b"x" * 63, b"x" * 63, b"x" * 61),  # 255 bytes too
    ],
)
def test_read_a_name(name):
    assert read_name(dns(name)) == name
    # A client can add more after the question, for example which sizes it understands (EDNS).
    assert read_name(dns(name) + b"\0\0\x29\x04\xd0\0\0\0\0\0\0") == name


def test_the_answer_repeats_the_question():
    assert read_name(dns("www.example.com", answer=True)) == WWW


def test_upper_and_lower_case_are_kept():
    # In dns2tcp and iodine, "a" and "A" are different data.
    assert read_name(dns("aAbB.example.com"))[0] == b"aAbB"


def test_a_message_that_ends_too_early():
    message = dns(WWW)
    for end in range(len(message)):
        assert "not complete" in reason(read_name, message[:end])


def test_a_name_that_is_too_long():
    assert reason(read_name, dns(tuple([b"x"] * 128))) == "the DNS name is too long"
    last_label = (b"x" * 63, b"x" * 63, b"x" * 63, b"x" * 62)
    assert reason(read_name, dns(last_label)) == "the DNS name is too long"


@pytest.mark.parametrize("length", [0x40, 0x80, 0xC0, 0xFF])
def test_a_pointer_is_not_followed(length):
    # 0xC00C points to byte 12, which is the pointer itself. A reader that follows it never ends.
    message = dns(())[:12] + bytes([length, 12]) + b"\0\1\0\1"
    assert reason(read_name, message) == "the DNS name has a wrong label"


@pytest.mark.parametrize("questions", [0, 2, 256, 65535])
def test_a_message_must_have_one_question(questions):
    # No server answers two questions, so the second one would only be a place to hide.
    message = dns(WWW)
    message = message[:4] + questions.to_bytes(2) + message[6:]
    assert "exactly one question" in reason(read_name, message)


def test_several_messages_in_one_tcp_packet():
    assert read_names(sent(dns(WWW), "udp")) == [WWW]
    assert read_names(sent(over_tcp(dns(WWW)))) == [WWW]
    two = over_tcp(dns(WWW), dns("example.net"))
    assert read_names(sent(two)) == [WWW, (b"example", b"net")]
    # The rest of a long message is in the next packet, but the name is here.
    assert read_names(sent(b"\xff\xff" + dns(WWW))) == [WWW]


@pytest.mark.parametrize("payload", [b"\0", b"\0\0", b"\0\x05hello", dns(WWW), b"\x16\x03\x01"])
def test_tcp_that_is_not_dns(payload):
    reason(read_names, sent(payload))
    # A good message before it does not make it better.
    reason(read_names, sent(over_tcp(dns(WWW)) + payload))


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (WWW, "www.example.com"),
        ((), "."),
        ((b"aZ09-_+/=", b"com"), "aZ09-_+/=.com"),
        # Without this, a name of example.com could look like a name of example.org.
        ((b"example.org", b"example", b"com"), r"example\046org.example.com"),
        ((b"\\046",), r"\092046"),
        ((b"\0\n\x1b\x7f\xff", b"<b>"), r"\000\010\027\127\255.\060b\062"),
    ],
)
def test_show_a_name(name, text):
    assert show_name(name) == text


def test_two_different_names_never_look_the_same():
    labels = [bytes([byte]) for byte in range(256)] + [b"a.b", b"\\046", b"046"]
    names = [(label,) for label in labels] + [(b"a", b"b"), ()]
    assert len({show_name(name) for name in names}) == len(names)
    assert all(show_name(name).isprintable() for name in names)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_random_bytes_never_stop_the_program(protocol):
    chance = random.Random(4)  # noqa: S311  not for a secret
    good = dns(WWW) if protocol == "udp" else over_tcp(dns(WWW), dns("example.net"))
    refused = 0
    for _ in range(5000):
        data = bytearray(good)
        for _ in range(chance.randrange(1, 4)):
            data[chance.randrange(len(data))] = chance.randrange(256)
        for payload in (bytes(data), chance.randbytes(chance.randrange(60))):
            try:
                read_names(sent(payload, protocol))
            except NotDns:
                refused += 1
    assert 5000 < refused < 10_000
