import random
import struct
from datetime import UTC, datetime
from ipaddress import ip_address

import pytest
from captures import (
    ACK,
    ATTACKER6,
    CLIENT,
    CLIENT6,
    CLIENT_MAC,
    IPV4,
    LIAR_MAC,
    PSH,
    ROUTER,
    ROUTER_MAC,
    RST,
    SERVER,
    SYN,
    TCP,
    UDP,
    URG,
    arp,
    ethernet,
    fragment6,
    ipv4,
    ipv6,
    options6,
    tcp,
    udp,
)

from netsentry.capture import BadPacket, Frame
from netsentry.packets import ArpMessage, Packet, Skipped, decode

NOW = datetime(2026, 1, 1, tzinfo=UTC)
HOP_BY_HOP, ROUTING, FRAGMENT, ESP, AUTHENTICATION, OPTIONS = 0, 43, 44, 50, 51, 60


def look(data, *, link=1, length=None):
    return decode(Frame(NOW, link, data, len(data) if length is None else length))


def look4(protocol, content, **fields):
    return look(ethernet(ipv4(CLIENT, SERVER, protocol, content, **fields)))


def look6(next_header, content, **fields):
    return look(ethernet(ipv6(ATTACKER6, CLIENT6, next_header, content, **fields)))


def reason(call, *args, **fields):
    with pytest.raises(BadPacket) as error:
        call(*args, **fields)
    return str(error.value)


def test_tcp():
    assert look4(TCP, tcp(50000, 443, SYN | ACK)) == Packet(
        time=NOW,
        protocol="tcp",
        source=ip_address(CLIENT),
        source_port=50000,
        destination=ip_address(SERVER),
        destination_port=443,
        size=40,  # without the zeros that fill up the frame
        flags=SYN | ACK,
        sequence=1000,
        is_answer=True,
        next_hop=CLIENT_MAC,
    )


@pytest.mark.parametrize(
    ("flags", "seq", "is_answer"),
    [
        (SYN | ACK, 1000, True),
        (SYN | ACK | 0x40, 1000, True),  # with ECE
        (RST | ACK, 0, True),  # the port is closed
        (RST | ACK, 1000, False),  # the end of an old connection, from one side or the other
        (RST, 0, False),
        (SYN, 0, False),
        (ACK, 0, False),
        (0, 0, False),
    ],
)
def test_which_packets_are_surely_an_answer(flags, seq, is_answer):
    assert look4(TCP, tcp(1, 2, flags, seq=seq)).is_answer == is_answer


def test_a_question_is_everything_without_ack_and_rst():
    for flags in range(0x200):
        packet = look4(TCP, tcp(1, 2, flags))
        assert packet.is_question == (not flags & ACK and not flags & RST)


@pytest.mark.parametrize("look_at", [look4, look6])
@pytest.mark.parametrize("words", [5, 8])
def test_the_zeros_that_fill_up_a_frame_are_not_data(look_at, words):
    options = b"\1" * (words - 5) * 4
    assert look_at(TCP, tcp(1, 2, 0, options, words=words)).data == 0
    assert look_at(TCP, tcp(1, 2, ACK, options + b"hello", words=words)).data == 5


def test_data_is_counted_even_if_the_capture_did_not_save_it():
    # tcpdump -s 60 saves only the headers.
    for whole in (
        ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, ACK, b"x" * 500))),
        ethernet(ipv6(ATTACKER6, CLIENT6, TCP, tcp(1, 2, ACK, b"x" * 500))),
    ):
        assert look(whole[:80], length=len(whole)).data == 500


def test_a_first_fragment_that_ends_inside_the_tcp_options_has_no_data():
    packet = look4(TCP, tcp(1, 2, SYN, b"\1" * 4, words=15), more=True)
    assert packet.data == 0


@pytest.mark.parametrize("look_at", [look4, look6])
def test_the_payload_is_what_the_program_sent(look_at):
    options = b"\1" * 12
    packet = look_at(TCP, tcp(1, 2, ACK, options + b"hello", words=8))
    assert (packet.payload, packet.is_cut) == (b"hello", False)
    # The frame is short, so the network card filled it up with zeros.
    assert look_at(TCP, tcp(1, 2, ACK)).payload == look_at(UDP, udp(1, 2)).payload == b""
    # In UDP the length is written twice. The second one says where the message ends.
    assert look_at(UDP, udp(1, 2, b"hello, world", length=8 + 5)).payload == b"hello"


@pytest.mark.parametrize(("protocol", "build"), [(TCP, tcp), (UDP, udp)])
def test_a_payload_that_is_not_whole_says_so(protocol, build):
    fields = (1, 2, ACK) if protocol == TCP else (1, 2)
    whole = ethernet(ipv4(CLIENT, SERVER, protocol, build(*fields, b"x" * 500)))
    assert not look(whole).is_cut
    short = look(whole[:100], length=len(whole))  # tcpdump -s 100
    assert short.is_cut
    assert 0 < len(short.payload) < 500
    first = look4(protocol, build(*fields, b"x" * 500)[:80], more=True)  # the first fragment
    assert first.is_cut
    assert 0 < len(first.payload) < 80


def test_only_tcp_has_data_and_questions():
    # Without flags, a UDP packet must not look like a NULL scan.
    packet = look4(UDP, udp(1, 2, b"hello"))
    assert (packet.flags, packet.data, packet.is_question, packet.is_answer) == (0, 0, False, False)


def test_udp_over_ipv6():
    assert look6(UDP, udp(5353, 53, b"question")) == Packet(
        time=NOW,
        protocol="udp",
        source=ip_address(ATTACKER6),
        source_port=5353,
        destination=ip_address(CLIENT6),
        destination_port=53,
        size=56,
        next_hop=CLIENT_MAC,
        payload=b"question",
    )


@pytest.mark.parametrize(
    ("number", "name"), [(1, "icmp"), (2, "igmp"), (47, "gre"), (50, "esp"), (132, "ip-132")]
)
def test_other_protocols_have_no_ports(number, name):
    packet = look4(number, b"\x08\0\0\0 whatever is in it")
    assert (packet.protocol, packet.source_port, packet.destination_port) == (name, None, None)


@pytest.mark.parametrize("vlans", [(), (10,), (10, 20), (10, 20, 30)])
def test_vlan_tags_are_removed(vlans):
    data = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN)), vlans=vlans)
    # The tag of an internet provider, around the tag of the customer, has another number.
    for frame in (data, data[:12] + data[12:].replace(b"\x81\x00", b"\x88\xa8", 1)):
        packet = look(frame)
        assert (packet.source_port, packet.destination_port) == (1, 2)


@pytest.mark.parametrize(
    ("link", "header"),
    [
        (12, b""),
        (101, b""),
        (228, b""),
        (0, b"\x02\0\0\0"),  # the address family, in the byte order of the computer
        (108, b"\0\0\0\x02"),
        (113, b"\0\0\0\x01\0\x06" + b"\0" * 8 + b"\x08\0"),
        (276, b"\x08\0" + b"\0" * 18),
    ],
)
def test_other_link_types(link, header):
    packet = look(header + ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN)), link=link)
    assert (packet.destination_port, packet.size) == (2, 40)


@pytest.mark.parametrize("protocol", [TCP, UDP, 1])
@pytest.mark.parametrize("vlans", [(), (10, 20)])
def test_every_packet_knows_who_received_its_frame(protocol, vlans):
    content = ipv4(CLIENT, SERVER, protocol, b"\0\1\0\2\0\x08\0\0" + tcp(1, 2, SYN)[8:])
    assert look(ethernet(content, vlans=vlans, to=LIAR_MAC)).next_hop == LIAR_MAC


@pytest.mark.parametrize(
    ("link", "header"), [(113, b"\1" * 14 + b"\x08\0"), (276, b"\x08\0" + b"\1" * 18), (101, b"")]
)
def test_other_links_do_not_save_the_receiver(link, header):
    # Their first bytes are something else, so they must not be used as an address.
    assert look(header + ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN)), link=link).next_hop is None


# ARP


def test_an_arp_answer():
    assert look(arp(ROUTER_MAC, ROUTER, CLIENT, by=LIAR_MAC)) == ArpMessage(
        time=NOW,
        mac=ROUTER_MAC,
        address=ip_address(ROUTER),
        target=ip_address(CLIENT),
        is_question=False,
        sent_by=LIAR_MAC,  # the frame can say something else than the message
    )


def test_an_arp_question():
    message = look(arp(CLIENT_MAC, CLIENT, ROUTER, question=True))
    assert message.is_question
    assert (str(message.address), str(message.target)) == (CLIENT, ROUTER)


@pytest.mark.parametrize(
    "header",
    [
        (113, b"\0\0\0\x01\0\x06" + LIAR_MAC + b"\0\0" + b"\x08\x06"),
        (276, b"\x08\x06" + b"\0" * 10 + LIAR_MAC + b"\0\0"),
    ],
)
def test_arp_from_tcpdump_with_any(header):
    link, start = header
    message = look(start + arp(ROUTER_MAC, ROUTER, CLIENT)[14:], link=link)
    assert (message.mac, message.sent_by) == (ROUTER_MAC, LIAR_MAC)


def test_arp_in_a_vlan():
    data = arp(ROUTER_MAC, ROUTER, CLIENT)
    tagged = data[:12] + b"\x81\0\0\x0a" + data[12:]
    assert look(tagged) == look(data)


def test_arp_with_the_other_hardware_type():
    # Linux believes this one too. If it was skipped, an attacker could hide behind it.
    assert look(arp(LIAR_MAC, ROUTER, CLIENT, hardware=6)).mac == LIAR_MAC


@pytest.mark.parametrize("position", range(14, 22))
def test_an_unknown_arp_message_is_not_skipped_in_silence(position):
    # The first 8 bytes say what kind of message it is.
    data = bytearray(arp(ROUTER_MAC, ROUTER, CLIENT))
    data[position] += 9
    assert reason(look, bytes(data)) == "an unknown kind of ARP message"


def test_every_cut_in_an_arp_message():
    data = arp(ROUTER_MAC, ROUTER, CLIENT)
    for size in range(14, 42):
        assert reason(look, data[:size]) == "the ARP message is not complete"
    assert look(data[:42]) == look(data)  # the rest only fills up the frame


def test_ip_without_a_link_header_can_be_version_6():
    assert look(ipv6(ATTACKER6, CLIENT6, UDP, udp(1, 2)), link=101).protocol == "udp"


def test_an_unknown_link_type_is_not_skipped_in_silence():
    # 105 is Wi-Fi. "No attack found" in packets that nobody looked at would be a lie.
    assert reason(look, b"\0" * 60, link=105) == "link type 105 is not supported"


def test_packets_without_ip():
    assert look(ethernet(b"\0" * 28, 0x88CC)) is Skipped.NOT_IP


@pytest.mark.parametrize("link", [1, 101])
def test_nothing_where_an_ip_packet_should_be(link):
    data = b"" if link == 101 else ethernet(ipv4(CLIENT, SERVER, TCP, b""))[:14]
    assert reason(look, data, link=link) == "the IP header is not complete"


# Headers that lie


@pytest.mark.parametrize(
    "fields",
    [
        {"length": 41},  # one byte more than there is
        {"length": 1400},
        {"length": 19},
        {"length": 0},
        {"first": 0x46},  # with options, so the content begins later
    ],
)
def test_a_false_length_in_the_ipv4_header(fields):
    data = ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN), **fields)
    assert reason(look, data, link=228)


@pytest.mark.parametrize("first", [0x40, 0x44])
def test_an_ipv4_header_that_is_shorter_than_possible(first):
    # In a ping there is no second length that would notice it.
    text = reason(look4, 1, b"\x08\0\0\0", first=first)
    assert text == "the length in the IP header is wrong"


@pytest.mark.parametrize("length", [21, 1400])
def test_a_false_length_in_the_ipv6_header(length):
    data = ipv6(ATTACKER6, CLIENT6, TCP, tcp(1, 2, SYN), length=length)
    assert reason(look, data, link=229) == "the length in the IP header is wrong"


def test_an_ipv6_packet_that_says_it_is_empty():
    # Then these 20 bytes are only filling, and no computer reads them as a TCP header.
    data = ipv6(ATTACKER6, CLIENT6, TCP, tcp(1, 2, SYN), length=0)
    assert reason(look, data, link=229) == "the TCP header is not complete"


@pytest.mark.parametrize("version", [ipv4, ipv6])
def test_a_large_packet_from_the_same_computer_has_no_length(version):
    ends = (CLIENT, SERVER) if version is ipv4 else (CLIENT6, ATTACKER6)
    data = version(*ends, TCP, tcp(1, 2, ACK, b"x" * 9000), length=0)
    assert look(ethernet(data)).size == len(data)


@pytest.mark.parametrize("version", [ipv4, ipv6])
def test_a_packet_of_normal_size_must_have_a_length(version):
    ends = (CLIENT, SERVER) if version is ipv4 else (CLIENT6, ATTACKER6)
    headers = len(version(*ends, TCP, tcp(1, 2, ACK)))
    largest = version(*ends, TCP, tcp(1, 2, ACK, b"x" * (1500 - headers)), length=0)
    assert reason(look, ethernet(largest))
    assert look(ethernet(largest + b"x")).size == 1501


@pytest.mark.parametrize("first", [0x55, 0x65, 0x05])
def test_a_wrong_ip_version(first):
    data = ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN), first=first)
    assert reason(look, ethernet(data, network=IPV4)) == "wrong IP version"


@pytest.mark.parametrize("version", [0, 5, 15])
def test_a_wrong_ip_version_without_a_link_header(version):
    assert reason(look, bytes([version << 4]) * 40, link=101) == "wrong IP version"


def test_ipv4_inside_a_frame_that_says_ipv6():
    data = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN, b"x" * 40)), network=0x86DD)
    assert reason(look, data) == "wrong IP version"


@pytest.mark.parametrize("words", [0, 4, 6, 15])
def test_a_false_length_in_the_tcp_header(words):
    assert "TCP header" in reason(look4, TCP, tcp(1, 2, SYN, words=words))


@pytest.mark.parametrize("length", [0, 7, 13, 65535])
def test_a_false_length_in_the_udp_header(length):
    assert reason(look4, UDP, udp(1, 2, b"data", length=length)) == (
        "the length in the UDP header is wrong"
    )


def test_a_udp_header_may_say_less_than_there_is():
    # The rest is filling. The receiver ignores it too.
    assert look4(UDP, udp(1, 2, b"data", length=10)).protocol == "udp"


@pytest.mark.parametrize("size", [0, 8, 19])
def test_a_tcp_header_that_is_too_short(size):
    assert reason(look4, TCP, tcp(1, 2, SYN)[:size]) == "the TCP header is not complete"


# Fragments


def test_the_first_fragment_has_the_ports():
    packet = look4(UDP, udp(1, 2, b"x" * 1000, length=3008), more=True)
    assert (packet.source_port, packet.destination_port) == (1, 2)


def test_a_fragment_that_hides_the_flags():
    # nmap -f splits every packet into pieces of 8 bytes. The ports are there, the flags are not.
    text = reason(look4, TCP, tcp(1, 2, SYN)[:8], more=True)
    assert text == "the TCP header is cut, so ports or flags are hidden"


@pytest.mark.parametrize("more", [False, True])
@pytest.mark.parametrize(("protocol", "offset"), [(TCP, 24), (TCP, 1480), (UDP, 8)])
def test_later_fragments_have_no_ports(protocol, offset, more):
    packet = look4(protocol, tcp(22, 1, SYN), fragment=offset, more=more)
    assert packet is Skipped.LATER_FRAGMENT


@pytest.mark.parametrize("offset", [8, 16])
def test_a_later_fragment_cannot_replace_the_flags(offset):
    # The first fragment says ACK, and this one writes SYN over it.
    expected = "a later fragment has a part of the TCP header"
    data = tcp(1, 2, SYN)[offset:]
    assert reason(look4, TCP, data, fragment=offset) == expected
    assert reason(look6, FRAGMENT, fragment6(TCP, data, offset=offset)) == expected


@pytest.mark.parametrize("before", [(), (HOP_BY_HOP,), (HOP_BY_HOP, OPTIONS)])
def test_later_fragments_of_ipv6_cannot_invent_ports(before):
    # The library dpkt 1.9.8 says here that the port is 22, if another header is before.
    content = fragment6(TCP, tcp(22, 1, SYN), offset=1232)
    kinds = [*before, FRAGMENT]
    for following in reversed(kinds[1:]):
        content = options6(following, content)
    assert look6(kinds[0], content) is Skipped.LATER_FRAGMENT


@pytest.mark.parametrize("more", [False, True])
def test_the_first_fragment_of_ipv6(more):
    packet = look6(FRAGMENT, fragment6(TCP, tcp(1, 2, SYN), more=more))
    assert (packet.protocol, packet.destination_port, packet.flags) == ("tcp", 2, SYN)


def test_a_fragment_of_ipv6_that_hides_the_flags():
    text = reason(look6, FRAGMENT, fragment6(TCP, tcp(1, 2, SYN)[:8], more=True))
    assert "hidden" in text
    # Without another fragment, nothing can be hidden there. The packet is only damaged.
    assert "not complete" in reason(look6, FRAGMENT, fragment6(TCP, tcp(1, 2, SYN)[:8]))


# Other headers of IPv6


def routing(following):
    return struct.pack(">BBBBI", following, 2, 0, 0, 0) + b"\xff" * 16


def authentication(following):
    # The length of this header counts in steps of 4 bytes, and not of 8 like all others.
    return struct.pack(">BBHII", following, 4, 0, 1, 1) + b"\xff" * 12


@pytest.mark.parametrize(
    ("first", "headers"),
    [
        (ROUTING, routing(TCP)),
        (AUTHENTICATION, authentication(TCP)),
        (HOP_BY_HOP, options6(ROUTING) + routing(AUTHENTICATION) + authentication(TCP)),
    ],
)
def test_ports_behind_other_headers(first, headers):
    packet = look6(first, headers + tcp(1, 2, URG))
    assert (packet.protocol, packet.destination_port, packet.flags) == ("tcp", 2, URG)


@pytest.mark.parametrize(("first", "headers"), [(59, b""), (OPTIONS, options6(59))])
def test_an_ipv6_packet_with_headers_and_nothing_else(first, headers):
    # 59 means that nothing comes next. The packet ends exactly here.
    packet = look(ipv6(CLIENT6, ATTACKER6, first, headers), link=229)
    assert (packet.protocol, packet.size) == ("ip-59", 40 + len(headers))


def test_ports_behind_a_header_that_comes_after_the_fragment_header():
    content = fragment6(OPTIONS, options6(TCP, tcp(1, 2, SYN)), more=True)
    packet = look6(FRAGMENT, content)
    assert (packet.protocol, packet.destination_port) == ("tcp", 2)


@pytest.mark.parametrize("kind", [HOP_BY_HOP, ROUTING, FRAGMENT, AUTHENTICATION, OPTIONS])
def test_an_ipv6_header_that_is_not_complete(kind):
    assert reason(look6, kind, b"\x06\0\0\0\0\0\0") == "the IP header is not complete"


def test_an_ipv6_header_that_claims_more_than_there_is():
    header = bytes([TCP, 255, 1, 4, 0, 0, 0, 0])
    assert reason(look6, OPTIONS, header + tcp(1, 2, SYN)) == "the TCP header is not complete"


def test_encrypted_content():
    packet = look6(ESP, b"\0" * 40)
    assert (packet.protocol, packet.destination_port) == ("esp", None)


def test_ping_over_ipv6():
    assert look6(58, b"\x80\0\0\0").protocol == "icmpv6"


# Packets that the capture did not save completely (tcpdump -s)


def test_a_cut_packet_is_fine_while_the_headers_are_there():
    data = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, PSH | ACK, b"x" * 1000, words=8)))
    packet = look(data[:54], length=len(data))
    assert (packet.destination_port, packet.flags, packet.size) == (2, PSH | ACK, 1040)


def test_a_cut_ipv6_packet():
    data = ethernet(ipv6(CLIENT6, ATTACKER6, TCP, tcp(1, 2, ACK, b"x" * 1000)))
    packet = look(data[:74], length=len(data))
    assert (packet.destination_port, packet.flags, packet.size) == (2, ACK, 1060)


@pytest.mark.parametrize("size", [34, 40, 53])
def test_a_cut_packet_without_the_whole_tcp_header(size):
    data = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN, b"x" * 1000)))
    assert "hidden" in reason(look, data[:size], length=len(data))


@pytest.mark.parametrize("size", [0, 10, 13])
def test_a_cut_link_header(size):
    assert reason(look, b"\0" * size, length=60) == "the link header is not complete"


def test_a_cut_vlan_tag():
    assert "link header" in reason(look, ethernet(b"\0" * 9, vlans=(1, 2))[:19])


def test_a_file_that_says_the_packet_is_shorter_than_it_is():
    data = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN)))
    assert look(data, length=1).destination_port == 2


# Damage


def test_a_chain_of_headers_that_never_ends():
    chain = options6(HOP_BY_HOP) * 8000
    assert reason(look6, HOP_BY_HOP, chain) == "the IP header is not complete"


def test_random_damage_never_stops_the_program():
    seeds = [
        ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN, b"hello")), vlans=(5,)),
        ethernet(ipv4(CLIENT, SERVER, UDP, udp(53, 53, b"hello"))),
        ethernet(ipv4(CLIENT, SERVER, 1, b"\x03\x01\0\0\0\0\0\0" + ipv4(CLIENT, SERVER, 6, b"x"))),
        ethernet(ipv4(CLIENT, SERVER, 47, struct.pack(">HH", 0x3000, IPV4) + b"\0" * 40)),
        ethernet(ipv6(ATTACKER6, CLIENT6, 0, options6(44, fragment6(TCP, tcp(1, 2, SYN))))),
        arp(ROUTER_MAC, ROUTER, CLIENT),
    ]
    chance = random.Random(6)  # noqa: S311  not for secrets
    results = {Packet: 0, ArpMessage: 0, Skipped: 0, BadPacket: 0}
    for _ in range(20_000):
        data = bytearray(chance.choice(seeds))
        for _ in range(chance.randint(1, 4)):
            data[chance.randrange(len(data))] = chance.randrange(256)
        del data[chance.randint(1, 200) :]
        try:
            result = type(look(bytes(data)))
        except BadPacket:
            result = BadPacket
        results[result] += 1
    assert min(results.values()) > 1000
