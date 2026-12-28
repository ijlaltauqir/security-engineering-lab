import io
import random

from captures import (
    ACK,
    ATTACKER,
    CLIENT,
    RST,
    SERVER,
    SYN,
    TCP,
    block,
    demo,
    ethernet,
    hostile,
    interface,
    ipv4,
    packet_block,
    pcap,
    pcapng,
    section,
    spoofing,
    tcp,
    tunnel,
)

from netsentry.arp import ArpWatch
from netsentry.flows import collect_flows
from netsentry.packets import Skipped
from netsentry.reader import MAX_PROBLEMS_KEPT, Summary, read_packets
from netsentry.tunnels import DnsWatch

GOOD = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN)))
FRAGMENT = ethernet(ipv4(CLIENT, SERVER, TCP, b"rest", fragment=1480))
NOT_IP = ethernet(b"\0" * 28, 0x88CC)
BAD = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(1, 2, SYN), length=999))


def read(data):
    summary = Summary()
    arp, dns = ArpWatch(summary), DnsWatch(summary)
    packets = read_packets(io.BytesIO(data), summary)
    flows = collect_flows(dns.follow(arp.follow(packets)), summary)
    arp.find_spoofing()  # must not stop the program either
    dns.find_tunnels()
    return flows, summary


def test_both_formats_give_the_same_flows():
    flows, summary = read(pcap(demo()))
    assert flows == read(pcapng(demo()))[0]
    assert flows == read(pcap(demo(), order=">", nano=True))[0]
    assert (summary.packets, summary.in_flows, len(flows)) == (12, 12, 3)
    assert summary.complete


def test_every_packet_is_counted_once():
    frames = [GOOD, NOT_IP, FRAGMENT, BAD, GOOD, GOOD]
    _, summary = read(pcap([(0, frame) for frame in frames]))
    assert (summary.packets, summary.in_flows, summary.bad) == (6, 3, 1)
    assert summary.skipped == {Skipped.NOT_IP: 1, Skipped.LATER_FRAGMENT: 1}
    assert summary.problems == [(4, "the length in the IP header is wrong")]
    assert not summary.complete


def test_a_bad_packet_block_also_has_a_number():
    data = section() + interface() + packet_block(0, GOOD) + block(3, b"\0" * 8)
    _, summary = read(data + packet_block(1, BAD))
    assert [number for number, _ in summary.problems] == [2, 3]


def test_a_problem_can_belong_to_an_earlier_packet():
    summary = Summary(packets=9)
    summary.add_problem("now")
    summary.add_problem("before", number=0)
    assert summary.problems == [(9, "now"), (0, "before")]


def test_only_the_first_problems_are_kept():
    _, summary = read(pcap([(0, GOOD)] + [(0, BAD)] * 500))
    assert summary.bad == 500
    assert len(summary.problems) == MAX_PROBLEMS_KEPT


def test_a_cut_file_gives_what_is_there_and_says_so():
    flows, summary = read(pcap([(0, GOOD), (1, GOOD)])[:-1])
    assert flows[0].sent.packets == 1
    assert summary.stopped == "the file ends in the middle of a packet"
    assert not summary.complete


def test_skipped_packets_alone_do_not_make_a_problem():
    _, summary = read(pcap([(0, GOOD), (0, NOT_IP), (0, FRAGMENT)]))
    assert summary.complete


def test_a_capture_without_any_ip_packet_is_never_complete():
    # It is most likely the wrong file, and "no attack found" would then be a lie.
    for frames in ([], [(0, NOT_IP)], [(0, FRAGMENT)]):
        assert not read(pcap(frames))[1].complete


def test_no_trick_in_the_hostile_file_is_believed():
    flows, summary = read(hostile())
    assert [(flow.destination_port, flow.sent.packets) for flow in flows] == [(22, 1)]
    assert (summary.packets, summary.bad, summary.skipped.total()) == (6, 4, 1)
    assert summary.stopped == "a block claims to have 0 bytes"


def test_random_damage_to_the_file_never_stops_the_program():
    chance = random.Random(6)  # noqa: S311  not for secrets
    files = [pcap(demo()), pcapng(demo()), pcap(spoofing()), pcap(tunnel()), hostile()]
    complete = 0
    for _ in range(3000):
        data = bytearray(chance.choice(files))
        for _ in range(chance.randint(1, 4)):
            data[chance.randrange(len(data))] = chance.randrange(256)
        del data[chance.randint(1, 2 * len(data)) :]
        _, summary = read(bytes(data))
        skipped = summary.skipped.total()
        assert summary.packets == summary.in_flows + summary.arp + skipped + summary.bad
        complete += summary.complete
    assert 0 < complete < 3000


def test_a_scan_with_hidden_flags_does_not_blame_the_scanned_server():
    # nmap -f: all questions are refused, because their flags are in the second fragment.
    # Only the answers "this port is closed" are left.
    frames = []
    for port in range(1, 21):
        question = ipv4(ATTACKER, SERVER, TCP, tcp(40000, port, SYN)[:8], more=True)
        answer = ipv4(SERVER, ATTACKER, TCP, tcp(port, 40000, RST | ACK, seq=0))
        frames += [(port, ethernet(question)), (port, ethernet(answer))]
    flows, summary = read(pcap(frames))
    assert {str(flow.source) for flow in flows} == {ATTACKER}
    assert [flow.destination_port for flow in flows] == list(range(1, 21))
    assert summary.bad == 20
