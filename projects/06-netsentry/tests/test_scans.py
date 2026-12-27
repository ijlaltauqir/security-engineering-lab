import io
import random
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from itertools import chain

import captures
import pytest
from captures import (
    ACK,
    ATTACKER,
    ATTACKER6,
    CLIENT,
    CLIENT6,
    FIN,
    PSH,
    RST,
    SERVER,
    SYN,
    UDP,
    URG,
    ethernet,
    ipv4,
    probe,
    segment,
    talk,
    tcp,
)

from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets
from netsentry.scans import Kind, Limits, Probe, Rule, Window, find_probes, find_scans

LIMITS = Limits()
XMAS = FIN | PSH | URG
# Everything that is not SYN, with the name that it must get.
STRANGE = {0: "null", FIN: "fin", XMAS: "xmas", PSH: "other", URG: "other", SYN | FIN: "other"}
ECN = 0x40 | 0x80  # a normal client can have these two in its SYN


def flows_of(frames):
    # Real bytes and not finished Packet objects, so that a mistake in between is found too.
    stream = io.BytesIO(captures.pcap(sorted(frames, key=lambda frame: frame[0])))
    summary = Summary()
    return collect_flows(read_packets(stream, summary), summary)


def scans_in(*groups):
    return find_scans(flows_of(chain(*groups)))


def ports(number, *, first=1, step=0.1, at=0.0, source=ATTACKER, **fields):
    """A vertical scan."""
    frames = []
    for i in range(number):
        frames += probe(source, SERVER, first + i, at=at + i * step, **fields)
    return frames


def hosts(number, *, port=22, step=0.1, at=0.0, source=ATTACKER, **fields):
    """A horizontal scan."""
    frames = []
    for i in range(number):
        frames += probe(source, f"198.51.100.{i + 1}", port, at=at + i * step, **fields)
    return frames


def one_probe(at, host, port):
    """For the tests of the window, which do not need packets."""
    time = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=at)
    return Probe(time, ip_address(ATTACKER), (ip_address(host), port), Kind.SYN, is_open=False)


def text(address):
    return str(address)


# What is a scan


@pytest.mark.parametrize("answer", ["closed", "open", "silent"])
def test_many_ports_of_one_host(answer):
    assert scans_in(ports(LIMITS.ports - 1, answer=answer)) == []
    (scan,) = scans_in(ports(LIMITS.ports, answer=answer))
    assert text(scan.source) == ATTACKER
    assert scan.rules == {Rule.VERTICAL}
    assert scan.kinds == {Kind.SYN: LIMITS.ports}
    assert [port for _, port in scan.targets] == list(range(1, LIMITS.ports + 1))
    assert set(scan.targets.values()) == {answer == "open"}


@pytest.mark.parametrize("answer", ["closed", "open", "silent"])
def test_one_port_of_many_hosts(answer):
    assert scans_in(hosts(LIMITS.hosts - 1, answer=answer)) == []
    (scan,) = scans_in(hosts(LIMITS.hosts, answer=answer))
    assert scan.rules == {Rule.HORIZONTAL}
    assert len(scan.targets) == LIMITS.hosts


@pytest.mark.parametrize(("flags", "kind"), STRANGE.items())
@pytest.mark.parametrize("extra", [0, ECN])  # these two flags do not change what the packet is
def test_scans_without_a_normal_syn(flags, kind, extra):
    (scan,) = scans_in(ports(LIMITS.ports, flags=flags | extra, answer="silent"))
    assert scan.rules == {Rule.VERTICAL, Rule.STRANGE_FLAGS}
    assert scan.kinds == {kind: LIMITS.ports}
    (scan,) = scans_in(hosts(LIMITS.hosts, flags=flags | extra))
    assert scan.rules == {Rule.HORIZONTAL, Rule.STRANGE_FLAGS}


@pytest.mark.parametrize(("flags", "kind"), STRANGE.items())
def test_one_strange_packet_is_enough(flags, kind):
    # No normal program sends it, so nobody has to count to 15 first.
    (scan,) = scans_in(probe(ATTACKER, SERVER, 22, flags=flags))
    assert scan.rules == {Rule.STRANGE_FLAGS}
    assert scan.kinds == {kind: 1}


@pytest.mark.parametrize("flags", [SYN, SYN | ECN, SYN | PSH, SYN | 0x100])
def test_one_normal_question_is_not_a_scan(flags):
    assert scans_in(probe(CLIENT, SERVER, 22, flags=flags)) == []


def test_a_whole_network_is_one_scan_and_not_a_thousand():
    frames = []
    for host in range(1, 31):
        for port in range(1, 21):
            at = host + port / 100
            frames += probe(ATTACKER, f"198.51.100.{host}", port, at=at, sport=40000 + port)
    (scan,) = scans_in(frames)
    assert scan.rules == {Rule.VERTICAL, Rule.HORIZONTAL}
    assert len(scan.targets) == 600


# What is not a scan


def test_a_client_who_talks_to_everybody():
    frames = []
    for number in range(200):
        host = f"198.51.100.{number + 1}"
        frames += talk(CLIENT, host, 443, at=number / 10, sport=50000 + number)
    assert scans_in(frames) == []


@pytest.mark.parametrize(("sent", "received"), [(b"", b"file"), (b"file", b"")])
def test_passive_ftp_uses_a_new_port_for_every_file(sent, received):
    frames = []
    for number in range(40):
        fields = {"sport": 50000 + number, "sent": sent, "received": received}
        frames += talk(CLIENT, SERVER, 60000 + number, at=number, **fields)
    assert scans_in(frames) == []


def test_a_client_that_tries_one_closed_port_again_and_again():
    attempts = (probe(CLIENT, SERVER, 443, at=i, sport=50000 + i) for i in range(100))
    assert scans_in(*attempts) == []


def test_old_connections_that_end_after_the_capture_began():
    frames = []
    for number in range(60):
        flags = (ACK, FIN | ACK, RST, RST | ACK, PSH | ACK)[number % 5]
        client, server = (CLIENT, 50000 + number), (f"198.51.100.{number + 1}", 443)
        for (source, sport), (target, dport) in ((client, server), (server, client)):
            frames.append((number, segment(source, target, sport, dport, flags)))
    assert scans_in(frames) == []


def test_a_capture_with_only_the_answers_to_a_normal_client():
    frames = []
    for number in range(60):
        host = f"198.51.100.{number + 1}"
        frames += talk(CLIENT, host, 443, at=number, sport=50000 + number)
    client = ip_address(CLIENT).packed
    answers = [(at, data) for at, data in frames if data[26:30] != client]
    assert len(answers) == len(frames) * 4 // 9
    assert scans_in(answers) == []


def test_udp_without_an_answer():
    # Its flags are 0, like in a NULL scan.
    data = [ipv4(CLIENT, SERVER, UDP, captures.udp(50000, port)) for port in range(1, 100)]
    assert scans_in([(0, ethernet(packet)) for packet in data]) == []


def test_a_flood_from_false_addresses_is_not_a_scan():
    frames = [
        (number / 100, segment(f"192.0.2.{number}", SERVER, 40000, 80, SYN))
        for number in range(255)
    ]
    assert scans_in(frames) == []


# Tricks of an attacker


def test_a_connection_that_says_nothing_is_a_probe():
    # nmap -sT opens a normal connection, and closes it without a word.
    frames = []
    for number in range(LIMITS.hosts):
        host = f"198.51.100.{number + 1}"
        frames += talk(ATTACKER, host, 443, at=number, sent=b"", received=b"")
    (scan,) = scans_in(frames)
    assert set(scan.targets.values()) == {True}


@pytest.mark.parametrize("answer", ["closed", "open", "silent"])
def test_data_in_the_question_does_not_make_it_a_conversation(answer):
    (scan,) = scans_in(ports(LIMITS.ports, answer=answer, data=b"x" * 30))  # nmap --data-length
    assert scan.kinds == {"syn": LIMITS.ports}


@pytest.mark.parametrize("answer", ["closed", "silent"])
def test_a_scanner_that_behaves_as_if_he_was_connected(answer):
    # The port never said yes, so the ACK and the data after it mean nothing.
    frames = ports(LIMITS.ports, answer=answer)
    for port in range(1, LIMITS.ports + 1):
        frames.append((port, segment(ATTACKER, SERVER, 40000, port, PSH | ACK, b"GET /")))
    (scan,) = scans_in(frames)
    assert text(scan.source) == ATTACKER
    assert scan.kinds == {"syn": LIMITS.ports}


@pytest.mark.parametrize("answer", ["closed", "silent", "open"])
def test_a_false_answer_does_not_turn_the_flow_around(answer):
    # In the flows, the victim is the source now. An alert about him would help the attacker.
    frames = []
    for port in range(1, LIMITS.ports + 1):
        sport = 40000 + port
        frames.append((port, segment(ATTACKER, SERVER, sport, port, SYN | ACK)))
        frames += probe(ATTACKER, SERVER, port, at=port + 0.1, answer=answer, sport=sport)
    assert {text(flow.source) for flow in flows_of(frames)} == {SERVER}
    (scan,) = scans_in(frames)
    assert text(scan.source) == ATTACKER
    assert {text(host) for host, _ in scan.targets} == {SERVER}


def test_a_victim_that_never_answers_is_not_the_scanner():
    # SYN and then ACK, both from the attacker, have the same flags as one SYN+ACK.
    frames = []
    for number in range(LIMITS.ports):
        for flags in (SYN, ACK):
            frames.append((number, segment(ATTACKER, SERVER, 40000 + number, number + 1, flags)))
    (scan,) = scans_in(frames)
    assert text(scan.source) == ATTACKER


def test_old_packets_do_not_make_a_fast_scan_look_slow():
    # The flows begin one minute after the other, but all the questions come at the end.
    frames = []
    for port in range(1, LIMITS.ports + 1):
        for minute in range(port, LIMITS.ports + 1):
            at = minute * 60
            frames.append((at, segment(ATTACKER, SERVER, 40000, port, ACK)))
        frames += probe(ATTACKER, SERVER, port, at=1000 + port / 100)
    (scan,) = scans_in(frames)
    assert scan.kinds == {"syn": LIMITS.ports}


def test_only_the_answers_of_a_scan_in_small_fragments():
    # nmap -f: the questions are refused as bad packets.
    frames = []
    for port in range(1, LIMITS.ports + 1):
        syn = tcp(40000, port, SYN)
        for part in (
            ipv4(ATTACKER, SERVER, 6, syn[:8], more=True),
            ipv4(ATTACKER, SERVER, 6, syn[8:], fragment=8),
        ):
            frames.append((port, ethernet(part)))
        answer = "open" if port == 5 else "closed"
        frames += probe(ATTACKER, SERVER, port, at=port, answer=answer)[1:]
    (scan,) = scans_in(frames)
    assert text(scan.source) == ATTACKER
    assert scan.kinds == {"unseen": LIMITS.ports}
    assert [port for (_, port), is_open in scan.targets.items() if is_open] == [5]


def test_a_silent_connection_without_its_first_packet():
    # The same as with the question: the port said yes, and nobody used it.
    frames = []
    for number in range(LIMITS.hosts):
        host = f"198.51.100.{number + 1}"
        frames += talk(ATTACKER, host, 443, at=number, sent=b"", received=b"")[1:]
    (scan,) = scans_in(frames)
    assert text(scan.source) == ATTACKER
    assert scan.kinds == {"unseen": LIMITS.hosts}


def test_a_new_ipv6_address_for_every_question():
    frames = []
    for number in range(1, LIMITS.ports + 1):
        frames += probe(f"2001:db8:bad::{number:x}", CLIENT6, number, at=number)
    (scan,) = scans_in(frames)
    assert text(scan.source) == "2001:db8:bad::/64"
    assert len(scan.addresses) == LIMITS.ports


def test_an_open_port_stays_open_in_the_alert():
    # Later the same port is silent, for example because a firewall noticed the scan.
    again = probe(ATTACKER, SERVER, 5, at=100, answer="silent", sport=41000)
    (scan,) = scans_in(ports(LIMITS.ports, answer="open"), again)
    assert set(scan.targets.values()) == {True}


def test_other_networks_are_other_sources():
    frames = []
    for number in range(1, 100):
        frames += probe(f"2001:db8:bad:{number:x}::7", CLIENT6, number, at=number)
        frames += probe(f"192.0.2.{number}", SERVER, number, at=number)
    assert scans_in(frames) == []


def test_decoys_are_reported_too():
    # nmap -D sends the same questions with false addresses. The capture cannot tell which is real.
    sources = ["192.0.2.1", ATTACKER, "192.0.2.2"]
    scans = scans_in(*(ports(20, source=source) for source in sources))
    assert sorted(text(scan.source) for scan in scans) == sorted(sources)


# Time


def test_the_numbers_in_the_readme():
    minutes = LIMITS.window.total_seconds() / 60, LIMITS.quiet.total_seconds() / 60
    assert (*minutes, LIMITS.ports, LIMITS.hosts) == (5, 60, 15, 25)


def test_other_limits():
    limits = Limits(window=timedelta(hours=1), ports=3, hosts=4)
    slow = flows_of(ports(3, step=1700))
    assert find_scans(slow) == []
    (scan,) = find_scans(slow, limits)
    assert scan.rules == {Rule.VERTICAL}


def test_the_window():
    step = LIMITS.window.total_seconds() / (LIMITS.ports - 1)
    assert len(scans_in(ports(LIMITS.ports, step=step))) == 1
    assert scans_in(ports(100, step=step * 1.01)) == []


def test_a_port_that_leaves_the_window_does_not_count_any_more():
    # 14 ports, a long pause, and the same number again. Never 15 at the same time.
    few = LIMITS.ports - 1
    assert scans_in(ports(few), ports(few, first=100, at=1000)) == []
    assert scans_in(hosts(20), hosts(20, port=22, at=1000, sport=41000)) == []


def test_a_port_that_was_asked_twice_stays_until_the_last_question_is_old():
    window = Window(timedelta(seconds=10))
    for at, port in ((0, 22), (6, 22), (12, 23)):
        question = one_probe(at, SERVER, port)
        window.slide_to(question.time)
        window.add(question)
    assert window.ports_of[ip_address(SERVER)] == 2


def test_one_scan_until_it_is_quiet():
    quiet = LIMITS.quiet.total_seconds()
    slow = [frame for port in (100, 101) for frame in probe(ATTACKER, SERVER, port, at=quiet)]
    (scan,) = scans_in(ports(LIMITS.ports, step=0), slow)
    assert len(scan.targets) == LIMITS.ports + 2
    late = probe(ATTACKER, SERVER, 100, at=quiet + 1)
    (scan,) = scans_in(ports(LIMITS.ports, step=0), late)
    assert len(scan.targets) == LIMITS.ports


def test_two_scans_with_a_long_pause():
    first, second = scans_in(ports(20), hosts(30, at=10_000, flags=FIN))
    assert (first.rules, second.rules) == (
        {Rule.VERTICAL},
        {Rule.HORIZONTAL, Rule.STRANGE_FLAGS},
    )
    assert first.last.time < second.first.time


def test_the_scan_begins_with_its_first_question():
    (scan,) = scans_in(ports(30, step=1))
    assert (scan.last.time - scan.first.time).total_seconds() == 29
    assert len(scan.targets) == 30


def test_the_oldest_scan_comes_first():
    scans = scans_in(
        ports(20, at=5, source="192.0.2.5"),
        ports(20, at=1, source="192.0.2.1"),
        ports(20, at=3, source="192.0.2.3"),
    )
    assert [text(scan.source) for scan in scans] == ["192.0.2.1", "192.0.2.3", "192.0.2.5"]


def test_the_order_in_the_file_does_not_matter():
    flows = flows_of(ports(40, step=5) + hosts(40, step=5, at=52))
    expected = find_scans(flows)
    random.Random(1).shuffle(flows)  # noqa: S311  not for a secret
    assert find_scans(flows) == expected
    assert [list(scan.targets) for scan in find_scans(flows)] == [
        list(scan.targets) for scan in expected
    ]


# Size


def test_the_running_totals_are_the_same_as_counting_again():
    chance = random.Random(2)  # noqa: S311  not for a secret
    window = Window(timedelta(seconds=30))
    now = 0.0
    for _ in range(3000):
        now += chance.choice([0, 0.5, 3, 40])
        question = one_probe(now, f"192.0.2.{chance.randrange(4)}", chance.randrange(6))
        window.slide_to(question.time)
        window.add(question)
        host, port = question.target
        inside = {earlier.target for earlier in window.probes}
        assert question.time - window.probes[0].time <= window.length
        assert window.ports_of[host] == sum(target[0] == host for target in inside)
        assert window.hosts_with[port] == sum(target[1] == port for target in inside)


def test_all_ports_of_a_host():
    frames = [(port / 1000, segment(ATTACKER, SERVER, 40000, port, SYN)) for port in range(65536)]
    (scan,) = scans_in(frames)
    assert len(scan.targets) == 65536


def test_nothing():
    assert find_scans([]) == []
    assert list(find_probes([])) == []


# What it cannot see. If one of these changes, the README must change too.


def test_limits_a_slow_scan():
    assert scans_in(ports(200, step=22)) == []


def test_limits_few_ports_on_few_hosts():
    frames = []
    for host in range(LIMITS.hosts - 1):
        for port in range(LIMITS.ports - 1):
            at = host + port / 100
            frames += probe(ATTACKER, f"198.51.100.{host + 1}", port, at=at)
    assert len(frames) == 2 * 336
    assert scans_in(frames) == []


@pytest.mark.parametrize("flags", [ACK, FIN | ACK])
def test_limits_scans_that_look_like_an_old_connection(flags):
    # nmap -sA and -sM. The answer is a RST without ACK, whether the port is open or closed.
    frames = []
    for port in range(1, 101):
        frames.append((port, segment(ATTACKER, SERVER, 40000, port, flags)))
        frames.append((port, segment(SERVER, ATTACKER, port, 40000, RST)))
    assert scans_in(frames) == []


def test_limits_a_server_that_speaks_first():
    # An SSH server sends its version at once, so this looks like a very short conversation.
    frames = []
    for number in range(100):
        host = f"198.51.100.{number + 1}"
        frames += talk(ATTACKER, host, 22, at=number, sent=b"", received=b"SSH-2.0-test")
    assert scans_in(frames) == []


def test_limits_somebody_can_be_blamed():
    # The attacker sends "closed" for questions that nobody asked. The word "unseen" warns.
    frames = [
        (port, segment(ATTACKER6, CLIENT6, port, 50000, RST | ACK, seq=0)) for port in range(1, 100)
    ]
    (scan,) = scans_in(frames)
    assert list(scan.addresses) == [ip_address(CLIENT6)]
    assert set(scan.kinds) == {"unseen"}
