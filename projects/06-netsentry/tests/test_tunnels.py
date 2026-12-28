import io
import random
from collections import Counter
from datetime import timedelta
from ipaddress import ip_address, ip_network
from itertools import chain

import pytest
from captures import (
    ACK,
    ATTACKER,
    CLIENT,
    NEIGHBOUR,
    PSH,
    RESOLVER,
    SERVER,
    SYN,
    TCP,
    UDP,
    arp,
    ask,
    carry,
    demo,
    dns,
    ethernet,
    ipv4,
    pcap,
    say,
    segment,
    spoofing,
    talk,
    tcp,
    tunnel,
    udp,
)

from netsentry.arp import ArpWatch
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets
from netsentry.tunnels import (
    COUNTRY_ENDINGS,
    MAX_ADDRESSES,
    DnsWatch,
    Limits,
    Rule,
    data_in,
    entropy,
    split_name,
)

LIMITS = Limits()
WINDOW = LIMITS.window.total_seconds()
LETTERS = b"abcdefghijklmnopqrstuvwxyz012345"
WORTH = 20  # each of these 32 letters once: 32 characters with 5 bits
ENOUGH = LIMITS.names // WORTH
EVIL = (b"example", b"com")


def watch(*groups, **options):
    # Real bytes and not finished messages, so that a mistake in between is found too.
    summary = Summary()
    watcher = DnsWatch(summary, **options)
    stream = io.BytesIO(pcap(list(chain(*groups))))
    packets = ArpWatch(summary).follow(read_packets(stream, summary))
    flows = collect_flows(watcher.follow(packets), summary)
    assert summary.bad == 0
    return watcher, summary, flows


def found_in(*groups, **options):
    return watch(*groups, **options)[0].find_tunnels()


def labels(number, seed=1):
    """Different labels, and each one can carry exactly 20 bytes."""
    chance = random.Random(seed)  # noqa: S311  not for a secret
    return [bytes(chance.sample(LETTERS, 32)).decode() for _ in range(number)]


def leak(number, *, domain="example.com", at=0.0, step=1.0, seed=1, **fields):
    """Tell the owner of the domain number * 20 bytes."""
    return [
        part
        for i, label in enumerate(labels(number, seed))
        for part in ask(f"{label}.{domain}", at=at + i * step, **fields)
    ]


def text(addresses):
    return [str(address) for address in addresses]


# How much a name can carry


@pytest.mark.parametrize(
    ("said", "data"),
    [
        (b"", 1),  # only the domain itself
        (b"w", 1),
        (b"aaaaaaaaaaaaaaaa", 1),  # always the same letter
        (b"abababababababab", 2),  # 16 characters with 1 bit
        (b"0123456789abcdef", 8),  # 16 characters with 4 bits
        (LETTERS, WORTH),
        (LETTERS * 2, 2 * WORTH),
        (bytes(range(256)), 256),
        (b"\x01\x80\xfe\x33", 1),  # too low. The README says so
    ],
)
def test_the_data_in_a_text(said, data):
    assert data_in(said) == data


def test_entropy():
    assert entropy(Counter(b"abcd")) == 2
    assert entropy(Counter(b"aaab")) == pytest.approx(0.811, abs=0.001)
    assert entropy(Counter()) == 0


@pytest.mark.parametrize("size", [600, 5000, 60_000])
def test_the_estimate_is_close_to_the_real_size(size):
    secret = random.Random(size).randbytes(size)  # noqa: S311  it only has to look random
    frames = chain(*(ask(name, at=i / 100) for i, name in enumerate(carry(secret))))
    (found,) = found_in(frames, limits=Limits(names=1))
    assert 0.9 * size < found.data < 1.1 * size


# Attacks


def test_a_stolen_file():
    (found,) = found_in(tunnel())
    assert (found.topic, found.rule) == (EVIL, Rule.NAMES)
    assert (text(found.sources), text(found.servers)) == ([CLIENT], [RESOLVER])
    assert found.messages == 46
    assert (found.last - found.first).total_seconds() == 45
    assert found.longest_label == 60
    assert 4.9 < entropy(found.characters) <= 5  # base32 has 32 letters, and that is 5 bits
    assert found.example.name[-3:] == (b"t", *EVIL)
    assert found.example.data == 109  # and really it was 110


def test_exactly_at_the_limit():
    assert found_in(leak(ENOUGH - 1)) == []
    (found,) = found_in(leak(ENOUGH))
    assert (found.messages, found.data) == (ENOUGH, LIMITS.names)


def test_everything_after_the_limit_belongs_to_the_same_tunnel():
    # Also after a pause that is much longer than the window.
    (found,) = found_in(leak(ENOUGH), leak(5, seed=2, at=9999))
    assert (found.messages, found.data) == (ENOUGH + 5, LIMITS.names + 5 * WORTH)
    assert (found.last - found.first).total_seconds() == 9999 + 4


def test_only_the_window_counts():
    # The first and the last name are exactly 5 minutes apart. One second more is too slow.
    step = WINDOW / (ENOUGH - 1)
    assert len(found_in(leak(ENOUGH, step=step))) == 1
    assert found_in(leak(ENOUGH * 3, step=step * 1.02)) == []


def test_many_short_names():
    # Not the length and not the entropy, but the number. The names only count: 0, 1, 2, ...
    frames = chain(*(ask(f"{i}.example.com", at=i / 100) for i in range(5000)))
    assert len(found_in(frames)) == 1


def test_names_without_any_entropy():
    # The number of letters is the message. For the entropy this is nothing at all.
    frames = [
        ask(f"{'a' * first}.{'a' * second}.example.com", at=(first * 60 + second) / 100)
        for first in range(1, 60)
        for second in range(1, 60)
    ]
    assert len(found_in(*frames)) == 1


def test_the_domain_in_upper_and_lower_case():
    # For DNS it is always the same domain. If not here, every question would begin a new one.
    chance = random.Random(5)  # noqa: S311
    frames = []
    for i, label in enumerate(labels(ENOUGH)):
        domain = "".join(chance.choice([c, c.upper()]) for c in "example.com")
        frames += ask(f"{label}.{domain}", at=i)
    (found,) = found_in(frames)
    assert (found.topic, found.messages) == (EVIL, ENOUGH)


def test_data_in_upper_and_lower_case():
    # The same letters, but one bit in each of them.
    frames = []
    for number in range(3000):
        name = "".join(c.upper() if number >> i & 1 else c for i, c in enumerate("abcdefghijkl"))
        frames += ask(f"{name}.example.com", at=number / 100)
    assert len(found_in(frames)) == 1


def test_a_new_subdomain_for_every_question():
    frames = [
        ask(f"{first}.{second}.example.com", at=i)
        for i, (first, second) in enumerate(zip(labels(60, 1), labels(60, 2), strict=True))
    ]
    (found,) = found_in(*frames)
    assert found.topic == EVIL


def test_an_ipv6_client_that_changes_its_address():
    # It has 2**64 of them. If each one had its own limit, no limit would ever be reached.
    network = ip_network("2001:db8:0:1::/64")
    frames = []
    for i, label in enumerate(labels(150)):
        ends = {"client": str(network[i + 1]), "server": str(network[0])}
        frames += ask(f"{label}.example.com", at=i, **ends)
    (found,) = found_in(frames)
    assert found.clients == {network}
    assert text(found.sources) == text(network[i + 1] for i in range(MAX_ADDRESSES))


def test_one_domain_is_one_alert_with_all_clients():
    # The third client opens a website of this domain. It has no tunnel, so it is not named.
    frames = leak(ENOUGH), leak(ENOUGH, client=NEIGHBOUR, at=5), leak(3, client="192.0.2.12")
    (found,) = found_in(*frames)
    assert text(found.sources) == [CLIENT, NEIGHBOUR]
    assert found.messages == 2 * ENOUGH


def test_two_domains_are_two_alerts_and_the_oldest_comes_first():
    first, second = found_in(leak(200, at=50), leak(200, at=20, domain="example.net"))
    assert (first.topic, second.topic) == ((b"example", b"net"), EVIL)


def test_all_dns_servers_are_named():
    frames = leak(ENOUGH), leak(5, seed=2, at=200, server=ATTACKER)
    (found,) = found_in(*frames)
    assert text(found.servers) == [RESOLVER, ATTACKER]


@pytest.mark.parametrize("together", [1, 5])
def test_a_tunnel_over_tcp(together):
    # Every DNS server also understands TCP, and several questions fit into one packet.
    names = labels(ENOUGH)
    frames = [(0.0, segment(CLIENT, RESOLVER, 50000, 53, SYN))]
    for start in range(0, len(names), together):
        messages = [dns(f"{name}.example.com") for name in names[start : start + together]]
        data = b"".join(len(message).to_bytes(2) + message for message in messages)
        frames.append((start + 1, segment(CLIENT, RESOLVER, 50000, 53, PSH | ACK, data)))
    watcher, summary, _ = watch(frames)
    (found,) = watcher.find_tunnels()
    assert (found.messages, found.data) == (ENOUGH, LIMITS.names)
    assert summary.dns == ENOUGH // together  # the packet that only opens the connection is none
    assert summary.complete


# Which domain it is


@pytest.mark.parametrize(
    ("name", "said", "domain"),
    [
        ("www.example.com", "www", "example.com"),
        ("a.b.example.com", "a.b", "example.com"),
        ("example.com", "", "example.com"),
        ("Data.EXAMPLE.Com", "Data", "example.com"),
        ("localhost", "", "localhost"),
        ("a.example.co.uk", "a", "example.co.uk"),
        ("a.example.CO.UK", "a", "example.co.uk"),
        ("a.b.example.com.pk", "a.b", "example.com.pk"),
        ("com.pk", "", "com.pk"),
        ("a.example.pk", "a", "example.pk"),
        # 192.0.2.10 and 2001:db8::1, as names. They are written from the end.
        ("10.2.0.192.in-addr.arpa", "10.2", "0.192.in-addr.arpa"),
        ("1.0.0.8.b.d.0.1.0.0.2.IP6.ARPA", "1.0.0", "8.b.d.0.1.0.0.2.ip6.arpa"),
    ],
)
def test_the_domain_of_a_name(name, said, domain):
    def split(words):
        return tuple(words.encode().split(b".")) if words else ()

    assert split_name(split(name)) == (split(said), split(domain))


def test_the_root_has_no_domain():
    assert split_name(()) == ((), ())


def test_every_country_ending_has_two_parts():
    # "com.example" in this list would be a place to hide for whoever owns it.
    for ending in COUNTRY_ENDINGS.split():
        kind, country = ending.split(".")
        assert kind in {"ac", "co", "com", "edu", "go", "gov", "ne", "net", "or", "org"}
        assert len(country) == 2


# What is not a tunnel


def test_a_busy_browser():
    # Made names, but in the style of real ones, and all of them in less than 5 minutes: servers
    # of a big website, videos, and an advertisement with a new name on each of 40 pages.
    chance = random.Random(8)  # noqa: S311  not for a secret
    letters = "abcdefghijklmnopqrstuvwxyz0123456789"
    names = [f"d{''.join(chance.choices(letters, k=13))}.example.net" for _ in range(99)]
    names += [f"rr---sn-{''.join(chance.choices(letters, k=8))}.example.org" for _ in range(99)]
    names += [f"{chance.randbytes(16).hex()}.safeframe.example.com" for _ in range(40)]
    names += [f"www.site{i}.example" for i in range(600)]
    chance.shuffle(names)
    assert found_in(*(ask(name, at=i / 3) for i, name in enumerate(names))) == []


def test_the_same_name_again_and_again():
    (label,) = labels(1)
    assert found_in(*(ask(f"{label}.example.com", at=i / 100) for i in range(9000))) == []


def test_reverse_lookups():
    # A program that shows names in place of addresses: a whole /24, and 5,000 from everywhere.
    chance = random.Random(9)  # noqa: S311
    addresses = [f"192.0.2.{i}" for i in range(256)]
    addresses += [str(ip_address(chance.randbytes(4))) for _ in range(5000)]
    names = [ip_address(address).reverse_pointer for address in addresses]
    assert found_in(*(ask(name, at=i / 20) for i, name in enumerate(names))) == []


def test_two_clients_do_not_share_a_limit():
    assert found_in(leak(ENOUGH - 1), leak(ENOUGH - 1, client=NEIGHBOUR, seed=2)) == []


def test_a_capture_without_tunnels():
    for frames in (demo(), spoofing(), talk(CLIENT, SERVER, 443)):
        assert found_in(frames) == []


# Something else on the port of DNS


def raw(number, size=1000):
    """Packets as from a VPN on port 53. The first bytes are never a good DNS header."""
    return [part for i in range(number) for part in say(b"\xff" * size, at=i)]


def test_a_vpn_on_the_port_of_dns():
    assert found_in(raw(9), raw(1, 999)) == []
    (found,) = found_in(raw(10))
    assert (found.topic, found.rule) == (ip_address(RESOLVER), Rule.NOT_DNS)
    assert (text(found.sources), text(found.servers)) == ([CLIENT], [RESOLVER])
    assert (found.messages, found.data) == (10, LIMITS.not_dns)
    assert found.example.name is None


def test_a_vpn_over_tcp():
    data = b"\x16\x03\x01" + b"x" * 1000  # the start of TLS
    frames = [(i, segment(CLIENT, ATTACKER, 50000, 53, PSH | ACK, data)) for i in range(10)]
    (found,) = found_in(frames)
    assert (found.topic, found.data) == (ip_address(ATTACKER), 10 * len(data))


def test_a_tunnel_and_a_vpn_to_the_same_server():
    assert {found.rule for found in found_in(leak(ENOUGH), raw(10))} == {Rule.NAMES, Rule.NOT_DNS}


def test_every_message_that_is_not_dns_makes_the_result_incomplete():
    # Below the limit there is no alert, but nobody may think that all is well.
    watcher, summary, _ = watch(ask("example.com"), raw(1), raw(1, 5))
    assert watcher.find_tunnels() == []
    assert (summary.dns, summary.unread_dns, summary.bad) == (3, 2, 0)
    assert summary.problems == [
        (2, "port 53, but a DNS message without exactly one question"),
        (3, "port 53, but the DNS header is not complete"),
    ]
    assert not summary.complete


def test_a_cut_message_is_not_called_a_vpn():
    # tcpdump -s 70 did not save the end. This says nothing about the client.
    (whole,) = leak(1)
    frames = [(at / 10, whole[1][:70], len(whole[1])) for at in range(1000)]
    watcher, summary, _ = watch(frames)
    assert watcher.find_tunnels() == []
    assert summary.unread_dns == 1000
    assert summary.problems[0] == (1, "a DNS message is cut, so a name can be hidden")
    assert not summary.complete


@pytest.mark.parametrize("protocol", [UDP, TCP])
def test_a_question_that_is_hidden_in_the_second_fragment(protocol):
    # The first one has only the header, so nobody can see that there is a question at all.
    question = dns("secret.example.com")
    if protocol == UDP:
        message, header = udp(50000, 53, question), 8
    else:
        message, header = tcp(50000, 53, ACK, len(question).to_bytes(2) + question), 24
        message = tcp(50000, 53, ACK, b"\1" * 4 + message[20:], words=6)  # 4 bytes of options
    first = ethernet(ipv4(CLIENT, RESOLVER, protocol, message[:header], more=True))
    rest = ethernet(ipv4(CLIENT, RESOLVER, protocol, message[header:], fragment=header))
    _, summary, _ = watch([(0, first), (0, rest)])
    assert summary.unread_dns == 1
    assert not summary.complete


def test_a_harmless_question_does_not_hide_the_ones_after_it():
    # The first question ends exactly where the fragment ends. The second one is not seen.
    question = dns("www.example.net")
    message = tcp(50000, 53, ACK, len(question).to_bytes(2) + question)
    first = ethernet(ipv4(CLIENT, RESOLVER, TCP, message, more=True))
    _, summary, _ = watch([(0, first)])
    assert (summary.dns, summary.unread_dns) == (1, 1)
    assert not summary.complete


def test_a_cut_message_with_the_whole_name_is_fine():
    ((_, data),) = say(dns("www.example.com") + b"x" * 100)
    _, summary, _ = watch([(0, data[:-90], len(data))])
    assert (summary.dns, summary.unread_dns) == (1, 0)
    assert summary.complete


# Time, size, and the other parts of the program


def test_the_numbers_in_the_readme():
    assert (LIMITS.window, LIMITS.names, LIMITS.not_dns) == (timedelta(minutes=5), 1000, 10_000)


def test_other_limits():
    assert found_in(leak(5)) == []
    assert len(found_in(leak(5), limits=Limits(names=100))) == 1
    assert found_in(leak(5), limits=Limits(names=100, window=timedelta(seconds=3))) == []
    assert len(found_in(raw(1), limits=Limits(not_dns=1000))) == 1


def test_a_clock_that_is_set_back():
    # Each message is some hours before the one that came first.
    half = ENOUGH // 2
    assert found_in(leak(half, at=9000), leak(half, seed=2, at=1000)) == []
    assert len(found_in(leak(half, at=9000), leak(half, seed=2, at=8900))) == 1


def test_a_name_counts_again_after_the_window():
    # Then the DNS server of the victim has forgotten it, and asks the owner again.
    again = [leak(ENOUGH // 2, at=at) for at in (0, 100, 1000)]
    watcher, _, _ = watch(*again)
    assert watcher.find_tunnels() == []
    (talk,) = watcher.talks.values()
    assert (talk.data, len(talk.names), len(talk.messages)) == (LIMITS.names // 2, 25, 25)


def test_a_name_counts_again_also_if_the_client_was_never_silent():
    # The first question is 6 minutes old, and other names came in between.
    names = ["old", "a", "b", "c", "old"]
    watcher, _, _ = watch(*(ask(f"{name}.example.com", at=i * 90) for i, name in enumerate(names)))
    (talk,) = watcher.talks.values()
    assert [message.name[0] for message in talk.messages] == [b"a", b"b", b"c", b"old"]
    assert talk.names == {message.name for message in talk.messages}


def test_old_names_need_no_memory():
    frames = chain(*(leak(9, domain=f"example{i}.com", at=i * 100, seed=i) for i in range(50)))
    watcher, _, _ = watch(raw(3), frames, ask("example.com", at=99_999))
    assert len(watcher.recent) == len(watcher.talks) == 1


def test_a_flood_does_not_fill_the_memory():
    frames = [ask(f"x.example{i}.com") for i in range(3000)]
    watcher, summary, _ = watch(*frames, max_known=1000)
    assert len(watcher.recent) == len(watcher.talks) == 1000
    assert summary.stopped == "there are too many DNS names"
    assert not summary.complete
    # A big tunnel is no flood. After the alert, nobody has to remember its names.
    watcher, summary, _ = watch(leak(3000, step=0.01), max_known=1000)
    assert len(watcher.find_tunnels()) == 1
    assert summary.complete


def test_the_flows_do_not_change():
    frames = tunnel() + spoofing() + talk(CLIENT, RESOLVER, 53, sent=b"\0\1x")
    _, summary, flows = watch(frames)
    other = Summary()
    packets = ArpWatch(other).follow(read_packets(io.BytesIO(pcap(frames)), other))
    assert flows == collect_flows(packets, other)
    assert (summary.packets, summary.in_flows) == (other.packets, other.in_flows)
    assert (summary.dns, other.dns) == (107, 0)


def test_only_messages_to_port_53_are_read():
    data = b"?" * 999
    frames = [
        (0, ethernet(ipv4(RESOLVER, CLIENT, UDP, udp(53, 50000, data)))),  # an answer
        (0, ethernet(ipv4(CLIENT, RESOLVER, UDP, udp(50000, 54, data)))),
        (0, ethernet(ipv4(CLIENT, RESOLVER, 1, b"\0\x35\0\x35" + data))),  # a ping
        (0, arp(b"\2" * 6, CLIENT, RESOLVER)),
        (0, ethernet(ipv4(CLIENT, RESOLVER, UDP, udp(50000, 53)))),  # an empty message
    ]
    _, summary, _ = watch(frames)
    assert (summary.dns, summary.unread_dns) == (0, 0)


# What it cannot see. If one of these changes, the README must change too.


def test_limits_a_slow_tunnel():
    # 20 bytes every 6 seconds, for a whole day.
    assert found_in(leak(13_900, step=6.2)) == []


def test_limits_a_tunnel_over_many_domains():
    frames = [leak(ENOUGH - 1, domain=f"example{i}.com", step=0.1, at=i * 10) for i in range(20)]
    assert found_in(*frames) == []


def test_limits_names_without_a_common_domain():
    # Only a server of the attacker himself gets these. No normal DNS server hands them on.
    names = [f"{first}.{second}" for first, second in zip(labels(500), labels(500, 2), strict=True)]
    assert found_in(*(ask(name, server=ATTACKER, at=i / 10) for i, name in enumerate(names))) == []


def test_limits_data_after_the_question():
    # Here too, only a server of the attacker himself gets it.
    message = dns("www.example.com") + random.Random(1).randbytes(400)  # noqa: S311
    watcher, summary, _ = watch(*(say(message, at=i, server=ATTACKER) for i in range(500)))
    assert watcher.find_tunnels() == []
    assert summary.complete


def test_limits_orders_in_the_answers():
    # The client asks for one name all the time, and only the answers are new.
    frames = []
    for at in range(3000):
        answer = dns("orders.example.com", answer=True) + at.to_bytes(100)
        frames += ask("orders.example.com", at=at)
        frames.append((at, ethernet(ipv4(RESOLVER, CLIENT, UDP, udp(53, 50000, answer)))))
    assert found_in(frames) == []


def test_limits_a_mail_server_that_asks_a_blocklist():
    # 192.0.2.10 becomes 10.2.0.192.blocklist.example.org. This is no attack.
    chance = random.Random(2)  # noqa: S311
    frames = []
    for i in range(800):
        address = ".".join(str(byte) for byte in chance.randbytes(4))
        frames += ask(f"{address}.blocklist.example.org", at=i / 10)
    assert len(found_in(frames)) == 1


def test_limits_an_ending_that_is_not_in_the_list():
    # Two owners look like one. The alert has the right client, but only the example is exact.
    frames = leak(60, domain="first.co.zz"), leak(60, domain="second.co.zz", seed=2)
    (found,) = found_in(*frames)
    assert found.topic == (b"co", b"zz")
