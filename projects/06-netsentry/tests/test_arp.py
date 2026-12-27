import io
import random
from datetime import timedelta
from ipaddress import ip_address
from itertools import chain

import pytest
from captures import (
    CLIENT,
    CLIENT6,
    CLIENT_MAC,
    ETHERNET,
    EVERYBODY,
    LIAR,
    LIAR_MAC,
    NEIGHBOUR,
    NEIGHBOUR_MAC,
    ROUTER,
    ROUTER_MAC,
    TCP,
    arp,
    browse,
    ethernet,
    ipv6,
    pcap,
    spoofing,
    tcp,
)

from netsentry.arp import MAX_TOLD, ArpWatch, Limits, Rule
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets

LIMITS = Limits()
WINDOW = LIMITS.window.total_seconds()
CONTESTED_ROUTER = {Rule.TWO_OWNERS, Rule.GATEWAY}
GATEWAY_IS_KNOWN = {ip_address(ROUTER): {ROUTER_MAC}}


def watch(*groups, link=ETHERNET, **options):
    # Real bytes and not finished messages, so that a mistake in between is found too.
    stream = io.BytesIO(pcap(list(chain(*groups)), link=link))
    summary = Summary()
    watch = ArpWatch(summary, **options)
    collect_flows(watch.follow(read_packets(stream, summary)), summary)
    assert summary.bad == 0
    return watch, summary


def found_in(*groups, **options):
    return watch(*groups, **options)[0].find_spoofing()


def asks(mac, address, wanted, at=0.0):
    return [(at, arp(mac, address, wanted, question=True))]


def says(mac, address, *, to=CLIENT, at=0.0, times=1, step=2.0, **fields):
    """An answer that nobody asked for."""
    return [(at + i * step, arp(mac, address, to, **fields)) for i in range(times)]


def announces(mac, address, *, at=0.0, times=1, step=1.0, question=True):
    return [
        (at + i * step, arp(mac, address, address, question=question, to=EVERYBODY))
        for i in range(times)
    ]


def lookup(at=0.0, mac=ROUTER_MAC, address=ROUTER):
    """The client asks, and gets one answer."""
    return asks(CLIENT_MAC, CLIENT, address, at) + says(mac, address, at=at + 0.001)


def summary_of(result):
    """The suspect, and what he said, without the details."""
    return result.mac, {str(lie.claim.address): (lie.rules, lie.owners) for lie in result.lies}


# Normal networks


def test_a_client_who_opens_websites():
    frames = [part for at in range(0, 600, 30) for part in lookup(at)]
    assert found_in(frames, browse(ROUTER_MAC, at=601)) == []


@pytest.mark.parametrize("question", [True, False])
def test_a_device_may_say_its_own_address_all_the_time(question):
    # Some do this every second, for example keepalived after a change.
    assert found_in(announces(ROUTER_MAC, ROUTER, times=500, question=question)) == []


def test_one_device_may_answer_for_many_addresses():
    # "Proxy ARP": a router does this for computers that are connected over a VPN.
    frames = [lookup(at, address=f"192.0.2.{at + 100}") for at in range(100)]
    assert found_in(*frames) == []


def test_an_address_that_gets_a_new_owner_after_a_long_silence():
    # A guest leaves, and DHCP gives his address to the next one.
    first = announces(NEIGHBOUR_MAC, NEIGHBOUR)
    assert found_in(first, announces(LIAR_MAC, NEIGHBOUR, at=WINDOW + 1)) == []
    assert len(found_in(first, announces(LIAR_MAC, NEIGHBOUR, at=WINDOW))) == 1


def test_a_new_device_only_asks_if_an_address_is_free():
    # Its own address is still 0.0.0.0. Two of them do not fight about "their" address.
    frames = [asks(mac, "0.0.0.0", NEIGHBOUR) for mac in (LIAR_MAC, CLIENT_MAC)]  # noqa: S104
    # And the answer "no, this is mine" is an answer to a question.
    answers = [
        part
        for at in range(0, 60, 2)
        for part in asks(LIAR_MAC, "0.0.0.0", NEIGHBOUR, at)  # noqa: S104
        + says(NEIGHBOUR_MAC, NEIGHBOUR, to="0.0.0.0", at=at + 1)  # noqa: S104
    ]
    assert found_in(*frames, answers) == []


# Attacks


def test_the_classic_attack_from_both_sides():
    (result,) = found_in(spoofing())
    all_rules = {Rule.TWO_OWNERS, Rule.GATEWAY, Rule.UNASKED}
    assert summary_of(result) == (
        LIAR_MAC,
        {
            ROUTER: (all_rules, [ROUTER_MAC]),
            CLIENT: ({Rule.TWO_OWNERS, Rule.UNASKED}, [CLIENT_MAC]),
        },
    )
    router, client = result.lies
    assert list(router.claim.told) == [ip_address(CLIENT)]
    assert (router.claim.times, router.claim.unasked) == (15, 15)
    # The router asked once at the same time, so two of these could be an answer.
    assert (client.claim.times, client.claim.unasked) == (15, 13)
    assert result.gets_traffic


def test_only_the_address_of_the_router_is_called_gateway():
    # The liar gets the packets for the client, and hands them on. So he looks like a router
    # too, when the client takes its own address back. A real capture showed this mistake.
    frames = spoofing() + announces(CLIENT_MAC, CLIENT, at=60)
    (result,) = found_in(frames)
    assert [Rule.GATEWAY in lie.rules for lie in result.lies] == [True, False]


def test_a_capture_that_does_not_save_who_received_a_packet():
    # tcpdump -i any. "No" would be a guess, and the router cannot be recognised.
    start = b"\0\0\0\x01\0\x06", b"\0\0"
    frames = [(at, start[0] + data[6:12] + start[1] + data[12:]) for at, data in spoofing()]
    (result,) = found_in(frames, link=113)
    assert result.gets_traffic is None
    assert {rule for lie in result.lies for rule in lie.rules} == {Rule.TWO_OWNERS, Rule.UNASKED}


def test_a_whole_network_is_one_attack_and_not_a_hundred():
    frames = []
    for number in range(100, 200):
        address, mac = f"192.0.2.{number}", bytes([2, 0, 0, 0, 1, number])
        frames += asks(mac, address, ROUTER, at=0)
        frames += says(LIAR_MAC, address, to=ROUTER, at=1)
    (result,) = found_in(frames)
    assert result.mac == LIAR_MAC
    assert len(result.lies) == 100


def test_the_router_was_silent_for_hours():
    # After such a time, a new owner is normal for a guest, but not for the router.
    frames = lookup(), browse(ROUTER_MAC, at=1), announces(LIAR_MAC, ROUTER, at=20_000)
    (result,) = found_in(*frames)
    assert summary_of(result) == (LIAR_MAC, {ROUTER: (CONTESTED_ROUTER, [ROUTER_MAC])})


def test_what_makes_a_router():
    for websites in (LIMITS.routed - 1, LIMITS.routed):
        before = lookup() + browse(ROUTER_MAC, at=1, websites=websites)
        found = found_in(before, announces(LIAR_MAC, ROUTER, at=20_000))
        assert len(found) == (websites == LIMITS.routed)


def test_many_ipv6_addresses_do_not_make_a_router():
    # A normal computer uses a new one every day.
    packets = [
        (at, ethernet(ipv6(CLIENT6, f"2001:db8::1:{at}", TCP, tcp(1, 2, 2)), to=NEIGHBOUR_MAC))
        for at in range(1, 20)
    ]
    moved = announces(NEIGHBOUR_MAC, NEIGHBOUR), packets, announces(LIAR_MAC, NEIGHBOUR, at=9999)
    assert found_in(*moved) == []


def test_the_capture_began_during_the_attack():
    # The liar is the first one here. "The first one is right" would blame the router.
    attack = says(LIAR_MAC, ROUTER, times=30)
    (result,) = found_in(attack, browse(LIAR_MAC, at=60), asks(ROUTER_MAC, ROUTER, CLIENT, 70))
    assert result.mac == LIAR_MAC
    assert result.lies[0].owners == [ROUTER_MAC]


def test_the_real_router_is_never_seen():
    assert found_in(says(LIAR_MAC, ROUTER, times=LIMITS.unasked - 1)) == []
    (result,) = found_in(says(LIAR_MAC, ROUTER, times=LIMITS.unasked))
    assert summary_of(result) == (LIAR_MAC, {ROUTER: ({Rule.UNASKED}, [])})
    assert not result.gets_traffic


def test_the_liar_waits_for_a_question():
    # Both answer. The liar has only one address too much, and so he looks like the router.
    # But he does the same to the router, and nobody else fights about two addresses.
    frames = says(LIAR_MAC, ROUTER, at=0.0005) + lookup()  # the liar is faster
    frames += asks(ROUTER_MAC, ROUTER, CLIENT, at=5)
    frames += says(LIAR_MAC, CLIENT, to=ROUTER, at=5.001)
    frames += says(CLIENT_MAC, CLIENT, to=ROUTER, at=5.002)
    (result,) = found_in(sorted(frames, key=lambda frame: frame[0]))
    assert result.mac == LIAR_MAC
    assert {str(lie.claim.address) for lie in result.lies} == {ROUTER, CLIENT}


@pytest.mark.parametrize(
    "message",
    [
        asks(LIAR_MAC, ROUTER, CLIENT, at=20),  # a question also says "I am"
        announces(LIAR_MAC, ROUTER, at=20),
        announces(LIAR_MAC, ROUTER, at=20, question=False),
        says(LIAR_MAC, ROUTER, at=20),
        says(LIAR_MAC, ROUTER, at=20, hardware=6),
        says(LIAR_MAC, ROUTER, at=20, to="0.0.0.0"),  # noqa: S104  arpspoof without -t
    ],
)
def test_one_message_of_any_kind_is_enough(message):
    (result,) = found_in(lookup(), browse(ROUTER_MAC, at=1), message)
    assert summary_of(result) == (LIAR_MAC, {ROUTER: (CONTESTED_ROUTER, [ROUTER_MAC])})


def test_an_announcement_is_told_to_nobody():
    # It goes to everybody, and names only the sender.
    (result,) = found_in(lookup(), announces(LIAR_MAC, ROUTER, at=20))
    assert result.lies[0].claim.told == {}


def test_two_attackers_are_two_attacks():
    frames = lookup(), says(LIAR_MAC, ROUTER, at=1), says(NEIGHBOUR_MAC, ROUTER, at=2)
    first, second = found_in(*frames)
    assert (first.mac, second.mac) == (LIAR_MAC, NEIGHBOUR_MAC)
    assert first.lies[0].owners == second.lies[0].owners == [ROUTER_MAC]


def test_an_old_owner_is_not_part_of_a_new_fight():
    # The neighbour had the address in the morning, and then DHCP gave it to the client.
    old = announces(NEIGHBOUR_MAC, CLIENT)
    fight = announces(CLIENT_MAC, CLIENT, at=9000), says(LIAR_MAC, CLIENT, to=ROUTER, at=9001)
    (result,) = found_in(old, *fight)
    assert summary_of(result) == (LIAR_MAC, {CLIENT: ({Rule.TWO_OWNERS}, [CLIENT_MAC])})


def test_a_network_card_that_does_not_exist():
    # This only cuts the victim off. The frame still says who sent it.
    nowhere = b"\x02\0\0\0\x99\x99"
    (result,) = found_in(lookup(), says(nowhere, ROUTER, at=1, by=LIAR_MAC))
    assert result.mac == nowhere
    assert list(result.lies[0].claim.sent_by) == [LIAR_MAC]


def test_the_repair_at_the_end_does_not_blame_the_router():
    # When arpspoof ends, it sends the true address again, many times and without a question.
    attack = says(LIAR_MAC, ROUTER, at=1, times=20)
    repair = says(ROUTER_MAC, ROUTER, at=50, times=15, step=0.1, by=LIAR_MAC)
    for before in ([], lookup()):
        (result,) = found_in(before, attack, repair)
        assert result.mac == LIAR_MAC


# If the user knows the router


def test_one_false_message_is_enough_if_the_router_is_known():
    lie = says(LIAR_MAC, ROUTER)
    assert found_in(lie) == []
    (result,) = found_in(lie, gateways=GATEWAY_IS_KNOWN)
    assert summary_of(result) == (LIAR_MAC, {ROUTER: ({Rule.GATEWAY}, [ROUTER_MAC])})


def test_nobody_can_put_the_blame_on_a_known_router():
    # The liar sends true messages in the name of the router, and more than of his own.
    framed = says(ROUTER_MAC, ROUTER, times=50, by=LIAR_MAC), says(LIAR_MAC, ROUTER, at=101)
    (result,) = found_in(*framed, gateways=GATEWAY_IS_KNOWN)
    assert result.mac == LIAR_MAC
    # Without this knowledge, the trick works. The README says so.
    (result,) = found_in(*framed)
    assert (result.mac, result.lies[0].owners) == (ROUTER_MAC, [LIAR_MAC])


def test_a_known_router_with_two_mac_addresses():
    both = {ip_address(ROUTER): {ROUTER_MAC, NEIGHBOUR_MAC}}
    change = lookup(), browse(ROUTER_MAC, at=1), says(NEIGHBOUR_MAC, ROUTER, at=20, times=20)
    assert found_in(*change, gateways=both) == []
    assert len(found_in(*change)) == 1
    (result,) = found_in(*change, says(LIAR_MAC, ROUTER, at=99), gateways=both)
    assert (result.mac, result.lies[0].owners) == (LIAR_MAC, [ROUTER_MAC, NEIGHBOUR_MAC])


def test_a_known_router_changes_nothing_for_the_other_addresses():
    frames = announces(NEIGHBOUR_MAC, NEIGHBOUR), announces(LIAR_MAC, LIAR)
    assert found_in(*frames, gateways=GATEWAY_IS_KNOWN) == []
    stolen = announces(LIAR_MAC, NEIGHBOUR, at=1)
    assert len(found_in(*frames, stolen, gateways=GATEWAY_IS_KNOWN)) == 1


# Time and size


def test_the_numbers_in_the_readme():
    times = LIMITS.window, LIMITS.answer
    assert times == (timedelta(minutes=5), timedelta(seconds=5))
    assert (LIMITS.unasked, LIMITS.routed) == (10, 5)


def test_the_window_for_answers_without_a_question():
    step = WINDOW / (LIMITS.unasked - 1)
    assert len(found_in(says(LIAR_MAC, ROUTER, times=10, step=step))) == 1
    assert found_in(says(LIAR_MAC, ROUTER, times=100, step=step * 1.01)) == []


def test_old_answers_without_a_question_are_forgotten():
    # Many slow ones first, which are not enough. The fast ones after them are.
    slow = says(LIAR_MAC, ROUTER, times=20, step=WINDOW)
    fast = says(LIAR_MAC, ROUTER, times=LIMITS.unasked, at=90_000)
    assert found_in(slow) == found_in(slow, fast[:-1]) == []
    assert len(found_in(slow, fast)) == 1


def test_an_answer_that_comes_too_late_is_not_an_answer():
    def answers(delay):
        return [
            part
            for at in range(0, 200, 20)
            for part in asks(CLIENT_MAC, CLIENT, ROUTER, at) + says(LIAR_MAC, ROUTER, at=at + delay)
        ]

    assert found_in(answers(5)) == []
    assert len(found_in(answers(5.1))) == 1


def test_a_question_of_somebody_else_does_not_count():
    # The answer goes to the client, but only the neighbour asked. And he asked for the router.
    frames = []
    for at in range(0, 40, 2):
        frames += asks(NEIGHBOUR_MAC, NEIGHBOUR, ROUTER, at) + asks(CLIENT_MAC, CLIENT, LIAR, at)
        frames += says(LIAR_MAC, ROUTER, at=at + 0.1)
    (result,) = found_in(frames)
    assert result.lies[0].claim.unasked == 20


def test_a_clock_that_is_set_back():
    # Each message is some hours before the one that came first.
    frames = announces(ROUTER_MAC, ROUTER, at=9000), announces(LIAR_MAC, ROUTER, at=1000)
    assert found_in(*frames) == []
    frames = announces(ROUTER_MAC, ROUTER, at=9000), announces(LIAR_MAC, ROUTER, at=8900)
    assert len(found_in(*frames)) == 1


def test_the_oldest_attack_comes_first():
    owners = [(CLIENT_MAC, CLIENT), (ROUTER_MAC, ROUTER), (b"\2\0\0\0\0\x63", "192.0.2.99")]
    frames = [announces(*owner) for owner in owners]
    frames.append(says(NEIGHBOUR_MAC, "192.0.2.99", at=5))
    frames.append(says(LIAR_MAC, ROUTER, at=6))
    frames.append(says(NEIGHBOUR_MAC, CLIENT, to=ROUTER, at=7))
    first, second = found_in(*frames)
    assert (first.mac, second.mac) == (NEIGHBOUR_MAC, LIAR_MAC)
    assert [str(lie.claim.address) for lie in first.lies] == ["192.0.2.99", CLIENT]


def test_other_limits():
    frames = says(LIAR_MAC, ROUTER, times=2, step=100)
    assert found_in(frames) == []
    assert len(found_in(frames, limits=Limits(unasked=2))) == 1
    assert found_in(frames, limits=Limits(unasked=2, window=timedelta(seconds=99))) == []


def test_only_the_first_details_are_kept():
    frames = []
    for number in range(5000):
        high, low = divmod(number, 256)
        sender = bytes([2, 0, 1, 0, high, low])
        frames.append((0, arp(LIAR_MAC, ROUTER, f"10.0.{high}.{low}", by=sender)))
    (result,) = found_in(frames)
    claim = result.lies[0].claim
    assert (claim.times, claim.unasked) == (5000, 5000)
    assert (len(claim.told), len(claim.sent_by)) == (MAX_TOLD, MAX_TOLD)
    assert len(claim.newest_unasked) == LIMITS.unasked


def test_only_some_receivers_are_kept_for_each_device():
    watcher, _ = watch(browse(ROUTER_MAC, websites=100))
    assert {mac: len(behind) for mac, behind in watcher.behind.items()} == {
        ROUTER_MAC: LIMITS.routed,
        CLIENT_MAC: 1,
    }


def many_macs(number):
    return [(0, arp(bytes([2, 0, 1, 0, i // 256, i % 256]), ROUTER, CLIENT)) for i in range(number)]


def many_questions(number):
    return [
        (0, arp(LIAR_MAC, LIAR, f"10.0.{i // 256}.{i % 256}", question=True)) for i in range(number)
    ]


def many_receivers(number):
    data = [(bytes([2, 0, 1, 0, i // 256, i % 256])) for i in range(number)]
    return [(0, browse(mac)[0][1]) for mac in data]


@pytest.mark.parametrize("flood", [many_macs, many_questions, many_receivers])
def test_a_flood_does_not_fill_the_memory(flood):
    found, summary = watch(flood(3000), max_known=1000)
    assert len(found.questions) + len(found.claims) + len(found.behind) == 1000
    assert summary.stopped == "there are too many devices and ARP questions"
    assert not summary.complete


def test_every_arp_message_is_counted():
    _, summary = watch(spoofing())
    assert (summary.packets, summary.arp, summary.in_flows) == (142, 34, 108)
    assert summary.complete


def test_a_capture_with_only_arp_is_complete():
    # tcpdump arp
    assert watch(lookup())[1].complete


def test_random_honest_networks_never_give_an_alert():
    chance = random.Random(3)  # noqa: S311  not for a secret
    devices = [(bytes([2, 0, 0, 0, 0, n]), f"192.0.2.{n}") for n in range(1, 9)]
    frames, now = [], 0.0
    for _ in range(2000):
        now += chance.choice([0.01, 1, 60])
        (mac, address), (other_mac, other) = chance.sample(devices, 2)
        if chance.random() < 0.2:
            frames += announces(mac, address, at=now, question=chance.random() < 0.5)
        else:
            frames += asks(mac, address, other, now) + says(other_mac, other, to=address, at=now)
    assert found_in(frames) == []
    # And one liar anywhere in it is found, with his name and nobody else's.
    for _ in range(50):
        place = chance.randrange(100, len(frames))
        _, victim = chance.choice(devices)
        lie = says(LIAR_MAC, victim, to=chance.choice(devices)[1], at=frames[place][0])
        owner = announces(bytes([2, 0, 0, 0, 0, int(victim[8:])]), victim, at=frames[place][0])
        (result,) = found_in(frames[:place], owner, lie, frames[place:])
        assert result.mac == LIAR_MAC


# What it cannot see. If one of these changes, the README must change too.


def test_limits_a_slow_liar_and_a_router_that_is_never_seen():
    assert found_in(says(LIAR_MAC, ROUTER, times=100, step=35)) == []


def test_limits_a_liar_who_only_answers_questions():
    # Nothing in this capture is strange, because the real router is not in it.
    assert found_in(*(lookup(at, mac=LIAR_MAC) for at in range(0, 600, 30))) == []


def test_limits_a_neighbour_who_was_silent():
    frames = announces(NEIGHBOUR_MAC, NEIGHBOUR), says(LIAR_MAC, NEIGHBOUR, at=WINDOW + 1, times=9)
    assert found_in(*frames) == []


def test_limits_the_same_address_in_two_networks():
    # Two VLANs in one capture can both have the address 192.0.2.1. This is not an attack.
    first, second = (arp(mac, ROUTER, CLIENT) for mac in (ROUTER_MAC, NEIGHBOUR_MAC))
    tagged = second[:12] + b"\x81\0\0\x0a" + second[12:]
    assert len(found_in([(0, first), (1, tagged)])) == 1
