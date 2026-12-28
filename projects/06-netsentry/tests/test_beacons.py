import io
import random
from datetime import UTC, datetime, timedelta
from itertools import chain, count

import pytest
from captures import (
    ACK,
    ATTACKER,
    ATTACKER6,
    CLIENT,
    CLIENT6,
    FIN,
    NEIGHBOUR,
    SERVER,
    SYN,
    UDP,
    beacon,
    connect,
    demo,
    ethernet,
    ipv4,
    pcap,
    scans,
    segment,
    talk,
    udp,
)

from netsentry.beacons import Limits, find_beacons, longest_interval
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets

LIMITS = Limits()
START = datetime(2026, 1, 1, tzinfo=UTC)
NEEDED = LIMITS.pauses + 1  # calls


def found_in(*groups):
    # Real bytes and not finished flows, so that a mistake in between is found too.
    summary = Summary()
    frames = sorted(chain(*groups), key=lambda frame: frame[0])
    flows = collect_flows(read_packets(io.BytesIO(pcap(frames)), summary), summary)
    assert summary.complete
    return find_beacons(flows)


def calls(pauses, *, start=0.0, client=CLIENT, server=ATTACKER, port=443, sport=None, **more):
    """One call, and one more after each pause. Every connection has a new port and number."""
    frames = []
    at = start
    ports = count(20_000)
    for number, pause in enumerate([*pauses, 0]):
        frames += connect(
            client,
            server,
            port,
            at=at,
            sport=sport or next(ports),
            seq=7_000 * (number + 1),
            **more,
        )
        at += pause
    return frames


def seconds(beacon):
    return (beacon.calls[-1].time - beacon.calls[0].time).total_seconds()


# Attacks


def test_the_program_is_found_and_the_person_is_not():
    # Both use port 443 from the same computer, and the person has more connections.
    (found,) = found_in(beacon())
    assert [str(end) for end in found.line] == [CLIENT, ATTACKER, "443"]
    assert 50 < found.interval < 60
    assert len(found.calls) == 30
    assert all(call.answered for call in found.calls)


def test_exactly_enough_calls():
    assert found_in(calls([60] * (NEEDED - 2))) == []
    (found,) = found_in(calls([60] * (NEEDED - 1)))
    assert (len(found.calls), found.interval, seconds(found)) == (21, 60, 1200)


@pytest.mark.parametrize(
    ("other", "is_beacon"), [(130, True), (131, False), (70, True), (69, False)]
)
def test_a_pause_can_be_30_percent_longer_or_shorter(other, is_beacon):
    pauses = [100] * 11 + [other] * 9  # so the middle one is always 100
    assert bool(found_in(calls(pauses))) == is_beacon


@pytest.mark.parametrize(("strange", "is_beacon"), [(4, True), (5, False)])
def test_16_of_20_pauses_must_be_regular(strange, is_beacon):
    # For example, the computer was sleeping, or somebody opened a website on the same server.
    pauses = [60] * (20 - strange) + [500, 7, 900, 20, 3000][:strange]
    random.Random(1).shuffle(pauses)  # noqa: S311
    assert bool(found_in(calls(pauses))) == is_beacon


@pytest.mark.parametrize("seed", range(20))
def test_a_program_that_sleeps_a_random_time(seed):
    # Up to half of the time less. The programs of attackers have an option for this.
    chance = random.Random(seed)  # noqa: S311
    assert len(found_in(calls([chance.uniform(30, 60) for _ in range(60)]))) == 1


def test_a_server_that_never_answers():
    # The computer sends every SYN again: after 1, 3, 7, 15 and 31 seconds. These are no new calls.
    frames = [
        frame
        for wait in (0, 1, 3, 7, 15, 31)
        for frame in calls([40] * 25, start=wait, answered=False)
    ]
    (found,) = found_in(frames)
    assert (found.interval, len(found.calls)) == (40, 26)
    assert not any(call.answered for call in found.calls)


def test_always_the_same_source_port():
    # This is one flow for a program that only looks at addresses and ports.
    (found,) = found_in(calls([60] * 30, sport=40_000))
    assert (found.interval, len(found.calls)) == (60, 31)


def test_a_false_answer_before_the_call():
    # It makes the server the source of the flow, but the call still belongs to the client.
    frames = calls([60] * 30)
    lies = [
        (at - 0.5, segment(CLIENT, ATTACKER, 20_000 + number, 443, SYN | ACK))
        for number, at in enumerate(range(0, 1801, 60))
    ]
    (found,) = found_in([(at + 1, frame) for at, frame in frames + lies])
    assert str(found.line.client) == CLIENT
    assert (found.interval, len(found.calls)) == (60, 31)


def test_two_connections_in_each_call():
    # They are one visit. If not, every second pause would be half a second.
    (found,) = found_in(calls([60] * 25), calls([60] * 25, start=0.5, sport=9))
    assert (found.interval, len(found.calls)) == (60, 51)


def test_a_burst_ends_after_one_second():
    # There are already 4 strange pauses, and that is the limit. A short one can be the fifth.
    for short, is_beacon in ((0.99, True), (1.0, False)):
        pauses = [60] * 8 + [500, 500, short, 500, 500] + [60] * 8
        assert bool(found_in(calls(pauses))) == is_beacon


def test_only_the_night_is_regular():
    # During the day, the person opens the same server all the time.
    chance = random.Random(4)  # noqa: S311
    day = [chance.expovariate(1 / 30) for _ in range(300)]
    (found,) = found_in(calls([*day, *[60] * 40]))
    assert found.interval == 60
    assert sum(day) - 600 < (found.calls[0].time - START).total_seconds() < sum(day) + 60
    assert 41 <= len(found.calls) <= 60


def test_a_program_that_changes_its_sleep_time():
    (found,) = found_in(calls([60] * 30 + [300] * 30))
    assert found.interval == 60  # and not 180, because no pause was that long
    assert (len(found.calls), seconds(found)) == (61, 60 * 30 + 300 * 30)


def test_two_clients_are_two_beacons_and_the_oldest_is_first():
    # They are in the same IPv6 network. Their calls together would not be regular.
    other = "2001:db8::11"
    ends = {"server": ATTACKER6}
    chance = random.Random(6)  # noqa: S311
    found = found_in(
        calls([chance.uniform(45, 60) for _ in range(30)], start=20, client=CLIENT6, **ends),
        calls([33] * 30, start=5, client=other, **ends),
    )
    assert [str(beacon.line.client) for beacon in found] == [other, CLIENT6]


def test_two_ports_of_one_server_are_two_beacons():
    found = found_in(calls([60] * 25), calls([60] * 25, start=1, port=8443, sport=5))
    assert [beacon.line.port for beacon in found] == [443, 8443]


# Normal traffic


@pytest.mark.parametrize("average", [0.2, 2, 5, 60])
def test_random_calls_are_no_beacon(average):
    # Short pauses are the hard case. Those under one second are left out, and what is left
    # looks more regular than it was.
    for seed in range(15):
        chance = random.Random(seed)  # noqa: S311
        assert found_in(calls([chance.expovariate(1 / average) for _ in range(300)])) == []


def test_a_fast_loop_is_no_beacon():
    # A program that downloads one file after the other.
    assert found_in(calls([4.9] * 100)) == []
    assert len(found_in(calls([5] * 100))) == 1


def test_other_attacks_are_no_beacon():
    assert found_in(scans()) == []
    assert found_in(demo()) == []
    # A slow scan is very regular, but it never calls the same port twice.
    slow = [connect(ATTACKER, SERVER, port, at=6 * port) for port in range(1, 100)]
    assert found_in(*slow) == []


def test_only_a_syn_begins_a_connection():
    frames = [
        (60 * number, segment(CLIENT, ATTACKER, 1000 + number, 443, flags))
        for number in range(30)
        for flags in (ACK, FIN)
    ]
    assert found_in(frames) == []


# What it cannot see. The README says so.


def test_limit_a_completely_random_sleep():
    chance = random.Random(1)  # noqa: S311
    assert found_in(calls([chance.uniform(1, 60) for _ in range(100)])) == []


def test_limit_a_new_port_or_server_for_each_call():
    ports = [connect(CLIENT, ATTACKER, 1000 + i, at=60 * i, sport=i + 1) for i in range(50)]
    servers = [connect(CLIENT, f"203.0.113.{i}", 443, at=60 * i, sport=i + 1) for i in range(50)]
    assert found_in(*ports) == []
    assert found_in(*servers) == []


def test_limit_one_connection_that_never_ends():
    frames = [
        (60 * number, segment(CLIENT, ATTACKER, 5000, 443, ACK, b"any orders?", seq=number))
        for number in range(100)
    ]
    assert found_in(talk(CLIENT, NEIGHBOUR, 443), frames) == []


def test_limit_udp():
    packet = ethernet(ipv4(CLIENT, ATTACKER, UDP, udp(5000, 443, b"any orders?")))
    assert found_in([(60 * number, packet) for number in range(100)]) == []


def test_the_slowest_beacon_that_can_be_seen():
    assert longest_interval(timedelta(hours=1)) == 180
    assert longest_interval(timedelta(0)) == 0
    # This must be the truth, and not only a nice number.
    assert found_in(calls([180] * 20))
    assert not found_in(calls([190] * 19))
