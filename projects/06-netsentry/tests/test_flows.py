from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest
from captures import ACK, ATTACKER, CLIENT, FIN, RST, SERVER, SYN

from netsentry.flows import IDLE, Question, collect_flows
from netsentry.packets import Packet
from netsentry.reader import Summary

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def packet(source, destination, *, flags=0, at=0.0, protocol="tcp", size=40, **more):
    (address1, port1), (address2, port2) = source, destination
    time = NOW + timedelta(seconds=at)
    ends = ip_address(address1), port1, ip_address(address2), port2
    return Packet(time, protocol, *ends, size, flags, **more)


def collect(*packets):
    return collect_flows(packets, Summary())


HERE, THERE = (CLIENT, 50000), (SERVER, 443)


def ends(flow):
    return (
        (str(flow.source), flow.source_port),
        (str(flow.destination), flow.destination_port),
    )


def test_question_and_answer_are_one_flow():
    (flow,) = collect(
        packet(HERE, THERE, flags=SYN, at=0),
        packet(THERE, HERE, flags=SYN | ACK, at=0.1, size=44),
        packet(HERE, THERE, flags=ACK, at=0.2),
        packet(HERE, THERE, flags=FIN | ACK, at=2, size=100),
    )
    assert ends(flow) == (HERE, THERE)
    assert (flow.start, flow.end) == (NOW, NOW + timedelta(seconds=2))
    assert (flow.sent.packets, flow.sent.bytes, flow.sent.flags) == (3, 180, SYN | ACK | FIN)
    assert (flow.received.packets, flow.received.bytes) == (1, 44)
    assert flow.received.flags == SYN | ACK


@pytest.mark.parametrize(
    "other",
    [
        packet((CLIENT, 50001), THERE),
        packet(HERE, (SERVER, 80)),
        packet((ATTACKER, 50000), THERE),
        packet(HERE, (ATTACKER, 443)),
        packet(HERE, THERE, protocol="udp"),
        packet((CLIENT, 443), (SERVER, 50000)),  # the ports are the other way round
    ],
)
def test_one_difference_makes_another_flow(other):
    assert len(collect(packet(HERE, THERE), other)) == 2


def test_flows_keep_the_order_of_the_file():
    ports = [5, 1, 9, 3]
    flows = collect(*(packet(HERE, (SERVER, port)) for port in ports * 2))
    assert [flow.destination_port for flow in flows] == ports
    assert {flow.sent.packets for flow in flows} == {2}


def test_an_answer_does_not_make_the_server_the_source():
    # The capture began after the question. The victim of a scan must not look like the attacker.
    answer = packet(THERE, HERE, flags=SYN | ACK, is_answer=True)
    (flow,) = collect(answer, packet(HERE, THERE, flags=ACK, at=1))
    assert ends(flow) == (HERE, THERE)
    assert (flow.sent.packets, flow.received.packets) == (1, 1)
    assert flow.received.flags == SYN | ACK


def test_without_a_sure_answer_the_first_sender_is_the_source():
    (flow,) = collect(packet(THERE, HERE), packet(HERE, THERE, is_answer=True, at=1))
    assert ends(flow) == (THERE, HERE)


def test_a_long_pause_begins_a_new_flow():
    minutes = IDLE.total_seconds()
    flows = collect(
        packet(HERE, THERE, at=0),
        packet(HERE, THERE, at=minutes),  # exactly the limit is still the same flow
        packet(THERE, HERE, at=2 * minutes + 1),  # now the other side begins
        packet(HERE, THERE, at=2 * minutes + 2),
    )
    assert [flow.sent.packets for flow in flows] == [2, 1]
    assert ends(flows[1]) == (THERE, HERE)
    assert flows[1].received.packets == 1


def test_packets_in_the_wrong_order():
    # A network card with several queues can save the answer before the question.
    (flow,) = collect(
        packet(THERE, HERE, flags=SYN | ACK, at=0.2, is_answer=True),
        packet(HERE, THERE, flags=SYN, at=0.1),
        packet(HERE, THERE, flags=ACK, at=0.15),
    )
    assert ends(flow) == (HERE, THERE)
    assert (flow.end - flow.start).total_seconds() == 0.1


def test_a_clock_that_is_set_back():
    flows = collect(packet(HERE, THERE, at=0), packet(HERE, THERE, at=-3600))
    assert len(flows) == 2
    assert all(flow.start == flow.end for flow in flows)


def test_a_packet_to_itself():
    # The LAND attack: source and destination are the same.
    (flow,) = collect(packet(HERE, HERE, flags=SYN))
    assert (flow.sent.packets, flow.received.packets) == (1, 0)


def test_protocols_without_ports():
    here, there = (CLIENT, None), (SERVER, None)
    (flow,) = collect(
        packet(here, there, protocol="icmp"), packet(there, here, protocol="icmp", at=1)
    )
    assert (flow.sent.packets, flow.received.packets) == (1, 1)


def test_what_each_side_wanted_is_kept():
    (flow,) = collect(
        packet(HERE, THERE, flags=ACK, data=5, at=0),
        packet(HERE, THERE, flags=SYN, data=7, at=1, is_question=True),
        packet(HERE, THERE, flags=FIN, at=2, is_question=True),
        packet(THERE, HERE, flags=RST | ACK, at=3),
    )
    # The first question and its own time, not the start of the flow.
    assert flow.sent.question == Question(NOW + timedelta(seconds=1), SYN)
    assert (flow.sent.data, flow.received.data) == (12, 0)
    assert flow.received.question is None
    # This reset can be the end of an old connection.
    assert (flow.received.accepted, flow.received.refused) == (False, False)


@pytest.mark.parametrize(
    ("flags", "accepted", "refused"), [(SYN | ACK, True, False), (RST | ACK, False, True)]
)
def test_an_answer_says_yes_or_no(flags, accepted, refused):
    (flow,) = collect(packet(THERE, HERE, flags=flags, is_answer=True))
    assert (flow.received.accepted, flow.received.refused) == (accepted, refused)
    assert (flow.sent.accepted, flow.sent.refused) == (False, False)


def test_too_many_flows_stop_the_program_and_not_the_computer():
    summary = Summary()
    packets = [packet(HERE, (SERVER, port)) for port in (1, 2, 1, 3, 1)]
    flows = collect_flows(iter(packets), summary, max_flows=2)
    assert [flow.sent.packets for flow in flows] == [2, 1]
    assert summary.in_flows == 3
    assert summary.stopped == "there are more than 2 flows"
    assert not summary.complete


def test_exactly_the_allowed_number_of_flows():
    summary = Summary()
    collect_flows([packet(HERE, (SERVER, port)) for port in (1, 2, 1)], summary, max_flows=2)
    assert summary.complete
