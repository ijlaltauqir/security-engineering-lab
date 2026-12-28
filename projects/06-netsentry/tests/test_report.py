"""A report is read later, by somebody who never saw the capture. Does it tell him everything?"""

import io
import json
from datetime import UTC, datetime

import captures
import pytest

from netsentry.detect import detect
from netsentry.report import KINDS, as_json, as_lines, headline, notes

DAMAGED = captures.pcap(captures.passwords())[:-300]


def report_of(data, name="my.pcap"):
    return detect(io.BytesIO(data), name)


def as_dict(data, name="my.pcap"):
    return json.loads(as_json(report_of(data, name)))


def test_the_json_report_has_everything():
    data = captures.pcapng(captures.spoofing())
    before = datetime.now(UTC).replace(microsecond=0)
    report = as_dict(data)
    [alert] = report.pop("alerts")
    assert alert["suspect"] == "02:00:00:00:00:66"
    assert before <= datetime.fromisoformat(report.pop("created")) <= datetime.now(UTC)
    assert report == {
        "capture": "my.pcap",
        "netsentry": "0.1.0",
        "complete": True,
        "problems": [],
        "stopped": None,
        # The first packet of all is an ARP message, and no flow begins there.
        "first": "2026-01-01T00:00:00+00:00",
        "last": "2026-01-01T00:00:48.501000+00:00",
        "packets": {
            "all": 142,
            "in_flows": 108,
            "arp": 34,
            "not_ip": 0,
            "later_fragments": 0,
            "bad": 0,
        },
        "flows": 12,
        "notes": [
            "no DNS in this capture, so nobody can see tunnels",
            "this capture is too short to see beacons",
        ],
        "found": {
            "port_scan": 0,
            "arp_spoofing": 1,
            "dns_tunnel": 0,
            "beacon": 0,
            "cleartext_password": 0,
        },
    }


def test_both_kinds_of_json_have_the_same_alerts():
    report = report_of(captures.pcap(captures.incident()))
    alerts = [json.loads(line) for line in as_lines(report).splitlines()]
    assert len(alerts) == 9
    assert json.loads(as_json(report))["alerts"] == alerts
    assert {alert["alert"] for alert in alerts} == set(KINDS)


def test_a_json_report_that_is_cut_is_not_valid():
    # The lines have this problem: if the disk is full, the rest looks like a smaller report.
    text = as_json(report_of(captures.pcap(captures.scans())))
    for end in range(0, len(text) - 1, 7):
        with pytest.raises(json.JSONDecodeError):
            json.loads(text[:end])


def test_what_could_not_be_read_is_in_the_report():
    report = as_dict(captures.hostile())
    assert report["complete"] is False
    assert report["problems"][0] == {
        "packet": 1,
        "reason": "the TCP header is cut, so ports or flags are hidden",
    }
    assert report["stopped"] == "a block claims to have 0 bytes"
    assert (report["packets"]["later_fragments"], report["packets"]["bad"]) == (1, 4)


def test_a_file_that_is_no_capture_has_no_time():
    report = as_dict(b"text")
    assert (report["complete"], report["first"], report["last"]) == (False, None, None)
    assert report["alerts"] == []


@pytest.mark.parametrize(
    ("data", "text"),
    [
        (captures.pcap(captures.demo()), "No alert"),
        (captures.pcap(captures.scans()), "Alerts: 3"),
        (
            captures.hostile(),
            "INCOMPLETE: a part of the capture could not be read. An attack may be missing",
        ),
        (DAMAGED, "INCOMPLETE: a part of the capture could not be read. Alerts: 3, maybe more"),
        (b"", "INCOMPLETE: a part of the capture could not be read. An attack may be missing"),
    ],
)
def test_the_first_line_never_says_that_a_damaged_capture_is_fine(data, text):
    assert headline(report_of(data)) == text


def test_the_time_of_a_capture_with_a_clock_that_was_set_back():
    first, *others, last = captures.demo()
    report = as_dict(captures.pcap([(500, first[1]), *others, (400, last[1])]))
    assert report["first"] == "2026-01-01T00:00:00.012000+00:00"
    assert report["last"] == "2026-01-01T00:08:20+00:00"


def test_the_notes_count_the_time_of_all_packets():
    # With only the flows, this capture would have 0 seconds.
    question = captures.arp(captures.CLIENT_MAC, captures.CLIENT, captures.ROUTER, question=True)
    frames = [*captures.demo()[:1], (3600, question)]
    assert "this capture is long enough for beacons that call every 5 to 180 seconds" in notes(
        report_of(captures.pcap(frames))
    )


@pytest.mark.parametrize("name", ["a\nb", '"', "\x1b[2J", "<script>", "\udcff", "\u202e"])
def test_the_name_of_the_file_cannot_break_the_json(name):
    text = as_json(report_of(captures.pcap(captures.demo()), name))
    assert text.isascii()
    assert text.replace("\n", "").isprintable()
    assert json.loads(text)["capture"] == name
