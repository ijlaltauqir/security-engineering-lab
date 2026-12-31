"""honeytrap and netsentry. honeypot.jsonl is the log of a real run, with other addresses."""

import io
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest
from samples import NOON

from minisiem.reader import Summary, read_events, understand
from minisiem.schema import SchemaError
from minisiem.tools import ABOUT_ITSELF, ALERTS, NOT_COPIED, VISITS

PROJECTS = Path(__file__).parent.parent.parent
LOG = Path(__file__).parent / "honeypot.jsonl"
LINES = [json.loads(line) for line in LOG.read_text().splitlines()]


def read(raw, tool="honeytrap"):
    return understand(json.dumps(raw).encode(), tool, NOON)


def refused(raw, tool="honeytrap"):
    with pytest.raises(SchemaError) as error:
        read(raw, tool)
    message = str(error.value)
    assert message.isprintable() and message.isascii()
    return message


def first(name, **changes):
    """The first line of this kind, with some changes."""
    return next(line for line in LINES if line["event"] == name) | changes


# --- honeytrap


def test_a_real_log():
    summary = Summary()
    with open(LOG, "rb") as file:
        events = list(read_events(file, summary, lambda: NOON.replace(year=2027), "honeytrap"))
    assert summary.bad == 0
    assert len(events) == sum(line["event"] not in NOT_COPIED for line in LINES)
    # Every kind of line that honeytrap has is in this file.
    assert {line["event"] for line in LINES} == {*NOT_COPIED, *VISITS, *ABOUT_ITSELF} - {"error"}
    assert {event["event.module"] for event in events} == {"honeytrap"}
    for event in events:
        is_visit = event["event.action"] in VISITS
        assert event["event.kind"] == ("event" if is_visit else "state")
        assert ("source.ip" in event) == is_visit


def test_no_password_leaves_the_honeypot():
    passwords = {line["password"] for line in LINES if line.get("password")}
    baits = {line["bait"] for line in LINES if line.get("bait")}
    assert passwords == {"letmein", "admin", "123456", "hunter2"} and baits
    # "admin" is a user name here too.
    secrets = (passwords | baits) - {"admin"}
    copied = json.dumps([event for line in LINES for event in read(line)])
    assert not [secret for secret in secrets if secret in copied]


def test_a_password_in_the_address():
    asked = {"target": "/login?user=x&password=hunter2", "password": "hunter2"}
    [event] = read(first("request", **asked))
    assert event["url.path"] == "/login"
    assert event["url.original"].startswith("/login?(not copied, ")
    # Also an empty one. The rest of the address could have the real one under another name.
    [event] = read(first("request", target="/login?password=&pw=hunter2", password=""))
    assert "hunter2" not in json.dumps(event)
    # Without one, the address is interesting.
    [event] = read(first("request", target="/?file=../../etc/passwd"))
    assert (event["url.original"], event["url.path"]) == ("/?file=../../etc/passwd", "/")


def test_a_request():
    [event] = read(first("request", username="shop"))
    assert event["event.category"] == ["web"]
    assert (event["http.request.method"], event["url.path"]) == ("GET", "/.env")
    assert (event["http.response.status_code"], event["labels.wants"]) == (200, "env")
    assert (event["user.name"], event["source.ip"]) == ("shop", "203.0.113.50")


def test_a_request_that_was_no_http():
    nothing = dict.fromkeys(("method", "target", "agent", "username", "password", "bait", "status"))
    [event] = read(first("request", kind="malformed", **nothing))
    assert event["labels.wants"] == "malformed"
    assert not {"url.original", "url.path", "http.request.method"} & set(event)


def test_a_target_that_is_no_path():
    [event] = read(first("request", target="example.com:443", method="CONNECT"))
    assert event["url.original"] == "example.com:443"
    assert "url.path" not in event


@pytest.mark.parametrize(("accepted", "outcome"), [(True, "success"), (False, "failure")])
def test_a_login(accepted, outcome):
    [event] = read(first("login", accepted=accepted, key="SHA256:abc"))
    assert event["event.category"] == ["authentication"]
    assert (event["event.outcome"], event["user.name"]) == (outcome, "root")
    assert event["labels.key"] == "SHA256:abc"


def test_a_command_was_not_executed():
    [event] = read(first("command"))
    assert event["process.command_line"].startswith("uname -a; cd /tmp && wget ")
    # A rule for processes must not say that it runs on this computer.
    assert event["event.category"] == ["intrusion_detection"]


def test_a_connection():
    [event] = read(first("connect", trap="ssh", port=2222))
    assert (event["source.port"], event["destination.port"]) == (
        first("connect")["source_port"],
        2222,
    )
    assert (event["labels.trap"], event["labels.connection"]) == ("ssh", first("connect")["id"])


@pytest.mark.parametrize(
    ("port", "stored"), [(0, 0), (65535, 65535), (65536, None), (2**32 - 1, None), (-1, None)]
)
def test_a_client_cannot_hide_with_a_port_that_does_not_exist(port, stored):
    # In SSH, this number has 32 bits. This is in the real log too.
    [event] = read(first("forward", port=port, host="mail.example.com"))
    assert event.get("destination.port") == stored
    assert (event["labels.port"], event["destination.domain"]) == (str(port), "mail.example.com")
    assert 2**32 - 1 in {line.get("port") for line in LINES}


def test_the_honeypot_about_itself():
    [event] = read(first("status", refused_rate=812))
    assert event["event.kind"] == "state"
    assert (event["labels.accepted"], event["labels.refused_rate"]) == ("10", "812")
    [event] = read(first("stopped"))
    assert event["labels.reason"] == "signal"


def test_a_bug_in_a_trap():
    place = {"type": "UnicodeError", "function": "_login", "line": 12}
    [event] = read(first("connect", event="error", **place))
    assert event["labels.reason"] == "UnicodeError in _login"
    assert (event["event.kind"], event["source.ip"]) == ("state", "203.0.113.50")


@pytest.mark.parametrize(
    "hostile", ["<script>", "\x1b[2J", "a\x00b", "\ud800", "x" * 40_000, "'; --"]
)
def test_no_text_of_a_client_is_a_reason_to_refuse(hostile):
    texts = {
        "request": ("method", "target", "agent", "username", "password"),
        "login": ("username", "password", "agent", "key"),
        "command": ("command",),
        "forward": ("host",),
    }
    for name, fields in texts.items():
        assert len(read(first(name, **dict.fromkeys(fields, hostile)))) == 1


@pytest.mark.parametrize("name", [*VISITS, "status"])
def test_a_line_without_one_of_its_parts(name):
    """If honeytrap changes a name, minisiem must complain, and not store half of an event."""
    line = first(name)
    [whole] = read(line)
    # Not in the event. The passwords are not copied on purpose.
    unused = {"address", "password", "bait"}
    for part in set(line) - unused:
        rest = {key: value for key, value in line.items() if key != part}
        if name == "status" and part not in ("time", "event"):
            [event] = read(rest)
            assert set(whole) - set(event) == {f"labels.{part}"}
        else:
            assert part in refused(rest)


@pytest.mark.parametrize(
    ("line", "why"),
    [
        ([], "not a JSON object"),
        ("connect", "not a JSON object"),
        ({}, "event: missing, or not a text"),
        ({"event": None}, "event: missing, or not a text"),
        ({"event": ["connect"]}, "event: missing, or not a text"),
        ({"event": "forged", "time": "x"}, "unknown event 'forged'"),
        ({"event": "\x1b[2J", "time": "x"}, "unknown event '\\x1b[2J'"),
        (first("connect", source="nobody"), "source.ip: not an IP address"),
        (first("connect", source_port=70_000), "source.port: not a whole number"),
        (first("connect", source_port=True), "source_port: missing, or not a whole number"),
        (first("connect", time="yesterday"), "@timestamp: not a time"),
        # For Python, the text "false" is true.
        (first("login", accepted="false"), "accepted: missing, or not true or false"),
        (first("stopped", reason=["signal"]), "labels.reason: not a text"),
    ],
)
def test_an_intruder_writes_into_the_log(line, why):
    assert why in refused(line)


def test_what_is_not_copied():
    for name in NOT_COPIED:
        assert read(first(name)) == []


# --- netsentry


@pytest.fixture(scope="module")
def captures(tmp_path_factory):
    """The captures from the tests of netsentry. They are built in code, and never sent."""
    folder = tmp_path_factory.mktemp("captures")
    builder = PROJECTS / "06-netsentry" / "tests" / "captures.py"
    subprocess.run([sys.executable, builder], cwd=folder, check=True, capture_output=True)  # noqa: S603
    return folder


def report(capture):
    """Run the real netsentry. If its report ever changes, the tests here notice it."""
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "netsentry", "detect", "--format", "json", capture],
        env={**os.environ, "PYTHONPATH": str(PROJECTS / "06-netsentry" / "src")},
        capture_output=True,
    )
    assert done.returncode in (0, 1, 3), done.stderr
    return done.stdout


def store(data):
    summary = Summary()
    return list(read_events(io.BytesIO(data), summary, lambda: NOON, "netsentry")), summary


def test_a_real_report(captures):
    data = report(captures / "incident.pcapng")
    events, summary = store(data)
    assert summary.bad == 0
    assert {event["event.module"] for event in events} == {"netsentry"}
    assert {event["file.name"] for event in events} == {str(captures / "incident.pcapng")}
    capture, *alerts = events
    assert (capture["event.action"], capture["event.outcome"]) == ("capture_read", "success")
    assert capture["event.kind"] == "state"
    # All kinds of alerts that netsentry has.
    assert (
        {event["event.action"] for event in alerts} == set(ALERTS) == set(json.loads(data)["found"])
    )
    found = {event["event.action"]: event for event in reversed(alerts)}

    scan = found["port_scan"]
    assert (scan["source.ip"], scan["threat.technique.id"]) == ("203.0.113.7", ["T1046"])
    assert scan["message"] == "ports of 198.51.100.20: 25, computers with port 20: 1, open: 2"
    assert scan["@timestamp"] == "2026-01-01T00:01:07.000000Z"
    spoofing = found["arp_spoofing"]
    assert spoofing["source.mac"] == "02-00-00-00-00-66"
    assert spoofing["message"] == "says that it is 192.0.2.1, 192.0.2.10, and gets their traffic"
    tunnel = found["dns_tunnel"]
    assert (tunnel["source.ip"], tunnel["dns.question.name"]) == ("192.0.2.10", "example.com")
    assert tunnel["message"] == "4,925 bytes in 46 messages, hidden in names"
    beacon = found["beacon"]
    assert (beacon["destination.ip"], beacon["destination.port"]) == ("203.0.113.7", 443)
    assert beacon["message"] == "30 connections, one every 55.5 seconds"
    password = found["cleartext_password"]
    assert password["destination.ip"] == "192.0.2.1"
    assert password["message"] == "logins without encryption: 2"
    for event in alerts:
        assert event["event.kind"] == "alert"
        assert json.loads(event["event.original"]) in json.loads(data)["alerts"]


def test_a_capture_that_could_not_be_read(captures):
    [event], _ = store(report(captures / "hostile.pcapng"))
    # Without this event, "no alert" would look like good news.
    assert event["event.outcome"] == "failure"
    assert event["labels.problem"] == "a block claims to have 0 bytes"


def test_a_capture_without_attacks(captures):
    [event], _ = store(report(captures / "demo.pcapng"))
    assert event["event.outcome"] == "success"
    assert "labels.problem" not in event


def about(*alerts, **changes):
    base = {"capture": "a.pcap", "created": "2026-12-30T08:00:00+00:00", "complete": True}
    return base | {"problems": [], "stopped": None, "alerts": list(alerts)} | changes


def tunnel(**changes):
    times = dict.fromkeys(("first", "last"), "2026-12-30T07:00:00+00:00")
    base = {"alert": "dns_tunnel", "technique": "T1071.004", "domain": "example.com"}
    return base | times | {"sources": ["192.0.2.10"], "messages": 46, "bytes": 4925} | changes


def test_one_event_for_each_address():
    # A correlation counts for each address, and cannot look into a list.
    _, *events = read(about(tunnel(sources=["192.0.2.10", "2001:db8::7"])), "netsentry")
    assert [event["source.ip"] for event in events] == ["192.0.2.10", "2001:db8::7"]


def test_a_tunnel_that_is_not_dns():
    _, event = read(about(tunnel(domain=None)), "netsentry")
    assert "dns.question.name" not in event
    assert event["message"].endswith("and they are not DNS")


def test_a_scan_from_a_whole_network():
    most = {
        "most_ports": {"host": "2001:db8::1", "ports": 25},
        "most_hosts": {"port": 22, "hosts": 1},
    }
    scan = tunnel(alert="port_scan", source="2001:db8:bad::/64", open_total=0, **most)
    _, event = read(about(scan), "netsentry")
    assert event["labels.source_network"] == "2001:db8:bad::/64"
    assert "source.ip" not in event


def test_a_spoofer_who_gets_nothing():
    lie = {"address": "192.0.2.1"}
    alert = tunnel(alert="arp_spoofing", suspect="02:00:00:00:00:66", addresses=[lie])
    _, event = read(about(alert | {"gets_traffic": False}), "netsentry")
    assert event["message"] == "says that it is 192.0.2.1, and does not get their traffic"


def test_the_first_reason_is_shown():
    problems = [{"packet": 3, "reason": "cut off"}, {"packet": 4, "reason": "other"}]
    [event] = read(about(complete=False, problems=problems), "netsentry")
    assert (event["event.outcome"], event["labels.problem"]) == ("failure", "cut off")


@pytest.mark.parametrize(
    ("data", "why"),
    [
        ([], "not a JSON object"),
        (tunnel(), "Use 'netsentry detect --format json'"),
        ({}, "capture: missing, or not a text"),
        (about(complete="yes"), "complete: missing, or not true or false"),
        (about(complete=None), "complete: missing, or not true or false"),
        (about(problems=None), "problems: missing, or not a list"),
        (about(problems=["x"]), "not an object"),
        (about("x"), "not an object"),
        (about(tunnel(alert="new")), "unknown alert 'new'"),
        (about(tunnel(sources=[])), "an alert without any address"),
        (about(tunnel(sources=["x"])), "source.ip: not an IP address"),
        (about(tunnel(bytes="many")), "bytes: missing, or not a whole number"),
        ({key: value for key, value in about().items() if key != "stopped"}, "stopped: missing"),
        ({key: value for key, value in about().items() if key != "alerts"}, "alerts: missing"),
    ],
)
def test_a_report_with_a_mistake(data, why):
    assert why in refused(data, "netsentry")


def test_one_bad_alert_refuses_the_whole_report():
    # Half of a report would look like a whole one.
    data = json.dumps(about(tunnel(), tunnel(alert="new"))).encode()
    events, summary = store(data)
    assert (events, summary.bad) == ([], 1)


def test_a_report_that_is_too_long(monkeypatch):
    monkeypatch.setattr("minisiem.reader.LONGEST_LINE", 1000)
    events, summary = store(json.dumps(about(*[tunnel()] * 10)).encode())
    assert (events, summary.problems) == ([], [(1, "a line with more than 1,000 bytes")])


@pytest.mark.parametrize("data", [b"", b"\n", b'{"capture": "a.pcap", '])
def test_an_empty_report(data):
    # netsentry has crashed, for example.
    events, summary = store(data)
    assert (events, summary.problems) == ([], [(1, "not valid JSON")])


# --- both


@pytest.mark.parametrize("tool", ["honeytrap", "netsentry"])
def test_random_damage(tool):
    """Each line gives events or a reason. Nothing else, or one line could stop the program."""
    chance = random.Random(6)  # noqa: S311  not for a secret
    good = LINES if tool == "honeytrap" else [about(tunnel(), complete=False)]
    values = [None, True, -1, 2**70, 1.5, "", "x", "\ud800", [], [[]], {}, {"a": {}}, "192.0.2.1"]
    for _ in range(20_000):
        line = json.loads(json.dumps(chance.choice(good)))
        part = line["alerts"][0] if tool == "netsentry" and chance.random() < 0.7 else line
        for _ in range(chance.randint(1, 3)):
            part[chance.choice(list(part))] = chance.choice(values)
        try:
            json.dumps(read(line, tool))
        except SchemaError as error:
            assert str(error).isprintable()


def test_the_real_honeypot(tmp_path):
    """Start the HTTP trap, visit it, and read its log. If a name changes there, this fails."""
    code = """
import asyncio, sys
from ipaddress import ip_address
from pathlib import Path
from honeytrap.connection import Limits
from honeytrap.eventlog import EventLog
from honeytrap.httptrap import http
from honeytrap.server import Honeypot, listen

async def main():
    door = listen(ip_address("127.0.0.1"), 0, http)
    stop = asyncio.Event()
    pot = Honeypot(EventLog(Path(sys.argv[1]), 10**6), Limits(), status_seconds=0.05)
    task = asyncio.create_task(pot.run([door], stop))
    reader, writer = await asyncio.open_connection("127.0.0.1", door.port)
    writer.write(b"GET /login?user=x&password=hunter2 HTTP/1.1\\r\\nHost: a\\r\\n\\r\\n")
    await reader.read()
    writer.close()
    await asyncio.sleep(0.3)
    stop.set()
    await task

asyncio.run(main())
"""
    log = tmp_path / "log.jsonl"
    path = {**os.environ, "PYTHONPATH": str(PROJECTS / "07-honeytrap" / "src")}
    subprocess.run([sys.executable, "-c", code, log], env=path, check=True, timeout=30)  # noqa: S603
    summary = Summary()
    with open(log, "rb") as file:
        events = list(read_events(file, summary, lambda: NOON.replace(year=2030), "honeytrap"))
    assert summary.problems == []
    actions = {event["event.action"] for event in events}
    assert actions == {"started", "connect", "request", "status", "stopped"}
    assert "hunter2" in log.read_text() and "hunter2" not in json.dumps(events)
