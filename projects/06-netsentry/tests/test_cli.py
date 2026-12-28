import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import captures
import pytest

from netsentry import cli

README = Path(__file__).parents[1] / "README.md"


@pytest.fixture(autouse=True)
def files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("demo.pcapng").write_bytes(captures.pcapng(captures.demo()))
    Path("scans.pcapng").write_bytes(captures.pcapng(captures.scans()))
    Path("spoofing.pcapng").write_bytes(captures.pcapng(captures.spoofing()))
    Path("tunnel.pcapng").write_bytes(captures.pcapng(captures.tunnel()))
    Path("beacon.pcapng").write_bytes(captures.pcapng(captures.beacon()))
    Path("passwords.pcapng").write_bytes(captures.pcapng(captures.passwords()))
    Path("incident.pcapng").write_bytes(captures.pcapng(captures.incident()))
    Path("hostile.pcapng").write_bytes(captures.hostile())


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin=b"", command="flows"):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main([command, *arguments])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def summary_of(err):
    """How many scans, liars, tunnels, beacons and services with a cleartext password."""
    kinds = "port scans", "ARP spoofing", "DNS tunnels", "beacons", "cleartext passwords"
    pattern = "netsentry: " + ", ".join(rf"{kind} ([\d,]+)" for kind in kinds)
    return list(map(int, re.fullmatch(pattern, err.splitlines()[0]).groups()))


def test_flows_are_json_lines_and_the_summary_is_separate(run):
    code, out, err = run("demo.pcapng")
    assert code == cli.EXIT_OK
    flows = [json.loads(line) for line in out.splitlines()]
    assert [flow["protocol"] for flow in flows] == ["udp", "tcp", "tcp"]
    assert flows[2] == {
        "protocol": "tcp",
        "source": "192.0.2.10",
        "source_port": 50003,
        "destination": "198.51.100.20",
        "destination_port": 8443,
        "start": "2026-01-01T00:00:00.200000+00:00",
        "seconds": 0.03,
        "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]},
        "received": {"packets": 1, "bytes": 40, "flags": ["RST", "ACK"]},
    }
    assert err == (
        "netsentry: packets 12, in 3 flows 12, ARP 0, not IP 0, later fragments 0, bad 0\n"
    )


def test_only_tcp_has_flags(run):
    # An empty list must mean "TCP without any flag", which is an attack (NULL scan).
    null = captures.ipv4(captures.ATTACKER, captures.SERVER, 6, captures.tcp(1, 2, 0))
    ping = captures.ipv4(captures.CLIENT, captures.SERVER, 1, b"\x08\0\0\0")
    frames = [(0, captures.ethernet(null)), (0, captures.ethernet(ping))]
    _, out, _ = run("-", stdin=captures.pcap(frames))
    first, second = (json.loads(line) for line in out.splitlines())
    assert first["sent"] == {"packets": 1, "bytes": 40, "flags": []}
    assert second["sent"] == {"packets": 1, "bytes": 24}
    assert (second["source_port"], second["destination_port"]) == (None, None)


@pytest.mark.parametrize(
    ("bit", "name"),
    list(enumerate(["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "AE"])),
)
def test_the_name_of_every_flag(run, bit, name):
    data = captures.ipv4(captures.CLIENT, captures.SERVER, 6, captures.tcp(1, 2, 1 << bit))
    _, out, _ = run("-", stdin=captures.pcap([(0, captures.ethernet(data))]))
    assert json.loads(out)["sent"]["flags"] == [name]


def test_the_documented_exit_codes():
    # Scripts depend on these numbers.
    codes = cli.EXIT_OK, cli.EXIT_ATTACK, cli.EXIT_USAGE, cli.EXIT_INCOMPLETE
    assert codes == (0, 1, 2, 3)


def test_detect_prints_one_line_for_each_scan(run):
    code, out, err = run("scans.pcapng", command="detect")
    assert code == cli.EXIT_ATTACK
    scans = [json.loads(line) for line in out.splitlines()]
    assert scans[1] == {
        "alert": "port_scan",
        "technique": "T1046",
        "rules": ["horizontal"],
        "source": "192.0.2.66",
        "source_addresses": 1,
        "first": "2026-01-01T00:00:20.100000+00:00",
        "last": "2026-01-01T00:00:23+00:00",
        "probes": {"syn": 30},
        "most_ports": {"host": "192.0.2.101", "ports": 1},
        "most_hosts": {"port": 445, "hosts": 30},
        "open": [{"host": "192.0.2.107", "port": 445}],
        "open_total": 1,
    }
    assert [scan["rules"] for scan in scans] == [["vertical"], ["horizontal"], ["strange_flags"]]
    assert summary_of(err) == [3, 0, 0, 0, 0]


def test_flows_does_not_judge(run):
    code, _, err = run("scans.pcapng", command="flows")
    assert code == cli.EXIT_OK
    assert "scans" not in err


def test_detect_without_an_attack(run):
    code, out, err = run("demo.pcapng", command="detect")
    assert (code, out) == (cli.EXIT_OK, "")
    assert summary_of(err) == [0, 0, 0, 0, 0]


def test_detect_prints_one_line_for_each_liar(run):
    code, out, err = run("spoofing.pcapng", command="detect")
    assert code == cli.EXIT_ATTACK
    assert json.loads(out) == {
        "alert": "arp_spoofing",
        "technique": "T1557.002",
        "rules": ["gateway", "two_owners", "unasked"],
        "suspect": "02:00:00:00:00:66",
        "sent_by": ["02:00:00:00:00:66"],
        "first": "2026-01-01T00:00:20.500000+00:00",
        "last": "2026-01-01T00:00:48.501000+00:00",
        "gets_traffic": True,
        "addresses": [
            {
                "address": "192.0.2.1",
                "rules": ["gateway", "two_owners", "unasked"],
                "owners": ["02:00:00:00:00:01"],
                "claims": 15,
                "unasked": 15,
                "told": ["192.0.2.10"],
            },
            {
                "address": "192.0.2.10",
                "rules": ["two_owners", "unasked"],
                "owners": ["02:00:00:00:00:10"],
                "claims": 15,
                "unasked": 13,
                "told": ["192.0.2.1"],
            },
        ],
        "addresses_total": 2,
    }
    assert summary_of(err) == [0, 1, 0, 0, 0]


def test_detect_prints_one_line_for_each_tunnel(run):
    code, out, err = run("tunnel.pcapng", command="detect")
    assert code == cli.EXIT_ATTACK
    alert = json.loads(out)
    example = alert.pop("example")
    assert example.endswith(".t.example.com")
    assert len(example) == 192
    assert alert == {
        "alert": "dns_tunnel",
        "technique": "T1071.004",
        "rules": ["names"],
        "domain": "example.com",
        "sources": ["192.0.2.10"],
        "servers": ["192.0.2.53"],
        "first": "2026-01-01T00:00:10.500000+00:00",
        "last": "2026-01-01T00:00:55.500000+00:00",
        "messages": 46,
        "bytes": 4925,
        "longest_label": 60,
        "entropy": 4.99,
    }
    assert summary_of(err) == [0, 0, 1, 0, 0]


def test_detect_prints_one_line_for_each_beacon(run):
    code, out, err = run("beacon.pcapng", command="detect")
    assert code == cli.EXIT_ATTACK
    assert json.loads(out) == {
        "alert": "beacon",
        "technique": "T1071",
        "rules": ["regular"],
        "source": "192.0.2.10",
        "server": "203.0.113.7",
        "port": 443,
        "first": "2026-01-01T00:00:05+00:00",
        "last": "2026-01-01T00:27:15.140915+00:00",
        "interval": 55.5,
        "connections": 30,
        "answered": 30,
    }
    assert summary_of(err) == [0, 0, 0, 1, 0]


def test_a_beacon_to_a_server_that_does_not_answer_always(run):
    frames = []
    for number in range(30):
        ends = captures.CLIENT, captures.ATTACKER, 443
        frames += captures.connect(*ends, at=60 * number, sport=number, answered=number < 7)
    _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    alert = json.loads(out)
    assert (alert["connections"], alert["answered"]) == (30, 7)


def test_detect_prints_one_line_for_each_service_with_a_password(run):
    code, out, err = run("passwords.pcapng", command="detect")
    assert code == cli.EXIT_ATTACK
    alerts = [json.loads(line) for line in out.splitlines()]
    assert alerts[0] == {
        "alert": "cleartext_password",
        "technique": "T1040",
        "rules": ["basic"],
        "sources": ["192.0.2.10"],
        "server": "192.0.2.1",
        "port": 80,
        "first": "2026-01-01T00:00:00.030000+00:00",
        "last": "2026-01-01T00:00:00.040000+00:00",
        "logins": 2,
        "users": ["ad***"],
    }
    assert [alert["rules"] for alert in alerts] == [["basic"], ["form"], ["ftp"]]
    assert summary_of(err) == [0, 0, 0, 0, 3]


@pytest.mark.parametrize("command", ["flows", "detect"])
def test_no_part_of_a_password_is_ever_printed(run, command):
    data = Path("passwords.pcapng").read_bytes()
    # The second one is damaged, so there are error messages too.
    for capture in (data, data[:-300]):
        _, out, err = run("-", stdin=capture, command=command)
        assert out
        secret = captures.SECRET.decode()
        for size in range(0, len(secret) - 4):
            assert secret[size : size + 4] not in out + err


def test_a_request_that_is_cut_is_not_a_pass(run):
    frames = captures.send(b"GET / HTTP/1.1\r\n", b"Host: example.com\r\n", b"\r\n")
    data = captures.pcap([frame for frame in frames if frame is not frames[4]])
    code, out, err = run("-", stdin=data, command="detect")
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert "  packet 4: a request is cut, so a password can be hidden\n" in err
    assert run("-", stdin=data, command="flows")[0] == cli.EXIT_OK


@pytest.mark.parametrize(
    ("seconds", "message"),
    [
        (0, "this capture is too short to see beacons"),
        (99, "this capture is too short to see beacons"),
        (100, "this capture is long enough for beacons that call every 5 to 5 seconds"),
        (86_400, "this capture is long enough for beacons that call every 5 to 4,320 seconds"),
    ],
)
def test_the_summary_says_which_beacons_can_be_seen(run, seconds, message):
    # "beacons 0" in a recording of one minute proves nothing.
    first, last = captures.demo()[0], captures.demo()[-1]
    data = captures.pcap([first, (first[0] + seconds, last[1])])
    assert f"netsentry: {message}\n" in run("-", stdin=data, command="detect")[2]


def test_something_else_on_the_port_of_dns(run):
    frames = [frame for at in range(12) for frame in captures.say(b"\xff" * 1000, at=at)]
    code, out, err = run("-", stdin=captures.pcap(frames), command="detect")
    # Nobody can read these messages, so there can be more in them than this one alert.
    assert code == cli.EXIT_INCOMPLETE
    assert json.loads(out) == {
        "alert": "dns_tunnel",
        "technique": "T1571",
        "rules": ["not_dns"],
        "domain": None,
        "sources": ["192.0.2.10"],
        "servers": ["192.0.2.53"],
        "first": "2026-01-01T00:00:00+00:00",
        "last": "2026-01-01T00:00:11+00:00",
        "messages": 12,
        "bytes": 12_000,
        "longest_label": None,
        "entropy": None,
        "example": None,
    }
    assert "  packet 1: port 53, but a DNS message without exactly one question\n" in err
    assert "  and 2 more bad packets\n" in err


def test_one_message_that_is_not_dns_is_not_a_pass(run):
    data = captures.pcap(captures.say(b"hello"))
    code, out, err = run("-", stdin=data, command="detect")
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert "  packet 1: port 53, but the DNS header is not complete\n" in err
    assert "more bad packets" not in err
    assert "stopped" not in err
    # flows only shows who talks with whom. For this, nobody has to read the message.
    assert run("-", stdin=data, command="flows")[0] == cli.EXIT_OK


def test_a_name_cannot_write_to_the_terminal(run):
    # The attacker chooses every byte, and this one would delete the screen.
    evil = b"\x1b[2J\n\x7f\x9b<script>"
    names = [(b"%d" % i + evil, evil, b"com") for i in range(300)]
    frames = [frame for name in names for frame in captures.ask(name)]
    code, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    assert code == cli.EXIT_ATTACK
    assert len(out.splitlines()) == 1
    assert out.rstrip("\n").isprintable()
    text = r"\027\0912j\010\127\155\060script\062"  # a domain is always in lower case
    assert json.loads(out)["domain"] == text + ".com"
    assert "<" not in out


def test_a_big_network_gives_a_short_alert(run):
    frames = []
    for number in range(150):
        ends = {"client": "192.0.2.10", "server": f"198.51.100.{number}"}
        frames += captures.ask(f"{number}.{'0123456789abcdef' * 3}.example.com", **ends)
    _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    alert = json.loads(out)
    assert alert["messages"] == 150
    assert alert["servers"] == [f"198.51.100.{number}" for number in range(100)]


def test_all_kinds_of_attack_in_one_capture(run):
    kinds = "scans", "spoofing", "tunnel", "beacon", "passwords"
    data = captures.pcap([frame for kind in kinds for frame in getattr(captures, kind)()])
    code, out, err = run("-", stdin=data, command="detect")
    assert code == cli.EXIT_ATTACK
    alerts = [json.loads(line)["alert"] for line in out.splitlines()]
    assert alerts[:6] == ["port_scan"] * 3 + ["arp_spoofing", "dns_tunnel", "beacon"]
    assert alerts[6:] == ["cleartext_password"] * 3
    assert summary_of(err) == [3, 1, 1, 1, 3]


@pytest.mark.parametrize(
    ("name", "code"), [("demo", 0), ("scans", 1), ("incident", 1), ("hostile", 3)]
)
def test_every_format_has_the_same_exit_code_and_summary(run, name, code):
    lines, *others = (
        run(f"--format={format}", f"{name}.pcapng", command="detect")
        for format in ("lines", "json", "html")
    )
    assert lines == run(f"{name}.pcapng", command="detect")  # it is the default
    alerts = [json.loads(line) for line in lines[1].splitlines()]
    assert json.loads(others[0][1])["alerts"] == alerts
    assert others[1][1].startswith("<!DOCTYPE html>")
    assert others[1][1].count("<article") == len(alerts)
    for other in others:
        # A script reads the code, and a person reads the summary, also if the page is in a file.
        assert (other[0], other[2]) == (code, lines[2])


@pytest.mark.parametrize("name", ["scans.pcapng", "hostile.pcapng", "missing.pcapng"])
def test_a_closed_standard_error_does_not_change_the_result(run, monkeypatch, name):
    # This is 2>&- in a shell. In Python, sys.stderr is None then, and print(file=None) writes to
    # standard output.
    code, out, err = run(name, command="detect")
    assert err
    monkeypatch.setattr("sys.stderr", None)
    assert run(name, command="detect") == (code, out, "")


def test_the_report_names_the_capture(run):
    data = Path("demo.pcapng").read_bytes()
    for name, shown in (("-", "standard input"), ("demo.pcapng", "demo.pcapng")):
        _, out, _ = run("--format=json", name, stdin=data, command="detect")
        assert json.loads(out)["capture"] == shown


def test_flows_does_not_show_arp(run):
    code, out, err = run("spoofing.pcapng")
    assert code == cli.EXIT_OK
    assert {json.loads(line)["protocol"] for line in out.splitlines()} == {"tcp"}
    assert "in 12 flows 108, ARP 34, not IP 0" in err


def test_a_capture_without_arp_or_dns_says_that_it_proves_nothing(run):
    no_arp = "netsentry: no ARP in this capture, so nobody can see spoofing\n"
    no_dns = "netsentry: no DNS in this capture, so nobody can see tunnels\n"
    for name, notes in (
        ("scans", [no_arp, no_dns]),
        ("spoofing", [no_dns]),
        ("tunnel", [no_arp]),
        ("beacon", [no_arp, no_dns]),
    ):
        _, _, err = run(f"{name}.pcapng", command="detect")
        assert [note for note in (no_arp, no_dns) if note in err] == notes


def one_lie(router=captures.ROUTER):
    return captures.pcap([(0, captures.arp(captures.LIAR_MAC, router, captures.CLIENT))])


@pytest.mark.parametrize(
    "mac", ["02:00:00:00:00:01", "02-00-00-00-00-01", "2:0:0:0:0:1", "02:00:00:00:00:01".upper()]
)
def test_the_router_can_be_given(run, mac):
    assert run("-", stdin=one_lie(), command="detect")[0] == cli.EXIT_OK
    option = f"--gateway=192.0.2.1={mac}"
    code, out, _ = run(option, "-", stdin=one_lie(), command="detect")
    assert code == cli.EXIT_ATTACK
    alert = json.loads(out)
    assert (alert["rules"], alert["suspect"]) == (["gateway"], "02:00:00:00:00:66")
    assert alert["addresses"][0]["owners"] == ["02:00:00:00:00:01"]


def test_two_mac_addresses_for_one_router(run):
    # The second one must not replace the first one.
    options = [f"--gateway=192.0.2.1=02:00:00:00:00:{last}" for last in ("66", "01")]
    assert run(*options, "-", stdin=one_lie(), command="detect")[0] == cli.EXIT_OK
    other = "--gateway=192.0.2.2=02:00:00:00:00:02"
    code, out, _ = run(other, *options[1:], "-", stdin=one_lie("192.0.2.2"), command="detect")
    assert code == cli.EXIT_ATTACK
    assert json.loads(out)["addresses"][0]["address"] == "192.0.2.2"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "192.0.2.1",
        "192.0.2.1=",
        "=02:00:00:00:00:01",
        "192.0.2.1=02:00:00:00:00",
        "192.0.2.1=02:00:00:00:00:01:02",
        "192.0.2.1=02:00:00:00:00:0x",
        "192.0.2.1=02:00:00:00:00:001",
        "192.0.2.1=02:00:00:00:00:01 ",
        "02:00:00:00:00:01=192.0.2.1",
        "router=02:00:00:00:00:01",
        "192.0.2.300=02:00:00:00:00:01",
        "2001:db8::1=02:00:00:00:00:01",
    ],
)
def test_a_wrong_gateway_is_a_usage_error(value):
    # If it was ignored, the user would believe that his router is protected.
    with pytest.raises(SystemExit) as error:
        cli.main(["detect", f"--gateway={value}", "spoofing.pcapng"])
    assert error.value.code == cli.EXIT_USAGE


def test_a_liar_with_a_whole_network_gives_a_short_alert(run):
    owner, liar = captures.ROUTER_MAC, captures.LIAR_MAC
    frames = []
    for number in range(250):
        address = f"198.51.100.{number}"
        frames.append((0, captures.arp(owner, address, address, question=True)))
        frames.append((1, captures.arp(liar, address, captures.CLIENT)))
    _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    alert = json.loads(out)
    assert alert["addresses_total"] == 250
    assert [lie["address"] for lie in alert["addresses"]] == [
        f"198.51.100.{number}" for number in range(100)
    ]


def test_an_attack_in_a_damaged_capture_is_shown_but_the_result_is_incomplete(run):
    # Code 1 would say "this is all". Maybe the worst part is in the packets that were refused.
    bad = [(99, captures.ethernet(captures.ipv4(captures.CLIENT, captures.SERVER, 6, b"")))]
    data = captures.pcapng(captures.scans() + bad)
    code, out, err = run("-", stdin=data, command="detect")
    assert code == cli.EXIT_INCOMPLETE
    assert len(out.splitlines()) == 3
    assert "the result is incomplete" in err


def test_no_attack_in_a_damaged_capture_is_not_a_pass(run):
    code, out, _ = run("hostile.pcapng", command="detect")
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")


def test_a_network_is_only_named_if_there_were_several_addresses(run):
    for addresses, source in ((1, "2001:db8:bad::1"), (2, "2001:db8:bad::/64")):
        frames = []
        for port in range(20):
            address = f"2001:db8:bad::{port % addresses + 1}"
            frames += captures.probe(address, captures.CLIENT6, port, at=port)
        _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
        scan = json.loads(out)
        assert (scan["source"], scan["source_addresses"]) == (source, addresses)


def test_a_host_that_says_open_for_every_port_gives_a_short_alert(run):
    frames = []
    for port in range(1, 5001):
        frames += captures.probe(captures.ATTACKER, captures.SERVER, port, answer="open")
    _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    scan = json.loads(out)
    assert scan["open_total"] == 5000
    assert [target["port"] for target in scan["open"]] == list(range(1, 101))


def test_the_most_scanned_host_and_port(run):
    frames = []
    for host, ports in (("192.0.2.1", 3), ("192.0.2.2", 20), ("192.0.2.3", 5)):
        for port in range(1, ports + 1):
            frames += captures.probe(captures.ATTACKER, host, 10 + port // 5, sport=port)
            frames += captures.probe(captures.ATTACKER, host, 100 + port)
    _, out, _ = run("-", stdin=captures.pcap(frames), command="detect")
    scan = json.loads(out)
    assert scan["most_ports"] == {"host": "192.0.2.2", "ports": 25}
    assert scan["most_hosts"] == {"port": 10, "hosts": 3}


def test_standard_input(run):
    code, out, _ = run("-", stdin=Path("demo.pcapng").read_bytes())
    assert code == cli.EXIT_OK
    assert len(out.splitlines()) == 3


def test_a_damaged_capture_is_not_a_pass_and_its_flows_are_still_shown(run):
    code, out, err = run("hostile.pcapng")
    assert code == cli.EXIT_INCOMPLETE
    assert len(out.splitlines()) == 1
    assert "packet 1: the TCP header is cut" in err
    assert "stopped after packet 6" in err


def test_many_bad_packets_give_a_short_message(run):
    bad = captures.ethernet(captures.ipv4(captures.CLIENT, captures.SERVER, 6, b""))
    code, _, err = run("-", stdin=captures.pcap([(0, bad)] * 5000))
    assert code == cli.EXIT_INCOMPLETE
    assert "and 4,990 more bad packets" in err
    assert len(err.splitlines()) < 20


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "not a pcap"),
        (b"text", "no packet could be read: this is not a pcap"),
        (b"\x1f\x8b\x08", "Unpack it first"),
        (captures.pcap([]), "no IP or ARP packets"),
        (captures.pcap([(0, captures.ethernet(b"\0" * 28, 0x88CC))]), "no IP or ARP packets"),
    ],
)
@pytest.mark.parametrize("command", ["flows", "detect"])
def test_the_wrong_file_is_not_a_pass(run, data, message, command):
    code, out, err = run("-", stdin=data, command=command)
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert message in err


@pytest.mark.parametrize("name", ["missing.pcap", "."])
def test_a_file_that_cannot_be_opened(run, name):
    code, _, err = run(name)
    assert code == cli.EXIT_INCOMPLETE
    assert err.startswith("netsentry: cannot read")


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["flows"],
        ["flows", "a", "b"],
        ["flow", "a"],
        ["detect"],
        ["detect", "a", "b"],
        ["detect", "--format=xml", "demo.pcapng"],
        ["flows", "--format=html", "demo.pcapng"],
    ],
)
def test_usage_errors(arguments):
    with pytest.raises(SystemExit) as error:
        cli.main(arguments)
    assert error.value.code == cli.EXIT_USAGE


def test_the_examples_in_the_readme_are_real(run):
    examples = re.findall(
        r"^\$ netsentry (flows|detect) (\S+)\n(.*?)(?=^\$|^```)", README.read_text(), re.M | re.S
    )
    assert {(command, name) for command, name, _ in examples} == {
        ("flows", "demo.pcapng"),
        ("detect", "scans.pcapng"),
        ("detect", "spoofing.pcapng"),
        ("detect", "tunnel.pcapng"),
        ("detect", "beacon.pcapng"),
        ("detect", "passwords.pcapng"),
        ("flows", "hostile.pcapng"),
    }
    for command, name, shown in examples:
        _, out, err = run(name, command=command)
        assert shown == out + err


def test_the_json_report_in_the_readme_is_real(run):
    # There, jq prints two parts of the report, each one in a line.
    command = "$ netsentry detect --format json incident.pcapng 2>/dev/null"
    text = README.read_text().split(f"{command} | jq -c '.complete, .found'\n")[1]
    shown = text.split("```")[0]
    _, out, _ = run("--format=json", "incident.pcapng", command="detect")
    report = json.loads(out)
    assert list(map(json.loads, shown.splitlines())) == [report["complete"], report["found"]]


def start(name, stdout, command="flows", *options):
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    return subprocess.Popen(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "netsentry", command, *options, name],
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


def test_a_closed_pipe_is_not_a_success():
    syn = [
        captures.ipv4(captures.CLIENT, captures.SERVER, 6, captures.tcp(port, 80, 2))
        for port in range(1, 5000)
    ]
    Path("long.pcap").write_bytes(captures.pcap([(0, captures.ethernet(data)) for data in syn]))
    process = start("long.pcap", subprocess.PIPE)
    process.stdout.readline()
    process.stdout.close()
    _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "cannot write" in errors
    assert "Traceback" not in errors


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("demo", ["flows"]),
        ("scans", ["detect"]),
        ("beacon", ["detect"]),
        ("passwords", ["detect"]),
        ("demo", ["detect", "--format=json"]),
        ("demo", ["detect", "--format=html"]),
    ],
)
def test_a_full_disk_is_not_a_success(name, command):
    with open("/dev/full", "wb") as full:
        process = start(f"{name}.pcapng", full, *command)
        _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "No space left" in errors


@pytest.mark.skipif(not Path("/proc/self/mem").exists(), reason="needs /proc")
def test_a_read_error_is_not_a_success():
    # This file opens, but reading its first byte is an error.
    process = start("/proc/self/mem", subprocess.PIPE)
    _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "cannot read" in errors
