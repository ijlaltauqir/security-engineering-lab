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
    Path("hostile.pcapng").write_bytes(captures.hostile())


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin=b"", command="flows"):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main([command, *arguments])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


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
    assert err == ("netsentry: packets 12, in 3 flows 12, not IP 0, later fragments 0, bad 0\n")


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
    assert err.startswith("netsentry: port scans 3\nnetsentry: packets ")


def test_flows_does_not_judge(run):
    code, _, err = run("scans.pcapng", command="flows")
    assert code == cli.EXIT_OK
    assert "scans" not in err


def test_detect_without_an_attack(run):
    code, out, err = run("demo.pcapng", command="detect")
    assert (code, out) == (cli.EXIT_OK, "")
    assert err.startswith("netsentry: port scans 0\n")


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
        (b"text", "not a pcap"),
        (b"\x1f\x8b\x08", "Unpack it first"),
        (captures.pcap([]), "no IP packets"),
        (captures.pcap([(0, captures.ethernet(b"\0" * 28, captures.ARP))]), "no IP packets"),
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
    [[], ["flows"], ["flows", "a", "b"], ["flow", "a"], ["detect"], ["detect", "a", "b"]],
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
        ("flows", "hostile.pcapng"),
    }
    for command, name, shown in examples:
        _, out, err = run(name, command=command)
        assert shown == out + err


def start(name, stdout, command="flows"):
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    return subprocess.Popen(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "netsentry", command, name],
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
@pytest.mark.parametrize(("command", "name"), [("flows", "demo"), ("detect", "scans")])
def test_a_full_disk_is_not_a_success(command, name):
    with open("/dev/full", "wb") as full:
        process = start(f"{name}.pcapng", full, command)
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
