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
    Path("hostile.pcapng").write_bytes(captures.hostile())


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin=b""):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main(["flows", *arguments])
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
    assert (cli.EXIT_OK, cli.EXIT_USAGE, cli.EXIT_INCOMPLETE) == (0, 2, 3)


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
def test_the_wrong_file_is_not_a_pass(run, data, message):
    code, out, err = run("-", stdin=data)
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert message in err


@pytest.mark.parametrize("name", ["missing.pcap", "."])
def test_a_file_that_cannot_be_opened(run, name):
    code, _, err = run(name)
    assert code == cli.EXIT_INCOMPLETE
    assert err.startswith("netsentry: cannot read")


@pytest.mark.parametrize("arguments", [[], ["flows"], ["flows", "a", "b"], ["flow", "a"]])
def test_usage_errors(arguments):
    with pytest.raises(SystemExit) as error:
        cli.main(arguments)
    assert error.value.code == cli.EXIT_USAGE


def test_the_examples_in_the_readme_are_real(run):
    examples = re.findall(
        r"^\$ netsentry flows (\S+)\n(.*?)(?=^\$|^```)", README.read_text(), re.M | re.S
    )
    assert {name for name, _ in examples} == {"demo.pcapng", "hostile.pcapng"}
    for name, shown in examples:
        _, out, err = run(name)
        assert shown == out + err


def start(name, stdout):
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    return subprocess.Popen(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "netsentry", "flows", name],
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
def test_a_full_disk_is_not_a_success():
    with open("/dev/full", "wb") as full:
        process = start("demo.pcapng", full)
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
