import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from honeytrap import cli
from honeytrap.connection import Limits
from honeytrap.eventlog import EventLog
from honeytrap.server import listen


class Program:
    """honeytrap as a real process, because signals and exit codes need one."""

    def __init__(self, *arguments):
        self.process = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "honeytrap", "run", *map(str, arguments)],
            stderr=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def port(self, trap: str = "silent") -> int:
        for line in self.process.stderr:
            if match := re.search(rf"{trap} trap on \S+ port (\d+)", line):
                return int(match[1])
        raise AssertionError("it did not start")

    def end(self) -> tuple[int, str]:
        _, messages = self.process.communicate(timeout=10)
        return self.process.returncode, messages


@pytest.fixture
def start():
    programs = []

    def start_program(*arguments):
        programs.append(Program(*arguments))
        return programs[-1]

    yield start_program
    for program in programs:
        program.process.kill()  # a test that failed must not leave an open port behind
        program.process.communicate()


def events(log):
    return [json.loads(line) for line in log.read_text().splitlines()]


def wait_for(log, name):
    end = time.monotonic() + 10
    while name not in log.read_text():
        assert time.monotonic() < end, f"no {name} in the log"
        time.sleep(0.01)


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_run_until_a_signal(tmp_path, number, start):
    log = tmp_path / "events.jsonl"
    program = start("--log", log, "--tcp", 0)
    with socket.create_connection(("127.0.0.1", program.port())) as client:
        client.sendall(b"hello")
        wait_for(log, "connect")
        time.sleep(0.2)
        program.process.send_signal(number)
        code, messages = program.end()

    assert code == 0
    assert messages == "honeytrap: stopped\n"
    names = [event["event"] for event in events(log)]
    assert names == ["started", "connect", "data", "disconnect", "stopped"]


def test_a_full_log_gives_exit_code_3(tmp_path, start):
    log = tmp_path / "events.jsonl"
    program = start("--log", log, "--tcp", 0, "--max-log-mb", 1, "--max-bytes", 500_000)
    with socket.create_connection(("127.0.0.1", program.port())) as client:
        try:
            client.sendall(b"\x00" * 500_000)  # 6 characters in the log for each byte
            client.shutdown(socket.SHUT_WR)
        except ConnectionError:
            pass
        code, messages = program.end()
    assert code == 3
    assert "stopped: the log is full" in messages
    assert events(log)[-1]["reason"] == "the log is full"


def test_only_this_computer_can_connect_by_default(tmp_path, start):
    log = tmp_path / "events.jsonl"
    program = start("--log", log, "--tcp", 0, "--tcp", 0)
    program.port()
    program.port()
    program.process.terminate()
    program.end()
    listeners = events(log)[0]["listeners"]
    assert [listener["address"] for listener in listeners] == ["127.0.0.1", "127.0.0.1"]
    assert listeners[0]["port"] != listeners[1]["port"]


def test_all_traps_at_the_same_time(tmp_path, start):
    log = tmp_path / "events.jsonl"
    program = start("--log", log, "--tcp", 0, "--ssh", 0, "--http", 0)
    with socket.create_connection(("127.0.0.1", program.port("http"))) as client:
        client.sendall(b"GET /robots.txt HTTP/1.1\r\n\r\n")
        assert client.recv(100).startswith(b"HTTP/1.1 200 OK\r\n")
    with socket.create_connection(("127.0.0.1", program.port("ssh"))) as client:
        assert client.recv(100).startswith(b"SSH-2.0-OpenSSH_")
    with socket.create_connection(("127.0.0.1", program.port())) as client:
        client.sendall(b"hello")
    end = time.monotonic() + 10
    while log.read_text().count("disconnect") < 3:
        assert time.monotonic() < end
        time.sleep(0.01)
    program.process.terminate()
    program.end()
    assert [event["trap"] for event in events(log) if event["event"] == "connect"] == [
        "http",
        "ssh",
        "silent",
    ]


def test_without_a_port_there_is_nothing_to_do(tmp_path, capsys):
    log = tmp_path / "events.jsonl"
    with pytest.raises(SystemExit) as stop:
        cli.main(["run", "--log", str(log)])
    assert stop.value.code == 2
    assert "Give at least one port with --http or --ssh or --tcp" in capsys.readouterr().err
    assert not log.exists()


def test_every_limit_can_be_set(tmp_path, start):
    log = tmp_path / "events.jsonl"
    options = "--max-connections 1 --max-per-address 2 --max-per-minute 3 --idle-seconds 4"
    program = start(
        "--log", log, "--tcp", 0, *options.split(), "--max-seconds", 5, "--max-bytes", 6
    )
    program.port()
    program.process.terminate()
    program.end()
    assert events(log)[0]["limits"] == {
        "connections": 1,
        "per_address": 2,
        "per_minute": 3,
        "idle_seconds": 4,
        "total_seconds": 5,
        "received_bytes": 6,
    }


def test_the_defaults_are_those_of_the_limits():
    args = cli.build_parser().parse_args(["run", "--log", "x", "--tcp", "1"])
    limits = Limits()
    assert args.max_connections == limits.connections
    assert args.max_per_address == limits.per_address
    assert args.max_per_minute == limits.per_minute
    assert args.idle_seconds == limits.idle_seconds
    assert args.max_seconds == limits.total_seconds
    assert args.max_bytes == limits.received_bytes


def test_a_port_that_is_in_use(tmp_path, capsys):
    log = tmp_path / "events.jsonl"
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = other.getsockname()[1]
        assert cli.main(["run", "--log", str(log), "--tcp", "0", "--tcp", str(port)]) == 3
    assert f"cannot listen on 127.0.0.1 port {port}" in capsys.readouterr().err
    assert not log.exists()  # nothing was started, so nothing is said to be


def test_a_log_that_cannot_be_opened(tmp_path, capsys):
    assert cli.main(["run", "--log", str(tmp_path), "--tcp", "0"]) == 3
    assert "Is a directory" in capsys.readouterr().err


@pytest.fixture
def main(tmp_path, monkeypatch):
    """main(), but it opens only a port on 127.0.0.1 and stops at once."""

    async def do_nothing(*_):
        pass

    monkeypatch.setattr(cli, "run_until_signal", do_nothing)
    monkeypatch.setattr(
        cli, "listen", lambda host, port, trap: listen(IPv4Address("127.0.0.1"), port, trap)
    )
    return lambda *options: cli.main(
        ["run", "--log", str(tmp_path / "events.jsonl"), "--tcp", "0", *options]
    )


def test_more_connections_than_the_system_allows(main, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli.resource, "getrlimit", lambda _: (249, 4096))
    assert main() == 2
    assert "200 connections need 250 open files, but the limit is 249" in capsys.readouterr().err
    assert not (tmp_path / "events.jsonl").exists()

    monkeypatch.setattr(cli.resource, "getrlimit", lambda _: (250, 4096))
    assert main() == 0
    monkeypatch.setattr(cli.resource, "getrlimit", lambda _: (cli.resource.RLIM_INFINITY, 4096))
    assert main() == 0


def test_the_ssh_trap_needs_more_files(main, capsys, monkeypatch):
    # The socket of the client, and a pair of its own. Without this, the files run out in an attack.
    monkeypatch.setattr(cli.resource, "getrlimit", lambda _: (649, 4096))
    assert main("--ssh", "0") == 2
    assert "200 connections need 650 open files, but the limit is 649" in capsys.readouterr().err
    monkeypatch.setattr(cli.resource, "getrlimit", lambda _: (650, 4096))
    assert main("--ssh", "0") == 0


@pytest.mark.parametrize(
    ("host", "warned"),
    [("127.0.0.1", False), ("::1", False), ("0.0.0.0", True), ("192.0.2.7", True), ("::", True)],  # noqa: S104
)
def test_a_warning_if_other_computers_can_connect(main, host, warned, capsys):
    assert main("--host", host) == 0
    assert ("other computers can reach" in capsys.readouterr().err) is warned


def test_the_size_of_the_log_is_in_mb(main, monkeypatch):
    sizes = []
    monkeypatch.setattr(cli, "EventLog", lambda path, size: sizes.append(size) or EventLog(path, 1))
    main("--max-log-mb", "7")
    main()
    assert sizes == [7_000_000, 1_000_000_000]


@pytest.mark.parametrize(
    ("option", "highest"),
    [
        ("--tcp", 65535),
        ("--http", 65535),
        ("--ssh", 65535),
        ("--max-connections", 10_000),
        ("--max-per-address", 10_000),
        ("--max-per-minute", 1_000_000),
        ("--idle-seconds", 3600),
        ("--max-seconds", 86_400),
        ("--max-bytes", 1_048_576),
        ("--max-log-mb", 1_000_000),
    ],
)
def test_the_range_of_every_number(option, highest, capsys):
    def parse(value):
        return cli.build_parser().parse_args(
            ["run", "--log", "x", "--tcp", "1", option, str(value)]
        )

    parse(1)
    parse(highest)
    with pytest.raises(SystemExit):
        parse(highest + 1)


def test_the_readme_has_the_real_defaults():
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    documented = dict(re.findall(r"^\| `(--[a-z-]+) N` \| ([\d,]+) \|", readme, re.MULTILINE))
    args = vars(cli.build_parser().parse_args(["run", "--log", "x", "--tcp", "1"]))
    real = {f"--{name.replace('_', '-')}": value for name, value in args.items()}
    numbers = {name: value for name, value in real.items() if type(value) is int}
    assert len(numbers) == 7
    assert {name: int(value.replace(",", "")) for name, value in documented.items()} == numbers


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["run", "--tcp", "2222"],  # no log
        ["run", "--log", "x"],  # no port
        ["run", "--log", "x", "--http", "http"],
        ["run", "--log", "x", "--tcp", "65536"],
        ["run", "--log", "x", "--tcp", "-1"],
        ["run", "--log", "x", "--tcp", "٢٢"],  # digits, but not ours
        ["run", "--log", "x", "--tcp", "1_0"],
        ["run", "--log", "x", "--tcp", "1", "--host", "localhost"],
        ["run", "--log", "x", "--tcp", "1", "--host", "example.com"],
        ["run", "--log", "x", "--tcp", "1", "--max-connections", "0"],
        ["run", "--log", "x", "--tcp", "1", "--idle-seconds", "0"],
        ["run", "--log", "x", "--tcp", "1", "--max-by", "5"],  # no guessing what is meant
    ],
)
def test_wrong_arguments(arguments, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(arguments)
    assert stop.value.code == 2


@pytest.mark.parametrize(
    ("user", "local", "expected"),
    [
        (1000, True, []),
        (0, True, ["runs as root"]),
        (1000, False, ["other computers can reach"]),
        (0, False, ["runs as root", "other computers can reach"]),
    ],
)
def test_warnings(user, local, expected, capsys, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: user)
    cli.warn(local)
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == len(expected)
    assert all(text in line for text, line in zip(expected, lines, strict=True))


def test_a_closed_standard_error_does_not_matter(tmp_path):
    log = tmp_path / "events.jsonl"
    command = f'exec "{sys.executable}" -m honeytrap run --log "{log}" --tcp 0 2>&-'
    process = subprocess.Popen(["/bin/sh", "-c", command], stdout=subprocess.PIPE)  # noqa: S603
    end = time.monotonic() + 10
    while not log.exists() or "started" not in log.read_text():
        assert time.monotonic() < end
        time.sleep(0.01)
    process.terminate()
    output, _ = process.communicate(timeout=10)
    assert (process.returncode, output) == (0, b"")
    assert [event["event"] for event in events(log)] == ["started", "stopped"]
