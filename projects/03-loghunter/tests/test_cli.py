import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from loghunter import cli

LOG = Path(__file__).parent / "fixtures" / "auth.log"
OPTIONS = ["--ends", "2026-01-01", "--timezone", "Asia/Karachi"]


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(log, *options, stdin=b""):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main(["events", str(log), *options])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def test_events_are_json_lines_and_the_summary_is_separate(run):
    code, out, err = run(LOG, *OPTIONS)
    assert code == cli.EXIT_OK
    events = [json.loads(line) for line in out.splitlines()]
    assert events[4] == {
        "line": 9,
        "time": "2025-12-31T19:00:09+00:00",
        "host": "web1",
        "pid": 2144,
        "kind": "failed",
        "user": "root",
        "valid_user": True,
        "address": "203.0.113.7",
        "port": 40120,
        "method": "password",
        "count": 2,
    }
    assert "lines 12, login events 6, other from sshd 4, other programs 2, bad 0" in err


def test_standard_input(run):
    code, out, _ = run("-", *OPTIONS, stdin=LOG.read_bytes())
    assert code == cli.EXIT_OK
    assert len(out.splitlines()) == 6


def test_a_bad_line_makes_the_result_incomplete(run):
    code, out, err = run("-", *OPTIONS, stdin=LOG.read_bytes() + b"garbage\n")
    assert code == cli.EXIT_INCOMPLETE
    assert len(out.splitlines()) == 6
    assert "line 13: not a syslog" in err


def test_the_hostile_log_from_the_readme(run):
    code, out, err = run(LOG.with_name("hostile.log"), *OPTIONS)
    assert code == cli.EXIT_INCOMPLETE
    assert json.loads(out)["address"] == "192.0.2.10"
    assert "line 2: two possible source addresses" in err
    assert "line 3: login result written by uid 1000" in err


def test_many_bad_lines_are_shortened(run):
    code, _, err = run("-", stdin=b"garbage\n" * 1020)
    assert code == cli.EXIT_INCOMPLETE
    assert "and 1,000 more" in err


def test_an_empty_log_is_not_a_pass(run):
    code, _, err = run("-")
    assert code == cli.EXIT_INCOMPLETE
    assert "nothing from sshd" in err


@pytest.mark.parametrize("name", ["missing.log", "."])
def test_a_file_that_cannot_be_opened(run, tmp_path, name):
    code, out, err = run(tmp_path / name)
    assert code == cli.EXIT_INCOMPLETE
    assert "cannot read" in err
    assert out == ""


def test_log_content_reaches_the_terminal_only_escaped(run):
    start = "Jan  1 00:00:02 web1 sshd[7]: Failed password for \x1b[2J"
    good, bad = f"{start}\u202e from 192.0.2.10 port 4 ssh2", f"{start}secret"
    _, out, err = run("-", *OPTIONS, stdin=f"{good}\n{bad}\n\x1b[2Jsecret\n".encode())
    assert "\x1b" not in out + err
    assert "\u202e" not in out
    assert json.loads(out)["user"] == "\x1b[2J\u202e"
    assert "secret" not in err


@pytest.mark.parametrize(
    "options",
    [
        ["--ends", "yesterday"],
        ["--ends", "2026-02-30"],
        ["--timezone", "Mars/Base"],
        ["--timezone", "../../etc/passwd"],
        ["--timezone", ""],
        ["--timezone", "America"],
        ["--time", "UTC"],
    ],
)
def test_wrong_options_are_usage_errors(run, options):
    with pytest.raises(SystemExit) as error:
        run(LOG, *options)
    assert error.value.code == cli.EXIT_USAGE


@pytest.mark.parametrize("day", ["0001-01-01", "9999-12-31"])
def test_extreme_dates_do_not_crash(run, day):
    code, _, _ = run(LOG, "--ends", day)
    assert code in (cli.EXIT_OK, cli.EXIT_INCOMPLETE)


def start(log, stdout):
    command = [sys.executable, "-m", "loghunter", "events", str(log), *OPTIONS]
    return subprocess.Popen(  # noqa: S603  the command is fixed
        command, stdout=stdout, stderr=subprocess.PIPE, text=True
    )


def test_a_closed_pipe_is_not_a_success(tmp_path):
    log = tmp_path / "long.log"
    log.write_bytes(LOG.read_bytes() * 2000)
    process = start(log, subprocess.PIPE)
    process.stdout.readline()
    process.stdout.close()
    _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "stopped after" in errors
    assert "Traceback" not in errors


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_a_full_disk_is_not_a_success():
    with open("/dev/full", "wb") as full:
        process = start(LOG, full)
        _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "No space left" in errors


@pytest.mark.skipif(not Path("/proc/self/mem").exists(), reason="needs /proc")
def test_a_read_error_is_not_a_success():
    # This file opens, but reading its first byte is an error.
    process = start("/proc/self/mem", subprocess.PIPE)
    _, errors = process.communicate(timeout=20)
    assert process.returncode == cli.EXIT_INCOMPLETE
    assert "stopped after 0 lines" in errors
