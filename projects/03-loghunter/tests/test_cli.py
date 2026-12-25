import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from loghunter import cli

LOG = Path(__file__).parent / "fixtures" / "auth.log"
ATTACKS = LOG.with_name("attacks.log")
EXAMPLE = LOG.parents[2] / "loghunter.example.toml"
OPTIONS = ["--ends", "2026-01-02", "--timezone", "Asia/Karachi"]


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(log, *options, command="events", stdin=b""):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main([command, str(log), *options])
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
        ["--config", str(EXAMPLE)],  # events does not judge, so it has no limits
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


def test_detect_gives_one_alert_for_each_attack_in_the_example_log(run):
    code, out, err = run(ATTACKS, *OPTIONS, command="detect")
    assert code == cli.EXIT_ATTACK
    alerts = [json.loads(line) for line in out.splitlines()]
    # Not in the list: alice, who mistyped twice, and bob, whose client offered five keys.
    assert [(alert["severity"], alert["source"], alert["rules"]) for alert in alerts] == [
        ("critical", "203.0.113.7", {"brute_force": "T1110.001", "login_after_failures": "T1078"}),
        ("medium", "192.0.2.50", {"password_spraying": "T1110.003"}),
        ("medium", "2001:db8:bad:1::/64", {"brute_force": "T1110.001"}),
        ("medium", "198.51.100.30", {"brute_force": "T1110.001"}),
    ]
    assert alerts[0] == {
        "severity": "critical",
        "source": "203.0.113.7",
        "rules": {"brute_force": "T1110.001", "login_after_failures": "T1078"},
        "first": "2026-01-02T05:00:01+00:00",
        "last": "2026-01-02T05:00:20+00:00",
        "first_line": 4,
        "last_line": 8,
        "failures": 8,
        "accounts": 1,
        "users": ["root"],
        "logins": [
            {"user": "root", "kind": "accepted", "time": "2026-01-02T05:00:20+00:00", "line": 8}
        ],
        "hosts": ["web1"],
    }
    assert "alerts 4 (critical 1, medium 3), hidden by the allowlist 0" in err


def test_the_allowlist_hides_an_attack_but_says_so(run):
    code, out, err = run(ATTACKS, *OPTIONS, "--config", str(EXAMPLE), command="detect")
    assert code == cli.EXIT_ATTACK
    assert "198.51.100.30" not in out
    assert "alerts 3 (critical 1, medium 2), hidden by the allowlist 1" in err


def test_an_allowed_attack_alone_is_no_alert(run):
    backup = b"".join(ATTACKS.read_bytes().splitlines(keepends=True)[-6:])
    config = ["--config", str(EXAMPLE)]
    code, out, err = run("-", *OPTIONS, *config, command="detect", stdin=backup)
    assert (code, out) == (cli.EXIT_OK, "")
    assert "alerts 0, hidden by the allowlist 1" in err
    # The allowlist never turns an incomplete result into a pass.
    code, _, _ = run("-", *OPTIONS, *config, command="detect", stdin=backup + b"garbage\n")
    assert code == cli.EXIT_INCOMPLETE


def test_limits_from_the_config_are_used(run, tmp_path):
    config = tmp_path / "loghunter.toml"
    config.write_text("[limits]\nfailures = 2")
    _, out, _ = run(ATTACKS, *OPTIONS, "--config", str(config), command="detect")
    assert "198.51.100.20" in out  # alice mistyped twice


@pytest.mark.parametrize("content", [None, "[limits]\nfailurs = 3"])
def test_a_config_that_cannot_be_used_stops_everything(run, tmp_path, capsys, content):
    config = tmp_path / "100%s.toml"  # argparse must not take this for a format
    if content:
        config.write_text(content)
    with pytest.raises(SystemExit) as error:
        run(ATTACKS, *OPTIONS, "--config", str(config), command="detect")
    assert error.value.code == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read" in captured.err or "unknown setting 'failurs'" in captured.err


def test_a_config_is_never_read_without_the_option(run, tmp_path, monkeypatch):
    # Otherwise an attacker could leave a file in a folder where an admin runs loghunter.
    for name in ("loghunter.toml", "loghunter.example.toml", ".loghunter.toml"):
        (tmp_path / name).write_text('[allowlist]\nsources = ["203.0.113.7"]')
    monkeypatch.chdir(tmp_path)
    _, out, err = run(ATTACKS, *OPTIONS, command="detect")
    assert "203.0.113.7" in out
    assert "hidden by the allowlist 0" in err


def test_a_password_without_the_second_factor_is_shown_as_partial(run):
    line = "Jan  2 10:00:02 web1 sshd[7]: {} password for root from 192.0.2.10 port 4 ssh2\n"
    log = (line.format("Failed") * 5 + line.format("Partial")).encode()
    _, out, _ = run("-", *OPTIONS, command="detect", stdin=log)
    alert = json.loads(out)
    assert (alert["severity"], alert["logins"][0]["kind"]) == ("high", "partial")


def test_nothing_above_the_limits(run):
    # Four wrong passwords and then a login. It looks the same as a person who mistyped.
    code, out, err = run(LOG, *OPTIONS, command="detect")
    assert (code, out) == (cli.EXIT_OK, "")
    assert "alerts 0" in err


def test_events_never_says_that_there_is_an_attack(run):
    code, _, err = run(ATTACKS, *OPTIONS)
    assert code == cli.EXIT_OK
    assert "alerts" not in err


def test_an_incomplete_log_is_not_a_pass_and_its_alerts_are_still_shown(run):
    attack = ATTACKS.read_bytes()
    code, out, _ = run("-", *OPTIONS, command="detect", stdin=attack + b"garbage\n")
    assert code == cli.EXIT_INCOMPLETE
    assert len(out.splitlines()) == 4
    code, out, _ = run("-", *OPTIONS, command="detect", stdin=b"")
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")


def test_an_alert_shows_the_names_tried_most_and_counts_all(run):
    line = "Jan  2 10:00:02 web1 sshd[7]: Failed password for {} from 192.0.2.10 port 4 ssh2\n"
    names = [f"user{i}\x1b[2J" for i in range(1000)] + ["root"] * 2
    log = "".join(line.format(name) for name in names).encode()
    code, out, _ = run("-", *OPTIONS, command="detect", stdin=log)
    assert code == cli.EXIT_ATTACK
    assert "\x1b" not in out
    alert = json.loads(out)
    assert (alert["accounts"], alert["failures"]) == (1001, 1002)
    assert len(alert["users"]) == cli.MAX_USERS_SHOWN
    assert alert["users"][:2] == ["root", "user0\x1b[2J"]


def start(log, stdout, command="events"):
    command = [sys.executable, "-m", "loghunter", command, str(log), *OPTIONS]
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
    return subprocess.Popen(  # noqa: S603  the command is fixed
        command, stdout=stdout, stderr=subprocess.PIPE, text=True, env=env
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
@pytest.mark.parametrize("command", ["events", "detect"])
def test_a_full_disk_is_not_a_success(command):
    with open("/dev/full", "wb") as full:
        process = start(ATTACKS, full, command)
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
