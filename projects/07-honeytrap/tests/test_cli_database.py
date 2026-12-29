"""The commands "store", "sessions" and "dashboard"."""

import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request

import pytest
from test_cli import Program, wait_for

from honeytrap import cli

START = '{"time": "2026-12-29T12:00:00.000+00:00", "event": "started"}\n'


def connection(number, minute, source, *events):
    """One connection, one line for each event."""
    about = {"id": f"{number:016x}", "source": source}
    time = f"2026-12-29T12:{minute:02}:01.500+00:00"
    return "".join(json.dumps({"time": time} | about | event) + "\n" for event in events)


HYDRA = connection(
    *(5, 1, "192.0.2.1"),
    {"event": "connect", "trap": "ssh"},
    {"event": "login", "username": "root", "password": "123456"},
    {"event": "command", "command": "id\u001b[2J"},
    {"event": "data", "data": "SSH-2.0-libssh_0.10.6\r\n"},
)
BROWSER = connection(
    *(2, 3, "192.0.2.1"),
    {"event": "connect", "trap": "http"},
    {"event": "data", "data": "GET / HTTP/1.1\r\nUser-Agent: curl/8.5.0\r\n\r\n"},
)
SILENT = connection(3, 2, "2001:db8::1", {"event": "disconnect"})


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(START + HYDRA + BROWSER + SILENT)
    return path


@pytest.fixture
def db(tmp_path):
    return tmp_path / "test.sqlite3"


def honeytrap(*arguments, **options):
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "honeytrap", *map(str, arguments)],
        capture_output=True,
        text=True,
        timeout=30,
        **options,
    )


def test_store_and_show(log, db, capsys):
    assert cli.main(["store", str(log), "--db", str(db)]) == 0
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == f"honeytrap: '{log}': 8 new events\n"

    assert cli.main(["sessions", "--db", str(db)]) == 0
    output = capsys.readouterr()
    assert output.err == ""
    titles, first, second = (row.split() for row in output.out.splitlines())
    assert titles[-3:] == ["CLIENT", "TRAPS", "TOOLS"]
    assert first[:4] == ["0000000000000005", "2026-12-29", "12:01:01", "120"]
    assert first[4:] == ["2", "1", "1", "192.0.2.1", "http,ssh", "curl,libssh"]
    assert second[:4] == ["0000000000000003", "2026-12-29", "12:02:01", "0"]
    assert second[4:] == ["1", "0", "0", "2001:db8::/64", "-", "-"]


def test_more_than_one_log(tmp_path, log, db, capsys):
    other = tmp_path / "other.jsonl"
    other.write_text(START.replace("12:00", "11:00"))
    assert cli.main(["store", str(log), str(other), str(log), "--db", str(db)]) == 0
    messages = capsys.readouterr().err.splitlines()
    assert [message.rpartition(": ")[2] for message in messages] == [
        "8 new events",
        "1 new events",
        "0 new events",
    ]


def test_bad_lines_give_exit_code_1(log, db, capsys):
    with log.open("a") as file:
        file.write("\x1b[2J\n")
    size = len(START + HYDRA + BROWSER + SILENT)
    assert cli.main(["store", str(log), "--db", str(db)]) == 1
    error = capsys.readouterr().err
    assert f"lines that are no events: 1. The first one begins at byte {size}\n" in error
    assert "\x1b" not in error


def test_a_log_that_does_not_exist(tmp_path, log, db, capsys):
    assert cli.main(["store", str(tmp_path / "no\x1b[2J"), str(log), "--db", str(db)]) == 3
    error = capsys.readouterr().err
    assert "cannot store the log" in error
    assert "No such file" in error
    assert "\x1b" not in error


def test_a_file_that_is_no_log(tmp_path, db, capsys):
    (tmp_path / "notes.txt").write_text("hello\n")
    assert cli.main(["store", str(tmp_path / "notes.txt"), "--db", str(db)]) == 3
    error = capsys.readouterr().err
    assert f"cannot store the log '{tmp_path}/notes.txt': no line in it is an event" in error


def test_the_wrong_way_around(log, db, capsys):
    before = log.read_bytes()
    assert cli.main(["store", str(db), "--db", str(log)]) == 3
    assert "file is not a database" in capsys.readouterr().err
    assert log.read_bytes() == before
    assert not db.exists()


def test_a_database_that_cannot_be_used(tmp_path, log, capsys):
    assert cli.main(["sessions", "--db", str(tmp_path / "missing.sqlite3")]) == 3
    assert "unable to open database file" in capsys.readouterr().err
    assert cli.main(["store", str(log), "--db", str(tmp_path)]) == 3
    assert "Is a directory" in capsys.readouterr().err
    (tmp_path / "empty").touch()
    assert cli.main(["sessions", "--db", str(tmp_path / "empty")]) == 3
    assert "not a database of this version" in capsys.readouterr().err


def test_an_empty_database_has_only_the_titles(tmp_path, db, capsys):
    (tmp_path / "empty.jsonl").touch()
    assert cli.main(["store", str(tmp_path / "empty.jsonl"), "--db", str(db)]) == 0
    capsys.readouterr()
    assert cli.main(["sessions", "--db", str(db)]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 1


def test_a_locked_database_is_an_error(log, db, capsys, monkeypatch):
    cli.main(["store", str(log), "--db", str(db)])
    with sqlite3.connect(db, isolation_level=None) as other:
        other.execute("BEGIN EXCLUSIVE")
        real = sqlite3.connect
        # Not 5 seconds, because then this test would need them too.
        monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: real(*a, **k, timeout=0.1))
        assert cli.main(["store", str(log), "--db", str(db)]) == 3
    assert "database is locked" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments",
    [["store"], ["store", "x.jsonl"], ["store", "--db", "x"], ["sessions"], ["dashboard"]],
)
def test_something_is_missing(arguments, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(arguments)
    assert stop.value.code == 2


@pytest.mark.parametrize("sessions", [1, 3000])  # less than a pipe can hold, and more
def test_a_reader_that_has_seen_enough(tmp_path, db, sessions):
    log = tmp_path / "many.jsonl"
    log.write_text(
        START
        + "".join(
            connection(number, 0, f"192.0.{number // 256}.{number % 256}", {"event": "connect"})
            for number in range(sessions)
        )
    )
    assert honeytrap("store", log, "--db", db).returncode == 0
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "honeytrap", "sessions", "--db", str(db)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        # With this variable, Python writes each line at once, and there is no rest at the end.
        env={name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"},
    ) as program:
        program.stdout.close()  # as in "honeytrap sessions | head -0"
        assert program.stderr.read() == b""
    assert program.returncode == 0


@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGINT])
def test_dashboard_until_a_signal(log, db, number):
    assert cli.main(["store", str(log), "--db", str(db)]) == 0
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "honeytrap", "dashboard", "--db", str(db), "--port", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as program:
        try:
            first = program.stderr.readline()
            [url] = re.findall(r"^honeytrap: open (http://127\.0\.0\.1:\d+/[\w-]{43}/)\n$", first)
            with urllib.request.urlopen(url, timeout=10) as answer:  # noqa: S310
                page = answer.read().decode()
            # Somebody who is still connected must not hold it.
            address = ("127.0.0.1", int(url.split("/")[2].partition(":")[2]))
            with socket.create_connection(address):
                time.sleep(0.2)
                program.send_signal(number)
                output, messages = program.communicate(timeout=5)
        finally:
            program.kill()
    assert "Who was here?" in page
    assert "id<mark>\\x1b</mark>[2J" in page
    assert (program.returncode, output, messages) == (0, "", "honeytrap: stopped\n")


def test_dashboard_with_a_port_that_is_not_free(log, db, capsys):
    cli.main(["store", str(log), "--db", str(db)])
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = other.getsockname()[1]
        assert cli.main(["dashboard", "--db", str(db), "--port", str(port)]) == 3
    message = f"cannot listen on 127.0.0.1 port {port}: Address already in use\n"
    assert capsys.readouterr().err.endswith(message)


def test_dashboard_without_a_database(tmp_path, log, capsys):
    # Now, and not only when somebody opens the first page.
    assert cli.main(["dashboard", "--db", str(tmp_path / "missing.sqlite3"), "--port", "0"]) == 3
    assert "unable to open database file" in capsys.readouterr().err
    assert cli.main(["dashboard", "--db", str(log), "--port", "0"]) == 3
    assert "file is not a database" in capsys.readouterr().err


def test_store_while_the_honeypot_runs(tmp_path, db):
    log = tmp_path / "events.jsonl"
    program = Program("--log", log, "--tcp", 0)
    try:
        with socket.create_connection(("127.0.0.1", program.port())) as client:
            client.sendall(b"hello")
            wait_for(log, "connect")
            assert honeytrap("store", log, "--db", db).stderr.endswith(": 2 new events\n")
        wait_for(log, "disconnect")
        program.process.terminate()
        assert program.end()[0] == 0
    finally:
        program.process.kill()
    assert honeytrap("store", log, "--db", db).stderr.endswith(": 3 new events\n")
    assert honeytrap("sessions", "--db", db).stdout.count("127.0.0.1") == 1
