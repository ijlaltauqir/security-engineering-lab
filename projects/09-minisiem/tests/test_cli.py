import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from samples import demo

from minisiem import cli
from minisiem.cli import main
from minisiem.storage import Pruned


@pytest.fixture
def db(tmp_path):
    return str(tmp_path / "siem.sqlite3")


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("".join(line + "\n" for line in demo()))
    return str(path)


@pytest.fixture
def full(db, log, capsys):
    """A database with the demo events. The last line of the demo is no event."""
    assert main(["add", log, "--db", db]) == 1
    capsys.readouterr()
    return db


def test_the_demo(db, log, capsys):
    assert main(["add", log, "--db", db]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "8 events stored" in err
    assert "line 9: unknown field 'source.adress'" in err
    assert "lines that are NOT stored: 1" in err

    # One attacker with two forms of his address.
    assert main(["search", "failed", "--where", "source.ip=198.51.100.7", "--db", db]) == 0
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [event["user.name"] for event in events] == ["deploy", "deploy", "root", "admin"]


def test_a_file_without_a_mistake(db, tmp_path, capsys):
    good = tmp_path / "good.jsonl"
    good.write_text(demo()[0])
    assert main(["add", str(good), "--db", db]) == 0
    assert capsys.readouterr().err == f"minisiem: {str(good)!r}: 1 events stored\n"


@pytest.mark.parametrize(
    ("arguments", "found"),
    [
        ([], 8),
        (["accepted password"], 1),
        (["accept*"], 1),
        (["--where", "host.name=web01.example.com"], 6),
        (["--where", "event.category=authentication", "--where", "event.outcome=success"], 1),
        (["--where", "user.name=a=b"], 0),
        (["--since", "2026-12-30T08:15:00Z", "--until", "2026-12-30T13:15:04+05:00"], 1),
        (["example", "--limit", "1"], 1),
        (["absent"], 0),
        (["--", "--where"], 0),
    ],
)
def test_search(full, capsys, arguments, found):
    assert main(["search", "--db", full, *arguments]) == 0
    out, err = capsys.readouterr()
    assert len(out.splitlines()) == found
    assert ("no such event" in err) == (found == 0)
    assert ("there are more" in err) == ("--limit" in arguments)


def test_the_output_is_harmless_for_a_terminal(full, capsys):
    main(["search", "root", "--db", full])
    out = capsys.readouterr().out
    assert "\\u001b[2J" in out
    assert out.isascii() and "\x1b" not in out


@pytest.mark.parametrize(
    ("arguments", "why"),
    [
        (["search", "--where", "user.name"], "must be FIELD=VALUE"),
        (["search", "--where", "source.adress=1"], "unknown field"),
        (["search", "--where", "source.ip=x"], "not an IP address"),
        (["search", "..."], "no letter and no number"),
        (["search", "--since", "yesterday"], "not a time with a zone"),
        (["search", "--since", "2026-12-30"], "not a time with a zone"),
        (["search", "--limit", "0"], "whole number"),
        (["search", "--limit", "1_0"], "whole number"),
        (["prune"], "--days"),
        (["prune", "--days", "0"], "whole number"),
        (["prune", "--days", "-1"], "whole number"),
        (["prune", "--days", "1e1"], "whole number"),
        (["prune", "--day", "1"], "--day"),
        (["add"], "FILE"),
        (["add", "x", "--max-mb", "0"], "whole number"),
        ([], "command"),
    ],
)
def test_wrong_usage(full, capsys, arguments, why):
    try:
        code = main([*arguments, "--db", full] if arguments else [])
    except SystemExit as stop:
        code = stop.code
    out, err = capsys.readouterr()
    assert (code, out) == (2, "")
    assert why in err


@pytest.mark.parametrize("command", [["search"], ["prune", "--days", "1"]])
def test_only_add_creates_a_database(db, capsys, command):
    assert main([*command, "--db", db]) == 3
    assert "cannot use the database" in capsys.readouterr().err
    assert not os.path.exists(db)


def test_a_file_that_cannot_be_read(db, log, tmp_path, capsys):
    assert main(["add", str(tmp_path), "--db", db]) == 3
    assert main(["add", str(tmp_path / "missing\x1b"), log, "--db", db]) == 3
    err = capsys.readouterr().err
    assert "Is a directory" in err and "No such file" in err
    assert "\x1b" not in err
    main(["search", "--db", db])
    assert "no such event" in capsys.readouterr().err


def test_a_database_that_cannot_be_created(log, tmp_path, capsys):
    assert main(["add", log, "--db", str(tmp_path / "missing" / "x")]) == 3
    assert "cannot use the database" in capsys.readouterr().err


@pytest.mark.parametrize("command", [["add", "x"], ["search"], ["prune", "--days", "1"]])
def test_the_database_must_be_named(capsys, command):
    with pytest.raises(SystemExit) as stop:
        main(command)
    assert stop.value.code == 2
    assert "--db" in capsys.readouterr().err


def test_a_file_that_is_no_database(log, capsys):
    before = Path(log).read_text()
    assert main(["add", log, "--db", log]) == 3
    assert "not a database" in capsys.readouterr().err
    assert Path(log).read_text() == before


def test_a_full_database(db, tmp_path, capsys):
    big = tmp_path / "big.jsonl"
    line = json.dumps({"@timestamp": "2026-12-30T08:00:00Z", "message": "x" * 1000})
    big.write_text((line + "\n") * 2000)
    assert main(["add", str(big), "--db", db, "--max-mb", "1"]) == 3
    assert "full" in capsys.readouterr().err
    main(["search", "--db", db])
    assert "no such event" in capsys.readouterr().err


def test_only_the_first_problems_are_shown(db, tmp_path, capsys):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("bad\n" * 5000)
    assert main(["add", str(bad), "--db", db]) == 1
    err = capsys.readouterr().err
    assert "0 events stored" in err and "NOT stored: 5,000" in err
    assert len(err.splitlines()) == 12


def test_prune(full, capsys, monkeypatch):
    assert main(["prune", "--days", "30", "--db", full]) == 0
    assert "0 events deleted" in capsys.readouterr().err
    monkeypatch.setattr(cli, "now", lambda: datetime(2036, 1, 1, tzinfo=UTC))
    assert main(["prune", "--days", "30", "--db", full]) == 0
    assert "8 events deleted" in capsys.readouterr().err


def test_prune_says_if_a_copy_is_left(full, capsys, monkeypatch):
    monkeypatch.setattr(cli, "prune", lambda db, before: Pruned(5, gone=False))
    assert main(["prune", "--days", "30", "--db", full]) == 3
    assert "still in the -wal file" in capsys.readouterr().err


def run(*arguments, **options):
    command = [sys.executable, "-m", "minisiem", *arguments]
    return subprocess.run(command, capture_output=True, text=True, **options)  # noqa: S603


def test_as_a_real_program(db, log):
    assert run("add", log, "--db", db).returncode == 1
    found = run("search", "curl", "--db", db)
    assert (found.returncode, found.stderr) == (0, "")
    assert json.loads(found.stdout)["process.pid"] == 5120
    assert run("--version").stdout.strip() == "0.1.0"


@pytest.mark.parametrize("events", [1, 1000])  # less and more than the buffer of Python
def test_a_reader_that_stops_early(db, tmp_path, monkeypatch, events):
    monkeypatch.delenv("PYTHONUNBUFFERED", raising=False)
    many = tmp_path / "many.jsonl"
    line = json.dumps({"@timestamp": "2026-12-30T08:00:00Z", "message": "x" * 1000})
    many.write_text((line + "\n") * events)
    main(["add", str(many), "--db", db])
    read_end, write_end = os.pipe()
    os.close(read_end)  # as after "| head", when head has seen enough
    command = [sys.executable, "-m", "minisiem", "search", "--limit", "1000", "--db", db]
    stopped = subprocess.run(command, stdout=write_end, stderr=subprocess.PIPE)  # noqa: S603
    os.close(write_end)
    assert (stopped.returncode, stopped.stderr) == (0, b"")


def test_without_standard_error(db, log):
    script = f'"{sys.executable}" -m minisiem add "{log}" --db "{db}" 2>&-'
    closed = subprocess.run(script, shell=True, stdout=subprocess.PIPE, text=True)  # noqa: S602
    assert (closed.returncode, closed.stdout) == (1, "")
