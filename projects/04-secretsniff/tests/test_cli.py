import io
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import CASE_IDS, CASES, generic_value, seeded

from secretsniff import cli

VALUE = generic_value(seeded(1))
LEAK = f'debug = false\npassword = "{VALUE}"\n'


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    """Run scan on a content, as a file. With stdin=True the content comes through a pipe."""

    def _run(content, *options, stdin=False):
        content = content if isinstance(content, bytes) else content.encode()
        path = tmp_path / "input.txt"
        path.write_bytes(content)
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(content)))
        code = cli.main(["scan", "-" if stdin else str(path), *options])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


@pytest.fixture
def usage_error(run, capsys):
    def _usage_error(*options):
        with pytest.raises(SystemExit) as stopped:
            run(LEAK, *options)
        assert stopped.value.code == cli.EXIT_USAGE
        captured = capsys.readouterr()
        assert captured.out == ""
        return captured.err

    return _usage_error


@pytest.mark.parametrize("stdin", [False, True])
def test_a_secret_is_reported(run, stdin):
    code, out, err = run(LEAK, stdin=stdin)
    assert code == cli.EXIT_FOUND
    assert re.fullmatch(
        r"line 2, column 13: Password, token or key with a random value "
        r"\(generic-secret\), entropy \d\.\d\n",
        out,
    )
    assert err == "secretsniff: lines 2, rules 10, secrets 1\n"


@pytest.mark.parametrize(
    ("content", "lines"), [("", 0), ("a", 1), ("a\n", 1), ("a\nb", 2), ("\n\n", 2)]
)
def test_a_clean_text(run, content, lines):
    code, out, err = run(content)
    assert (code, out) == (cli.EXIT_OK, "")
    assert f"lines {lines}, rules 10, secrets 0" in err


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_no_part_of_the_secret_is_printed(run, rule_id, number, fake):
    before, secret, after = fake(seeded(number))
    code, out, err = run(before + secret + after)
    assert code == cli.EXIT_FOUND
    assert rule_id in out
    random_part = secret[-12:]  # without the prefix, which is the same for everybody
    for start in range(len(random_part) - 3):
        assert random_part[start : start + 4] not in out + err


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le", "utf-16-be", "utf-32"])
def test_utf16_is_not_a_clean_file(run, encoding):
    # PowerShell 5 writes UTF-16. The secret is there, but no rule can see it.
    code, out, err = run(LEAK.encode(encoding))
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert "zero bytes" in err


@pytest.mark.parametrize("encoding", ["latin-1", "cp1252", "utf-8", "utf-8-sig"])
def test_other_encodings_do_not_hide_a_secret(run, encoding):
    code, out, _ = run(f'name = "Zoë"; password = "{VALUE}"'.encode(encoding))
    assert code == cli.EXIT_FOUND
    assert out.startswith("line 1, column 27:")


def test_a_file_that_cannot_be_read(capsys, tmp_path):
    for path in (tmp_path / "missing", tmp_path):
        assert cli.main(["scan", str(path)]) == cli.EXIT_INCOMPLETE
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "cannot read" in captured.err


def test_a_file_name_cannot_control_the_terminal(capsys, tmp_path):
    cli.main(["scan", str(tmp_path / "a\x1b[2Jb")])
    assert "\x1b" not in capsys.readouterr().err


RULE = """
[[rules]]
id = "demo-key"
description = "Demo key"
keywords = ["demo_"]
regex = '(?P<secret>demo_[0-9a-f]{8})'
min_entropy = 2
"""


def test_own_rules_replace_the_builtin_ones(run, tmp_path):
    path = tmp_path / "rules.toml"
    path.write_text(RULE)
    code, out, err = run(LEAK + "demo_" + "12ab34cd", "--rules", str(path))
    assert code == cli.EXIT_FOUND
    assert out == "line 3, column 1: Demo key (demo-key), entropy 3.5\n"
    assert "rules 1, secrets 1" in err  # the number shows that the built-in rules are gone


def test_a_mistake_in_the_rules_stops_the_scan(usage_error, tmp_path):
    path = tmp_path / "rules.toml"
    path.write_text(RULE.replace("min_entropy", "min_entropi"))
    assert "unknown name 'min_entropi'" in usage_error("--rules", str(path))
    assert "No such file" in usage_error("--rules", str(tmp_path / "missing.toml"))


def test_a_shortened_option_is_an_error(usage_error, tmp_path):
    path = tmp_path / "rules.toml"
    path.write_text(RULE)
    assert "unrecognized arguments: --rule" in usage_error("--rule", str(path))


def module(*args, **options):
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
    return subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "secretsniff", *args], text=True, timeout=60, env=env, **options
    )


def test_run_as_a_module():
    done = module("scan", "-", input=LEAK, capture_output=True)
    assert done.returncode == cli.EXIT_FOUND
    assert VALUE not in done.stdout + done.stderr


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_a_full_disk_is_not_a_pass(tmp_path):
    path = tmp_path / "leak.txt"
    path.write_text(LEAK)
    with open("/dev/full", "w") as full:
        done = module("scan", str(path), stdout=full, stderr=subprocess.PIPE)
    assert done.returncode == cli.EXIT_INCOMPLETE
    assert "cannot write the result: No space left on device" in done.stderr
    assert "Traceback" not in done.stderr
