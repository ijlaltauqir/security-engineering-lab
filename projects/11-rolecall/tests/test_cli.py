import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from accounts import example

from rolecall import __version__, cli

PROJECT = Path(__file__).parents[1]


@pytest.fixture(autouse=True)
def account(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("account.json").write_text(json.dumps(example()))


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin=b""):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main(arguments)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def start(*arguments, **options):
    """Run rolecall as an own program."""
    return subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "rolecall", *arguments],
        **{"stderr": subprocess.PIPE, "timeout": 60, "check": False} | options,
    )


def test_the_documented_exit_codes():
    # Scripts depend on these numbers. 1 is what Python says if a program crashes.
    assert (cli.EXIT_OK, cli.EXIT_USAGE, cli.EXIT_INCOMPLETE) == (0, 2, 3)


def test_show(run):
    code, out, err = run("show", "account.json")
    assert (code, err) == (0, "")
    assert out.startswith("account 123456789012: 4 users")


def test_standard_input(run):
    # So the file never has to be on the disk: aws ... | rolecall show -
    from_file = run("show", "account.json")
    assert run("show", "-", stdin=Path("account.json").read_bytes()) == from_file
    # If aws has failed, nothing comes through the pipe.
    code, out, err = run("show", "-")
    assert (code, out) == (3, "")
    assert err.startswith("rolecall: cannot use '-': not valid JSON")


def test_a_part_of_an_account_prints_nothing(run):
    Path("part.json").write_text(json.dumps(example() | {"NextToken": "x"}))
    code, out, err = run("show", "part.json")
    assert (code, out) == (3, "")
    assert err == (
        "rolecall: cannot use 'part.json': this is only a part of the account. Save it again "
        "without --max-items and --no-paginate\n"
    )


def test_a_file_that_is_cut_off_anywhere_prints_nothing(run):
    whole = Path("account.json").read_bytes()
    for length in range(0, len(whole), 97):
        code, out, _ = run("show", "-", stdin=whole[:length])
        assert (code, out) == (3, "")


def test_a_warning_is_not_a_success(run):
    Path("no-roles.json").write_text(json.dumps(example() | {"RoleDetailList": []}))
    code, out, err = run("show", "no-roles.json")
    assert code == 3
    assert out.startswith("account 123456789012: 4 users, 2 groups, 0 roles")
    assert err.count("rolecall: warning: policy ") == err.count("\n") == 2


def test_files_that_cannot_be_read(run):
    for name, reason in [("missing", "No such file or directory"), (".", "Is a directory")]:
        code, out, err = run("show", name)
        assert (code, out) == (3, "")
        assert err == f"rolecall: cannot read '{name}': {reason}\n"


def test_a_file_that_is_too_large(run, monkeypatch):
    size = Path("account.json").stat().st_size
    monkeypatch.setattr(cli, "LARGEST_FILE", size)
    assert run("show", "account.json")[0] == 0
    monkeypatch.setattr(cli, "LARGEST_FILE", size - 1)
    for arguments in [("show", "account.json"), ("show", "-")]:
        code, out, err = run(*arguments, stdin=Path("account.json").read_bytes())
        assert (code, out) == (3, "")
        assert f"more than {size - 1:,} bytes" in err


def test_an_error_is_one_line_for_the_terminal(run):
    Path("evil.json").write_text('{"a\\n\\u001b[2J": 1, "a\\n\\u001b[2J": 2}')
    _, _, err = run("show", "evil.json")
    assert err == (
        r"rolecall: cannot use 'evil.json': 'a\n\x1b[2J' is there twice in the same object" + "\n"
    )


def test_usage_errors(run, capsys):
    for arguments in [
        (),
        ("show",),
        ("show", "a", "b"),
        ("unknown",),
        ("--vers",),
        ("show", "--hel"),
    ]:
        with pytest.raises(SystemExit) as caught:
            run(*arguments)
        assert caught.value.code == cli.EXIT_USAGE
        assert "usage: rolecall" in capsys.readouterr().err


def test_version(run, capsys):
    with pytest.raises(SystemExit) as caught:
        run("--version")
    assert caught.value.code == 0
    assert capsys.readouterr().out == f"{__version__}\n"


def test_a_terminal_that_knows_only_ascii():
    raw = example()
    raw["UserDetailList"][0]["UserPolicyList"] = [
        {
            "PolicyName": "für-zoë",
            "PolicyDocument": raw["Policies"][0]["PolicyVersionList"][0]["Document"],
        }
    ]
    Path("account.json").write_text(json.dumps(raw))
    done = start(
        "show",
        "account.json",
        stdout=subprocess.PIPE,
        env=os.environ | {"PYTHONIOENCODING": "ascii"},
    )
    assert (done.returncode, done.stderr) == (0, b"")
    assert rb"f\xfcr-zo\xeb" in done.stdout


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="only Linux has /dev/full")
def test_a_full_disk_is_an_error():
    with open("/dev/full", "wb") as full:
        done = start("show", "account.json", stdout=full)
    assert done.returncode == 3
    assert done.stderr == b"rolecall: cannot write the result: No space left on device\n"


@pytest.mark.parametrize(
    ("closed", "message"),
    [
        (">&-", b"rolecall: cannot write the result: standard output is closed\n"),
        ("<&-", b"rolecall: cannot use '-': standard input is closed\n"),
    ],
)
def test_a_closed_stream_is_an_error(closed, message):
    done = subprocess.run(  # noqa: S603  the command is fixed
        ["/bin/sh", "-c", f'"$0" -m rolecall show - {closed}', sys.executable],
        input=b"",
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (3, b"", message)


def test_a_closed_standard_error_does_not_write_into_the_result():
    Path("account.json").write_text(json.dumps(example() | {"New": 1}))
    done = subprocess.run(
        ["/bin/sh", "-c", '"$0" -m rolecall show account.json 2>&-', sys.executable],
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 3
    assert b"warning" not in done.stdout


def test_a_very_deep_file_is_an_error_and_not_a_crash():
    Path("deep.json").write_bytes(b'{"a":' * 1_000_000)
    done = start("show", "deep.json", stdout=subprocess.PIPE)
    assert (done.returncode, done.stdout) == (3, b"")
    assert b"too many brackets inside each other" in done.stderr


def test_the_readme_shows_the_real_output(run):
    readme = (PROJECT / "README.md").read_text()
    _, out, _ = run("show", "account.json")
    shown = re.search(
        r"^\$ rolecall show account\.json\n(.*?)^```", readme, re.DOTALL | re.MULTILINE
    )
    assert shown is not None
    assert shown[1] == out
