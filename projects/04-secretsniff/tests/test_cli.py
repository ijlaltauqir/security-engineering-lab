import io
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import CASE_IDS, CASES, generic_value, seeded

from secretsniff import __version__, cli
from secretsniff.baseline import new_baseline
from secretsniff.report import EXIT_FOUND, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE
from secretsniff.tree import Listing

VALUE = generic_value(seeded(1))
LEAK = f'debug = false\npassword = "{VALUE}"\n'
WHAT = r"Password, token or key with a random value \(generic-secret\), entropy \d\.\d"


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
        assert stopped.value.code == EXIT_USAGE
        captured = capsys.readouterr()
        assert captured.out == ""
        return captured.err

    return _usage_error


@pytest.mark.parametrize("stdin", [False, True])
def test_a_secret_is_reported(run, tmp_path, stdin):
    code, out, err = run(LEAK, stdin=stdin)
    assert code == EXIT_FOUND
    name = "<stdin>" if stdin else f"{tmp_path}/input.txt"
    assert re.fullmatch(f"{re.escape(name)}:2:13: {WHAT}\n", out)
    assert err == "secretsniff: files 1, binary 0, lines 2, rules 10, secrets 1\n"


@pytest.mark.parametrize(
    ("content", "lines"), [("", 0), ("a", 1), ("a\n", 1), ("a\nb", 2), ("\n\n", 2)]
)
def test_a_clean_text(run, content, lines):
    code, out, err = run(content)
    assert (code, out) == (EXIT_OK, "")
    assert f"lines {lines}, rules 10, secrets 0" in err


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_no_part_of_the_secret_is_printed(run, rule_id, number, fake):
    before, secret, after = fake(seeded(number))
    code, out, err = run(before + secret + after)
    assert code == EXIT_FOUND
    assert rule_id in out
    random_part = secret[-12:]  # without the prefix, which is the same for everybody
    for start in range(len(random_part) - 3):
        assert random_part[start : start + 4] not in out + err


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32", "utf-8-sig"])
def test_a_secret_in_another_encoding(run, encoding):
    code, out, err = run(LEAK.encode(encoding))
    assert code == EXIT_FOUND
    assert ":2:13: " in out
    assert "binary 0" in err


@pytest.mark.parametrize("encoding", ["latin-1", "cp1252", "utf-8", "utf-8-sig"])
def test_other_encodings_do_not_hide_a_secret(run, encoding):
    code, out, _ = run(f'name = "Zoë"; password = "{VALUE}"'.encode(encoding))
    assert code == EXIT_FOUND
    assert ":1:27: " in out


def test_a_binary_file_is_scanned_and_counted(run):
    code, _, err = run(b"\x7fELF\0\0\0" + LEAK.encode() + b"\0\xff\xfe")
    assert code == EXIT_FOUND
    assert "files 1, binary 1" in err


def test_a_file_that_cannot_be_read(capsys, tmp_path):
    assert cli.main(["scan", str(tmp_path / "missing")]) == EXIT_INCOMPLETE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"cannot scan {tmp_path}/missing: No such file or directory" in captured.err
    assert "files 0" in captured.err


@pytest.mark.parametrize("stdin", [False, True])
def test_a_text_that_is_too_large_is_not_a_clean_text(run, stdin):
    # The secret is at the start. But half a scan must not look like a whole one.
    content = LEAK.ljust(1_000_001)
    code, out, err = run(content, "--max-size", "1", stdin=stdin)
    assert (code, out) == (EXIT_INCOMPLETE, "")
    assert "more than 1,000,000 bytes, see --max-size" in err
    code, _, _ = run(content[:-1], "--max-size", "1", stdin=stdin)
    assert code == EXIT_FOUND
    # The normal limit is 10 MB.
    assert run(LEAK.ljust(10_000_000), stdin=stdin)[0] == EXIT_FOUND
    assert run(LEAK.ljust(10_000_001), stdin=stdin)[0] == EXIT_INCOMPLETE


@pytest.mark.parametrize("size", ["0", "-1", "1001", "1.5", "", "ten", "\N{SUPERSCRIPT TWO}"])
def test_a_wrong_size(usage_error, size):
    assert "must be a whole number from 1 to 1000" in usage_error(f"--max-size={size}")


# --- the comment that allows a secret ---


ALLOWED = f'password = "{VALUE}"  # secretsniff:allow generic-secret, only for tests\n'


@pytest.mark.parametrize("stdin", [False, True])
def test_an_allowed_secret_is_counted_but_not_reported(run, stdin):
    code, out, err = run(ALLOWED, stdin=stdin)
    assert (code, out) == (EXIT_OK, "")
    assert err.endswith("secrets 0, allowed 1\n")
    # The comment is a part of the scanned code. So whoever wrote the code decides about it.
    code, out, err = run(ALLOWED, "--no-allow", stdin=stdin)
    assert code == EXIT_FOUND
    assert ":1:13: " in out
    assert err.endswith("secrets 1\n")


def test_one_comment_does_not_allow_the_next_line(run):
    code, out, err = run(ALLOWED + LEAK)
    assert code == EXIT_FOUND
    assert ":3:13: " in out
    assert err.endswith("secrets 1, allowed 1\n")


# --- folders ---


@pytest.fixture
def scan(monkeypatch, capsys, tmp_path):
    """Run scan on tmp_path, which is also the current folder."""
    monkeypatch.chdir(tmp_path)

    def _scan(*options, folder="."):
        code = cli.main(["scan", folder, *options])
        captured = capsys.readouterr()
        return code, captured.out.splitlines(), captured.err.splitlines()

    return _scan


def test_a_folder(scan, write):
    write("b/leak.env", LEAK)
    write("a.py", f"\n\ntoken = '{VALUE}'\n")
    write("clean.txt", "nothing\n")
    code, out, err = scan()
    assert code == EXIT_FOUND
    assert re.fullmatch(f"\\./a\\.py:3:10: {WHAT}\n\\./b/leak\\.env:2:13: {WHAT}", "\n".join(out))
    assert err == ["secretsniff: files 3, binary 0, lines 6, rules 10, secrets 2"]


def test_a_clean_folder(scan, write):
    write("clean.txt")
    assert scan()[:2] == (EXIT_OK, [])


def test_what_was_not_scanned_is_said(scan, write, git, tmp_path):
    write(".gitignore", ".env\n*.log\n")
    for name in (".env", "a.log", "docs/a.html"):
        write(name, LEAK)
    (tmp_path / "link").symlink_to(".env")
    code, out, err = scan("--ignore", "docs", "--ignore", "**/*.svg")
    assert (code, out) == (EXIT_OK, [])
    summary = [
        "secretsniff: not scanned: ignored by Git 2, --ignore 1, link 1",
        "secretsniff: files 1, binary 0, lines 2, rules 10, secrets 0",
    ]
    assert err == summary
    _, _, err = scan("--ignore", "docs", "--show-skipped")
    assert err == [
        "secretsniff: not scanned: ./.env: ignored by Git",
        "secretsniff: not scanned: ./a.log: ignored by Git",
        "secretsniff: not scanned: ./docs/a.html: --ignore",
        "secretsniff: not scanned: ./link: link",
        *summary,
    ]
    code, out, _ = scan("--no-gitignore")
    assert (code, len(out)) == (EXIT_FOUND, 3)


def test_a_folder_without_files_is_not_a_pass(scan, write, git, tmp_path):
    write(".gitignore", "build/\n")
    write("build/app.js", LEAK)
    code, out, err = scan(folder="build")
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert "secretsniff: cannot scan build: there is no file to scan" in err


def test_one_bad_file_does_not_stop_the_scan(scan, write):
    # Both facts matter. Exit code 3 wins, because there can be more secrets than these.
    write("a-large.sql", b"a" * 1_000_001)
    write("b.env", LEAK)
    code, out, err = scan("--max-size", "1")
    assert code == EXIT_INCOMPLETE
    assert len(out) == 1
    assert "secretsniff: cannot scan ./a-large.sql: more than 1,000,000 bytes" in err[0]
    assert scan("--max-size", "1", "--ignore", "*.sql")[0] == EXIT_FOUND
    write("b.env", "clean\n")
    assert scan("--max-size", "1")[0] == EXIT_INCOMPLETE


def test_a_file_that_goes_away_during_the_scan(scan, write, monkeypatch):
    write("a", LEAK)
    listing = Listing(files=["./a", "./gone"], problems=[("./closed", "Permission denied")])
    monkeypatch.setattr(cli, "list_files", lambda *args, **options: listing)
    code, out, err = scan()
    assert (code, len(out)) == (EXIT_INCOMPLETE, 1)
    assert err[:2] == [
        "secretsniff: cannot scan ./closed: Permission denied",
        "secretsniff: cannot scan ./gone: No such file or directory",
    ]


def test_a_repository_that_git_cannot_read(scan, write):
    write(".git/config", "broken\n")
    write("a", LEAK)
    code, out, err = scan()
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert err[0].startswith("secretsniff: cannot scan .: fatal: ")
    assert err[0].endswith(" --no-gitignore works without Git")
    assert scan("--no-gitignore")[0] == EXIT_FOUND


@pytest.mark.parametrize(
    "option",
    ["--no-gitignore", "--show-skipped", "--ignore=a", "--baseline=b", "--write-baseline=b"],
)
def test_an_option_without_effect_is_an_error(usage_error, monkeypatch, option):
    monkeypatch.setattr(cli, "load_baseline", new_baseline)  # there is no file to load
    assert f"{option.split('=')[0]} needs a folder" in usage_error(option)


def test_a_wrong_pattern(usage_error):
    assert "must be a path inside the scanned folder" in usage_error("--ignore", "../a")


# --- file names, which are chosen by whoever made the file ---


def test_a_file_name_cannot_fake_a_line_of_the_report(scan, write):
    write("a\nsecretsniff: files 9, secrets 0", LEAK)
    write("b\x1b[2K\x1b[1A\r", LEAK)
    write("::add-mask::c", LEAK)  # at the start of a line, this is a command for GitHub Actions
    (code, out, _) = scan()
    assert code == EXIT_FOUND
    assert [line.split(": Password")[0] for line in out] == [
        "./::add-mask::c:2:13",
        r"./a\nsecretsniff: files 9, secrets 0:2:13",
        r"./b\x1b[2K\x1b[1A\r:2:13",
    ]


def test_error_messages_have_the_same_protection(scan, write, tmp_path):
    write("a\x1b[2J", b"a" * 1_000_001)
    (tmp_path / "b\nc").symlink_to("a")
    _, _, err = scan("--max-size", "1", "--show-skipped")
    assert len(err) == 4
    assert err[0].startswith(r"secretsniff: cannot scan ./a\x1b[2J: ")
    assert err[1] == r"secretsniff: not scanned: ./b\nc: link"


@pytest.mark.parametrize("length", [36, 200])
def test_a_secret_in_a_file_name_is_found_but_not_printed(scan, write, tmp_path, length):
    # A rule may see only the start of a long value, so nothing behind it is printed either.
    value = generic_value(seeded(2), length)
    write(f"backup/token={value} rest", LEAK)
    (tmp_path / f"link-token={value}").symlink_to("missing")
    code, out, err = scan("--show-skipped")
    assert code == EXIT_FOUND
    assert re.fullmatch(rf"\./backup/token=\[redacted\]: in the file name: {WHAT}", out[0])
    assert re.fullmatch(rf"\./backup/token=\[redacted\]:2:13: {WHAT}", out[1])
    assert err[0] == "secretsniff: not scanned: ./link-token=[redacted]: link"
    assert err[-1].endswith("secrets 2")
    printed = "\n".join(out + err)
    assert not any(value[start : start + 4] in printed for start in range(length - 3))


def test_a_secret_behind_a_strange_character(scan, write):
    write(f"a\n\x1b-token={VALUE}")
    _, out, _ = scan()
    assert len(out) == 1
    assert out[0].startswith(r"./a\n\x1b-token=[redacted]: in the file name: ")


def test_a_secret_in_an_error_message(scan, monkeypatch):
    # Git repeats the name of a folder that it cannot open.
    message = f"git: could not open directory 'token={VALUE}'"
    listing = Listing(problems=[(".", message)])
    monkeypatch.setattr(cli, "list_files", lambda *args, **options: listing)
    _, _, err = scan()
    assert err[0] == "secretsniff: cannot scan .: git: could not open directory 'token=[redacted]"


def test_a_name_that_the_terminal_cannot_show(write, tmp_path):
    write("\N{SNOWMAN}/a", LEAK)
    (tmp_path / os.fsdecode(b"b-\xff")).write_text(LEAK)
    done = module("scan", ".", cwd=tmp_path, capture_output=True, output_encoding="ascii")
    assert done.returncode == EXIT_FOUND
    assert r"./\u2603/a:2:13" in done.stdout
    assert r"./b-\udcff:2:13" in done.stdout


# --- rules ---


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
    assert code == EXIT_FOUND
    assert out == f"{tmp_path}/input.txt:3:1: Demo key (demo-key), entropy 3.5\n"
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


def module(*args, output_encoding="utf-8", **options):
    # With PYTHONUNBUFFERED Python never keeps output back, and a missing flush stays unseen.
    env = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
    env["PYTHONIOENCODING"] = output_encoding
    return subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "secretsniff", *args], text=True, timeout=60, env=env, **options
    )


def test_the_version_and_a_missing_command(capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--version"])
    assert (stopped.value.code, capsys.readouterr().out) == (0, f"{__version__}\n")
    with pytest.raises(SystemExit) as stopped:
        cli.main([])
    assert stopped.value.code == EXIT_USAGE


def test_run_as_a_module():
    done = module("scan", "-", input=LEAK, capture_output=True)
    assert done.returncode == EXIT_FOUND
    assert VALUE not in done.stdout + done.stderr


@pytest.mark.parametrize(
    ("options", "code"),
    [
        (["scan", "clean"], 0),
        (["scan", "leak"], 1),
        (["scan", "leak", "--baseline", "known.json"], 0),
        (["scan", "leak", "--write-baseline", "new.json"], 1),
        (["scan", "leak", "--baseline", "missing.json"], 2),
        (["scan", "leak", "--unknown"], 2),
        (["scan", "missing"], 3),
        (["history", "leak"], 3),  # not a Git repository
    ],
)
@pytest.mark.parametrize("output", ["text", "sarif"])
def test_the_exit_codes(write, tmp_path, options, code, output):
    # As numbers, because the scripts of other people compare them with numbers.
    write("clean/a")
    write("leak/a", LEAK)
    module("scan", "leak", "--write-baseline", "known.json", cwd=tmp_path, capture_output=True)
    done = module(*options, "--format", output, cwd=tmp_path, capture_output=True)
    assert done.returncode == code
    assert "Traceback" not in done.stderr


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
def test_a_full_disk_is_not_a_pass(tmp_path):
    path = tmp_path / "leak.txt"
    path.write_text(LEAK)
    with open("/dev/full", "w") as full:
        done = module("scan", str(path), stdout=full, stderr=subprocess.PIPE)
    assert done.returncode == EXIT_INCOMPLETE
    assert "cannot write the result: No space left on device" in done.stderr
    assert "Traceback" not in done.stderr
