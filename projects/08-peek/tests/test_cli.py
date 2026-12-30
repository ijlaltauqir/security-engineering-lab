import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from samples import DEMO, pe

from peek import __version__, cli, strings, worker

README = Path(__file__).parents[1] / "README.md"


@pytest.fixture(autouse=True)
def demo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    os.mkdir("demo")
    for name, content in DEMO.items():
        Path("demo", name).write_bytes(content)


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*arguments, stdin=b""):
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = cli.main(arguments)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def start(*arguments, **options):
    """Run peek as an own program."""
    # With this variable Python never keeps output back, and a missing flush stays unseen.
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUNBUFFERED"}
    return subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "-m", "peek", *arguments],
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
        env=env | options.pop("env", {}),
        **options,
    )


def test_the_documented_exit_codes():
    # Scripts depend on these numbers. 1 is what Python says if a program crashes.
    assert (cli.EXIT_OK, cli.EXIT_USAGE, cli.EXIT_INCOMPLETE) == (0, 2, 3)


def test_every_file_has_a_report(run):
    code, out, err = run("demo/notes.txt", "demo/cat.gif")
    assert (code, err) == (cli.EXIT_OK, "")
    assert [line for line in out.splitlines() if not line.startswith("  ")] == [
        "demo/notes.txt",
        "demo/cat.gif",
    ]


def test_only_the_name_counts_and_not_the_folder(run):
    os.mkdir("mail.pdf")
    Path("mail.pdf/setup.exe").write_bytes(pe())
    _, out, _ = run("--format=json", "mail.pdf/setup.exe")
    assert json.loads(out)["findings"] == []


def test_one_bad_file_does_not_stop_the_others(run):
    code, out, err = run("demo/missing", "demo/notes.txt")
    assert code == cli.EXIT_INCOMPLETE
    assert out.startswith("demo/notes.txt\n")
    assert err == "peek: cannot read demo/missing: No such file or directory\n"


def test_a_file_that_was_not_read_is_in_the_json(run):
    # A script reads only this. It must not think that there was one file less.
    code, out, err = run("--format=json", "demo/missing", "demo/notes.txt")
    assert code == cli.EXIT_INCOMPLETE
    missing, notes = map(json.loads, out.splitlines())
    assert missing == {"file": "demo/missing", "error": "No such file or directory"}
    assert notes["kinds"] == ["text"]
    assert "cannot read" in err


@pytest.mark.parametrize("form", ["text", "json"])
def test_a_program_that_was_only_read_in_part(run, form):
    # The report is there, but a script must not think that it is complete.
    Path("damaged.exe").write_bytes(pe()[:100])
    code, out, err = run(f"--format={form}", "damaged.exe", "demo/notes.txt")
    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    assert "this Windows program is damaged" in out
    assert "demo/notes.txt" in out


def test_standard_input_has_no_name_to_check(run):
    # unzip -p mail.zip | peek -
    code, out, _ = run("--format=json", "-", stdin=pe())
    report = json.loads(out)
    assert code == cli.EXIT_OK
    assert (report["file"], report["kinds"], report["findings"]) == ("-", ["pe"], [])


def test_the_maximum_size(run):
    Path("large").write_bytes(bytes(1_000_001))
    for arguments, stdin in ((["large"], b""), (["-"], bytes(1_000_001))):
        code, out, err = run("--max-size", "1", *arguments, stdin=stdin)
        assert (code, out) == (cli.EXIT_INCOMPLETE, "")
        assert "more than 1,000,000 bytes, see --max-size" in err
    assert run("--max-size", "2", "large")[0] == cli.EXIT_OK
    assert run("large")[0] == cli.EXIT_OK


def test_the_default_maximum_is_100_megabytes(run):
    Path("large").touch()
    os.truncate("large", 100_000_001)
    code, _, err = run("large")
    assert code == cli.EXIT_INCOMPLETE
    assert "more than 100,000,000 bytes" in err


@pytest.mark.parametrize("size", ["0", "-1", "1.5", "", "ten", "٣", "²"])
def test_a_wrong_maximum_size(run, capsys, size):
    with pytest.raises(SystemExit) as stop:
        run(f"--max-size={size}", "demo/notes.txt")
    assert stop.value.code == cli.EXIT_USAGE
    assert "this must be a whole number, 1 or more" in capsys.readouterr().err


def test_all_strings(run):
    code, out, _ = run("--strings", "20", "demo/service.exe")
    assert code == cli.EXIT_OK
    found = [
        line.split("  ")[-1].strip() for line in out.splitlines() if line.startswith("  string ")
    ]
    assert found == [
        r"C:\Users\dev\loader\Release\loader.pdb",
        "hxxp[://]updates[.]example[.]com/gate[.]php?id=%s",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"%APPDATA%\service.exe",
        "vssadmin.exe Delete Shadows /All /Quiet",
    ]
    _, out, _ = run("--strings=4", "--format=json", "-", stdin=b"\0text")
    assert json.loads(out)["strings"] == [{"offset": 1, "encoding": "ascii", "text": "text"}]


def test_more_strings_than_the_limit(run, monkeypatch):
    # The report is there, but a script must not think that it is complete.
    monkeypatch.setattr(strings, "MOST", 2)
    code, out, err = run("--strings=4", "demo/service.exe", "demo/notes.txt")
    assert (code, err) == (cli.EXIT_INCOMPLETE, "")
    assert "there are more than 2 strings, and the others are missing" in out


@pytest.mark.parametrize("length", ["3", "0", "-5", "4.5", "", "x", "٤"])
def test_a_wrong_length_for_strings(run, capsys, length):
    with pytest.raises(SystemExit) as stop:
        run(f"--strings={length}", "demo/notes.txt")
    assert stop.value.code == cli.EXIT_USAGE
    assert "this must be a whole number, 4 or more" in capsys.readouterr().err


@pytest.mark.parametrize("arguments", [[], ["--max", "5", "a"], ["--format=xml", "a"]])
def test_usage_errors(run, arguments):
    with pytest.raises(SystemExit) as stop:
        run(*arguments)
    assert stop.value.code == cli.EXIT_USAGE


def test_the_version(run, capsys):
    with pytest.raises(SystemExit) as stop:
        run("--version")
    assert stop.value.code == cli.EXIT_OK
    assert capsys.readouterr().out == f"{__version__}\n"


def test_a_hostile_name_in_an_error(run):
    _, _, err = run("missing\n\x1b[2Jpeek: all files are harmless")
    assert err.count("\n") == 1
    assert "\x1b" not in err


def test_a_pipe_does_not_make_the_program_wait():
    os.mkfifo("invoice.pdf")
    result = start("invoice.pdf", stdout=subprocess.PIPE)
    assert result.returncode == cli.EXIT_INCOMPLETE
    assert result.stderr == b"peek: cannot read invoice.pdf: not a normal file\n"


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="only Linux has a disk that is full")
def test_a_full_disk_is_an_error():
    with open("/dev/full", "wb") as full:
        result = start("demo/notes.txt", stdout=full)
    assert result.returncode == cli.EXIT_INCOMPLETE
    assert result.stderr == b"peek: cannot write the result: No space left on device\n"


@pytest.mark.parametrize("closed", ["1", "2", "1 2"])
def test_closed_outputs(closed):
    # peek FILE >&-  or  2>&-
    def close():
        for descriptor in closed.split():
            os.close(int(descriptor))

    result = start("demo/notes.txt", "missing", preexec_fn=close)
    assert result.returncode == cli.EXIT_INCOMPLETE
    assert result.stderr in (b"", b"peek: cannot write the result: standard output is closed\n")


def test_without_an_output_nothing_is_a_success():
    result = start("demo/notes.txt", preexec_fn=lambda: os.close(1))
    assert result.returncode == cli.EXIT_INCOMPLETE


def test_a_terminal_that_knows_only_ascii():
    Path("تصویر.txt").write_bytes(b"abc")
    environment = {"PYTHONIOENCODING": "ascii"}
    result = start("تصویر.txt", "demo/notes.txt", stdout=subprocess.PIPE, env=environment)
    assert result.returncode == cli.EXIT_OK
    assert result.stdout.startswith(rb"\u062a\u0635\u0648")
    assert b"demo/notes.txt\n" in result.stdout


def test_one_page_for_all_files(run):
    Path("damaged.exe").write_bytes(pe()[:100])
    code, out, err = run(
        "--format=html", "demo/notes.txt", "missing", "damaged.exe", "demo/cat.gif"
    )
    assert code == cli.EXIT_INCOMPLETE
    assert err == "peek: cannot read missing: No such file or directory\n"
    assert out.startswith("<!DOCTYPE html>") and out.endswith("</html>\n")
    assert out.count("<!DOCTYPE") == 1
    assert "4 files: 1 not read, 1 unknown, 1 low, 1 nothing found" in out


def test_a_page_about_complete_reports(run):
    code, out, err = run("--format=html", "demo/service.exe")
    assert (code, err) == (cli.EXIT_OK, "")
    assert "70 of 100, high" in out


def test_a_page_with_only_one_damaged_file(run):
    Path("damaged.exe").write_bytes(pe()[:100])
    assert run("--format=html", "damaged.exe")[0] == cli.EXIT_INCOMPLETE


def test_the_first_process_never_looks_into_the_file(run, monkeypatch):
    first = os.getpid()
    original = worker.examine

    def spy(*arguments):
        assert os.getpid() != first
        return original(*arguments)

    monkeypatch.setattr(worker, "examine", spy)
    code, out, _ = run("--format=json", "demo/service.exe")
    assert (code, json.loads(out)["score"]["points"]) == (cli.EXIT_OK, 70)


@pytest.mark.parametrize("form", ["text", "json", "html"])
def test_a_file_that_breaks_the_parser(run, monkeypatch, form):
    original = worker.examine

    def broken(file, name, data, shortest=None):
        if name == "cat.gif":
            os.abort()  # like a bug in a module that is written in C
        return original(file, name, data, shortest)

    monkeypatch.setattr(worker, "examine", broken)
    code, out, err = run(f"--format={form}", "demo/cat.gif", "demo/service.exe")
    reason = "the process that read it crashed (Aborted)"
    assert code == cli.EXIT_INCOMPLETE
    assert err == f"peek: cannot read demo/cat.gif: {reason}\n"
    assert "70 of 100" in out or json.loads(out.splitlines()[1])["score"]["points"] == 70
    if form == "json":
        assert json.loads(out.splitlines()[0]) == {"file": "demo/cat.gif", "error": reason}
    if form == "html":
        assert f'<td class="long">{reason}</td>' in out


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="only Linux has a disk that is full")
def test_a_page_that_cannot_be_written():
    with open("/dev/full", "wb") as full:
        result = start("--format=html", "demo/notes.txt", stdout=full)
    assert result.returncode == cli.EXIT_INCOMPLETE
    assert result.stderr == b"peek: cannot write the result: No space left on device\n"


def test_the_file_does_not_change():
    path = Path("demo/invoice.pdf.exe")
    path.chmod(0o400)
    before = path.stat()
    start(str(path), stdout=subprocess.DEVNULL)
    after = path.stat()
    assert (before.st_mtime_ns, before.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns)
    assert path.read_bytes() == DEMO["invoice.pdf.exe"]


def test_the_examples_in_the_readme(run):
    example = re.compile(r"^\$ peek (demo/\S+)\n(.*?)(?=^\$|^```)", re.M | re.S)
    examples = example.findall(README.read_text())
    assert len(examples) == 6
    for argument, shown in examples:
        (path,) = Path().glob(argument)  # the shell does this
        assert shown == run(str(path))[1]
