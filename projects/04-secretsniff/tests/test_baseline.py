"""The list of known secrets: the file, and what scan and history do with it."""

import hashlib
import hmac
import json
import os

import pytest
from fakes import CASE_IDS, CASES, generic_value, seeded

from secretsniff import baseline as baseline_module
from secretsniff import cli
from secretsniff.baseline import BaselineError, load_baseline, new_baseline
from secretsniff.report import EXIT_FOUND, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE

VALUES = [generic_value(seeded(number)) for number in range(3)]
LEAKS = [f'password = "{value}"\n' for value in VALUES]
FILE = "known.json"
SLOW = baseline_module.SCRYPT


@pytest.fixture(autouse=True)
def fast_hash(monkeypatch):
    """The same code with cheap settings. The real ones would need more than half a minute."""
    monkeypatch.setattr(baseline_module, "SCRYPT", {"n": 2, "r": 1, "p": 1})


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    """Run a command on tmp_path. Returns the exit code, the places of the secrets, and stderr."""
    monkeypatch.chdir(tmp_path)

    def _run(command, *options, folder="."):
        code = cli.main([command, folder, *options])
        captured = capsys.readouterr()
        assert not any(value in captured.out + captured.err for value in VALUES)
        places = [line.split(": Password")[0] for line in captured.out.splitlines()]
        return code, places, captured.err.splitlines()

    return _run


@pytest.fixture
def usage_error(run, capsys):
    def _usage_error(*arguments):
        with pytest.raises(SystemExit) as stopped:
            run(*arguments)
        assert stopped.value.code == EXIT_USAGE
        captured = capsys.readouterr()
        assert captured.out == ""
        return captured.err

    return _usage_error


@pytest.fixture
def known(tmp_path):
    """Read the entries of the baseline."""
    return lambda: json.loads((tmp_path / FILE).read_text())["known"]


# --- the way it is used ---


def test_only_new_secrets_are_reported(run, write, known):
    write("old.env", LEAKS[0])
    code, places, err = run("scan", "--write-baseline", FILE)
    # The exit code stays 1. Otherwise this option would turn every build green.
    assert (code, places) == (EXIT_FOUND, ["./old.env:1:13"])
    assert err[0] == "secretsniff: wrote known.json, known secrets: 1"
    assert [(entry["path"], entry["rule"]) for entry in known()] == [("old.env", "generic-secret")]

    code, places, err = run("scan", "--baseline", FILE)
    assert (code, places) == (EXIT_OK, [])
    assert err[-1].endswith("secrets 0, known 1")

    write("new.env", LEAKS[1])
    code, places, err = run("scan", "--baseline", FILE)
    assert (code, places) == (EXIT_FOUND, ["./new.env:1:13"])
    assert err[-1].endswith("secrets 1, known 1")
    assert run("scan")[1] == ["./new.env:1:13", "./old.env:1:13"]


def test_a_known_secret_may_move_in_its_file(run, write):
    write("a", LEAKS[0])
    run("scan", "--write-baseline", FILE)
    write("a", f"new\n\n  {LEAKS[0]}")
    assert run("scan", "--baseline", FILE)[0] == EXIT_OK


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a", LEAKS[1]),  # another secret in the same line of the same file
        ("a", LEAKS[0].replace("\n", LEAKS[1])),
        ("b", LEAKS[0]),  # the known secret in another file, such as the settings of a server
        ("folder/a", LEAKS[0]),
    ],
)
def test_everything_else_is_new(run, write, name, content):
    write("a", LEAKS[0])
    run("scan", "--write-baseline", FILE)
    write(name, content)
    code, places, _ = run("scan", "--baseline", FILE)
    assert code == EXIT_FOUND
    assert len(places) == 1
    assert places[0].startswith(f"./{name}:1:")


def test_another_rule_is_new(run, write, tmp_path):
    write("a", LEAKS[0])
    run("scan", "--write-baseline", FILE)
    path = tmp_path / FILE
    path.write_text(path.read_text().replace("generic-secret", "url-password"))
    assert run("scan", "--baseline", FILE)[0] == EXIT_FOUND


@pytest.mark.parametrize("folder", ["src", "src/", "./src/../src", "absolute"])
def test_the_paths_start_at_the_scanned_folder(run, write, known, tmp_path, folder):
    write("src/deep/a", LEAKS[0])
    folder = str(tmp_path / "src") if folder == "absolute" else folder
    run("scan", "--write-baseline", FILE, folder=folder)
    assert [entry["path"] for entry in known()] == ["deep/a"]
    assert run("scan", "--baseline", FILE, folder="src")[0] == EXIT_OK
    # From another folder on, the path is another one. That gives a report, never silence.
    assert run("scan", "--baseline", FILE)[0] == EXIT_FOUND


def test_a_secret_that_is_gone_is_said(run, write):
    write("a", LEAKS[0])
    write("b", LEAKS[1])
    run("scan", "--write-baseline", FILE)
    write("a", "clean\n")
    code, _, err = run("scan", "--baseline", FILE)
    assert code == EXIT_OK
    assert err[0] == "secretsniff: the baseline has known secrets that are not here: 1"


def test_an_update_changes_only_what_is_new(run, write, known, tmp_path):
    # Somebody has to review this file. If every hash was new, nobody could see the new entry.
    write("a", LEAKS[0])
    write("b", LEAKS[1])
    run("scan", "--write-baseline", FILE)
    old = known()
    write("a", "clean\n")
    write("c", LEAKS[2])
    run("scan", "--write-baseline", FILE)
    assert known()[0] == old[1]
    assert [entry["path"] for entry in known()] == ["b", "c"]
    before = (tmp_path / FILE).read_bytes()
    run("scan", "--write-baseline", FILE)
    assert (tmp_path / FILE).read_bytes() == before


def test_a_clean_folder_gives_an_empty_list(run, write, known):
    write("a")
    assert run("scan", "--write-baseline", FILE)[0] == EXIT_OK
    assert known() == []
    write("a", LEAKS[0])
    assert run("scan", "--baseline", FILE)[0] == EXIT_FOUND


def test_a_scan_with_a_problem_writes_no_baseline(run, write, tmp_path):
    write("a", LEAKS[0])
    write("large", b"a" * 1_000_001)
    code, _, err = run("scan", "--write-baseline", FILE, "--max-size", "1")
    assert code == EXIT_INCOMPLETE
    assert "the baseline was not written, because the scan is not complete" in err[1]
    assert not (tmp_path / FILE).exists()


def test_a_baseline_that_cannot_be_written(run, write):
    write("a")
    code, _, err = run("scan", "--write-baseline", "missing/known.json")
    assert code == EXIT_INCOMPLETE
    assert err[0] == "secretsniff: cannot write missing/known.json: No such file or directory"


# --- history ---


def test_one_file_for_history_and_scan(run, write, commit, git, known):
    write("a", LEAKS[0])
    commit()
    git("mv", "a", "b")  # history reports a secret once, but the list must have both files
    commit(f"add {LEAKS[1]}")
    code, places, _ = run("history", "--write-baseline", FILE)
    assert (code, len(places)) == (EXIT_FOUND, 2)
    assert [entry["path"] for entry in known()] == ["<commit message>", "a", "b"]
    code, places, err = run("history", "--baseline", FILE)
    assert (code, places) == (EXIT_OK, [])
    assert err[-1].endswith("secrets 0, known 2")
    assert run("scan", "--baseline", FILE)[:2] == (EXIT_OK, [])


@pytest.mark.parametrize("folder", ["src", "absolute"])
def test_the_paths_of_history_start_at_the_top_of_the_repository(
    run, write, commit, known, tmp_path, folder
):
    write("src/a", LEAKS[0])
    commit()
    folder = str(tmp_path) if folder == "absolute" else folder
    run("history", "--write-baseline", FILE, folder=folder)
    assert [entry["path"] for entry in known()] == ["src/a"]
    assert run("history", "--baseline", FILE)[0] == EXIT_OK


def test_a_known_secret_is_reported_when_it_comes_to_another_file(run, write, commit):
    # Without a baseline only the first place counts. But this one is known, so it must not
    # hide the second one.
    write("test.env", LEAKS[0])
    commit()
    run("scan", "--write-baseline", FILE)
    write("server.env", LEAKS[0])
    guilty = commit()
    code, places, err = run("history", "--baseline", FILE)
    assert (code, places) == (EXIT_FOUND, [f"{guilty[:12]}:server.env:1:13"])
    assert err[-1].endswith("secrets 1, known 1")


# --- what somebody can learn from the file ---


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_the_file_has_no_part_of_a_secret(run, write, tmp_path, rule_id, number, fake):
    before, secret, after = fake(seeded(number))
    write("a", before + secret + after)
    name = f"token={VALUES[0]} rest"
    write(name)
    run("scan", "--write-baseline", FILE)
    content = (tmp_path / FILE).read_text()
    assert rule_id in content
    assert '"token=[redacted]"' in content
    for hidden in (secret, VALUES[0]):
        random_part = hidden[-20:]
        for start in range(len(random_part) - 7):
            assert random_part[start : start + 8] not in content
    # The list is committed, so the next scan reads it too.
    assert run("scan", "--baseline", FILE)[:2] == (EXIT_OK, [])


def test_the_hash_is_slow_and_has_a_salt(run, write, known, tmp_path, monkeypatch):
    monkeypatch.setattr(baseline_module, "SCRYPT", SLOW)
    write("a", LEAKS[0])
    run("scan", "--write-baseline", FILE)
    salt = bytes.fromhex(json.loads((tmp_path / FILE).read_text())["salt"])
    # The fast steps alone must not be in the file, because they are easy to guess.
    fast = hmac.digest(salt, VALUES[0].encode(), "sha256")
    assert fast.hex() != known()[0]["hash"]
    expected = hashlib.scrypt(fast, salt=salt, n=16384, r=8, p=5, dklen=32)
    assert known()[0]["hash"] == expected.hex()
    assert len(salt) == 16
    # Another file has another salt. So nobody can see that two projects have the same password.
    run("scan", "--write-baseline", "other.json")
    assert json.loads((tmp_path / "other.json").read_text())["salt"] != salt.hex()


def test_the_slow_hash_runs_once_for_each_secret(run, write, monkeypatch):
    calls = []
    real = hashlib.scrypt
    monkeypatch.setattr(
        hashlib, "scrypt", lambda *args, **options: calls.append(args) or real(*args, **options)
    )
    for name in "abc":
        write(name, LEAKS[0] * 50)
    run("scan", "--write-baseline", FILE)
    assert len(calls) == 1
    write("d", "".join(LEAKS))  # not in the list, so nothing has to be compared
    run("scan", "--baseline", FILE)
    assert len(calls) == 2


# --- the file itself, strictly ---


GOOD = {
    "version": 1,
    "salt": "ab" * 16,
    "known": [{"path": "a", "rule": "generic-secret", "hash": "cd" * 32}],
}


def entry(**changes):
    return {**GOOD, "known": [GOOD["known"][0], {**GOOD["known"][0], **changes}]}


def test_a_good_file(tmp_path):
    path = tmp_path / FILE
    path.write_text(json.dumps(GOOD))
    loaded = load_baseline(str(path))
    assert loaded.salt == b"\xab" * 16
    assert [tuple(item) for item in loaded.entries] == [("a", "generic-secret", "cd" * 32)]


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must have exactly these names: version, salt, known"),
        ({}, "must have exactly these names: version, salt, known"),
        ({**GOOD, "more": 1}, "must have exactly these names"),
        ({**GOOD, "version": 2}, "version must be 1"),
        ({**GOOD, "version": True}, "version must be 1"),
        ({**GOOD, "version": "1"}, "version must be 1"),
        ({**GOOD, "salt": ""}, "salt must be 16 bytes in hex"),
        ({**GOOD, "salt": "ab" * 15}, "salt must be 16 bytes in hex"),
        ({**GOOD, "salt": "xy" * 16}, "salt must be 16 bytes in hex"),
        ({**GOOD, "salt": "ab" * 16 + "\n"}, "salt must be 16 bytes in hex"),
        ({**GOOD, "salt": 5}, "salt must be 16 bytes in hex"),
        ({**GOOD, "known": {}}, "known must be a list"),
        ({**GOOD, "known": ["a"]}, "entry 1 must have exactly these names: path, rule, hash"),
        ({**GOOD, "known": [{"path": "a"}]}, "entry 1 must have exactly these names"),
        (entry(note="x"), "entry 2 must have exactly these names"),
        (entry(path=""), "entry 2: path, rule and hash must be texts, and not empty"),
        (entry(path=None), "entry 2: path, rule and hash must be texts"),
        (entry(rule=["generic-secret"]), "entry 2: path, rule and hash must be texts"),
        (entry(hash="cd" * 31), "entry 2: hash must be 32 bytes in hex"),
        (entry(hash="CD" * 32), "entry 2: hash must be 32 bytes in hex"),
        (entry(hash="*"), "entry 2: hash must be 32 bytes in hex"),
    ],
)
@pytest.mark.parametrize("read", [load_baseline, new_baseline])
def test_everything_unknown_is_an_error(tmp_path, document, message, read):
    path = tmp_path / FILE
    path.write_text(json.dumps(document))
    with pytest.raises(BaselineError) as raised:
        read(str(path))
    assert message in str(raised.value)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"{",
        b"\xff\xfe\xfd",
        b"[" * 200_000,
        b"<<<<<<< HEAD\n",  # a merge conflict that nobody solved
    ],
)
def test_no_json(run, usage_error, write, tmp_path, content):
    write("a", LEAKS[0])
    write(FILE, content)
    assert "is not valid JSON" in usage_error("scan", "--baseline", FILE)
    # It can be any file. It must not be lost because of a wrong name.
    assert "is not valid JSON" in usage_error("scan", "--write-baseline", FILE)
    assert (tmp_path / FILE).read_bytes() == content


@pytest.mark.parametrize("command", ["scan", "history"])
def test_a_missing_baseline_is_an_error(usage_error, command):
    assert "cannot read 'known.json': No such file" in usage_error(command, "--baseline", FILE)


def test_a_folder_or_a_dead_link_is_no_baseline(usage_error, tmp_path):
    os.mkdir(tmp_path / "folder")
    (tmp_path / "link").symlink_to("missing")
    assert "Is a directory" in usage_error("scan", "--write-baseline", "folder")
    assert "No such file" in usage_error("scan", "--write-baseline", "link")


def test_both_options_together_are_an_error(usage_error, run, write):
    write("a")
    run("scan", "--write-baseline", FILE)
    message = usage_error("scan", "--baseline", FILE, "--write-baseline", FILE)
    assert "not allowed with argument" in message
