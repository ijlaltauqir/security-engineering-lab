"""The staged command and the pre-commit hook, with a real git."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import generic_value, seeded

from secretsniff import cli
from secretsniff.report import EXIT_FOUND, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE

VALUES = [generic_value(seeded(number)) for number in range(3)]
LEAKS = [f'password = "{value}"\n' for value in VALUES]
LEAK = LEAKS[0]
WHAT = r"Password, token or key with a random value \(generic-secret\), entropy \d\.\d"
HOOK = Path(__file__).parents[1] / "hooks" / "pre-commit"


@pytest.fixture
def staged(monkeypatch, capsys, tmp_path):
    """Run staged in tmp_path. Returns the exit code, the places of the secrets, and stderr."""

    def _staged(*options, folder="."):
        monkeypatch.chdir(tmp_path / folder)
        code = cli.main(["staged", *options])
        captured = capsys.readouterr()
        lines = captured.out.splitlines()
        assert all(re.search(f": {WHAT}$", line) for line in lines)
        assert not any(value in captured.out + captured.err for value in VALUES)
        return code, [re.split(f": {WHAT}", line)[0] for line in lines], captured.err.splitlines()

    return _staged


# --- which content counts ---


def test_the_staged_content_counts_and_not_the_folder(staged, write, git):
    write("a", LEAK)
    write("b", "clean\n")
    git("add", ".")
    write("a", "clean\n")
    write("b", LEAK)
    code, out, err = staged()
    assert (code, out) == (EXIT_FOUND, ["a:1:13"])
    assert err == ["secretsniff: files 2, binary 0, lines 2, rules 10, secrets 1"]


def test_only_files_that_the_commit_changes(staged, write, commit, git):
    write("old", LEAK)
    write("changed", LEAKS[1])
    commit()
    assert staged()[:2] == (EXIT_OK, [])
    # The whole file is read, not only the new lines. A baseline is for the old secrets in it.
    write("changed", f"{LEAKS[1]}new line\n")
    git("add", ".")
    assert staged()[:2] == (EXIT_FOUND, ["changed:1:13"])


def test_the_same_secret_in_two_files_is_reported_twice(staged, write, git):
    # Not as with history: here both files can still be corrected.
    write("a", LEAK)
    write("b", LEAK)
    git("add", ".")
    assert staged()[1] == ["a:1:13", "b:1:13"]


@pytest.mark.parametrize("change", ["nothing", "delete"])
def test_a_commit_without_new_content_is_no_error(staged, write, commit, git, change):
    write("a", LEAK)
    commit()
    if change == "delete":
        git("rm", "--quiet", "a")
    code, out, err = staged()
    assert (code, out) == (EXIT_OK, [])
    assert err == ["secretsniff: files 0, binary 0, lines 0, rules 10, secrets 0"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_a_file_that_the_repository_calls_binary(staged, write, git, encoding):
    # "git diff --cached" shows nothing of such a file.
    write(".gitattributes", "* binary\n")
    write("a", LEAK.encode(encoding))
    git("add", ".")
    assert "password" not in git("diff", "--cached")
    assert staged()[1] == ["a:1:13"]


def test_from_any_folder_the_whole_commit_is_scanned(staged, write, git):
    write("a", LEAK)
    write("src/b", LEAKS[1])
    git("add", ".")
    assert staged(folder="src") == staged()
    assert staged()[1] == ["a:1:13", "src/b:1:13"]


# --- options ---


def test_a_baseline_of_the_history_works_here_too(staged, write, commit, git, monkeypatch, capsys):
    write("src/a", LEAK)
    commit()
    monkeypatch.chdir(write("x").parent)
    assert cli.main(["history", ".", "--write-baseline", "known.json"]) == EXIT_FOUND
    capsys.readouterr()
    write("src/a", LEAK + LEAKS[1])
    git("add", "src")
    code, out, err = staged("--baseline", "known.json")
    assert (code, out) == (EXIT_FOUND, ["src/a:2:13"])
    assert err[-1].endswith("secrets 1, known 1")


def test_a_comment_allows_a_secret(staged, write, git):
    write("a", LEAK.replace("\n", "  # secretsniff:allow generic-secret\n"))
    git("add", ".")
    assert staged()[0] == EXIT_OK
    assert staged("--no-allow")[0] == EXIT_FOUND


def test_ignored_files_are_counted(staged, write, git):
    write("docs/a", LEAK)
    git("add", ".")
    code, out, err = staged("--ignore", "docs", "--show-skipped")
    assert (code, out) == (EXIT_OK, [])
    assert err[:2] == [
        "secretsniff: not scanned: docs/a: --ignore",
        "secretsniff: not scanned: --ignore 1",
    ]


@pytest.mark.parametrize("option", ["--write-baseline", "folder"])
def test_what_staged_does_not_have(staged, capsys, option):
    # A baseline of only these files would lose all other entries.
    with pytest.raises(SystemExit) as stopped:
        staged(option, "x.json") if option.startswith("--") else staged(option)
    assert stopped.value.code == EXIT_USAGE
    assert "unrecognized arguments" in capsys.readouterr().err


# --- what cannot be read is never a pass ---


def test_a_file_that_is_too_large(staged, write, git):
    write("a", "x" * 1_000_001)
    write("b", LEAK)
    git("add", ".")
    code, out, err = staged("--max-size", "1")
    assert (code, out) == (EXIT_INCOMPLETE, ["b:1:13"])
    assert err[0] == "secretsniff: cannot scan a: more than 1,000,000 bytes, see --max-size"


def test_a_missing_object(staged, write, git, tmp_path):
    write("a", LEAK)
    git("add", ".")
    object_id = git("rev-parse", ":a").strip()
    (tmp_path / ".git/objects" / object_id[:2] / object_id[2:]).unlink()
    code, out, err = staged()
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert err[0].startswith("secretsniff: cannot scan a: missing or damaged")


def test_a_merge_conflict(staged, write, commit, git):
    write("a", "1\n")
    commit()
    git("branch", "other")
    write("a", LEAK)
    commit()
    git("switch", "--quiet", "other")
    write("a", "2\n")
    commit()
    with pytest.raises(subprocess.CalledProcessError):
        git("merge", "--quiet", "-")
    code, out, err = staged()
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert err[0] == "secretsniff: cannot scan .: merge conflict in a"


def test_no_repository(staged):
    code, _, err = staged()
    assert code == EXIT_INCOMPLETE
    assert "fatal: not a git repository" in err[0]


def test_git_is_not_installed(staged, git, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    code, _, err = staged()
    assert code == EXIT_INCOMPLETE
    assert "cannot run git: No such file or directory" in err[0]


def test_a_damaged_last_commit_means_that_everything_is_new(staged, write, commit, git, tmp_path):
    write("a", LEAK)
    commit()
    (tmp_path / ".git" / git("symbolic-ref", "HEAD").strip()).write_text("1" * 40 + "\n")
    assert staged()[:2] == (EXIT_FOUND, ["a:1:13"])


# --- a repository that hides something, or attacks the scanner ---


def test_a_replaced_commit_does_not_hide_a_new_secret(staged, write, commit, git):
    write("a", "clean\n")
    real = commit()
    write("a", LEAK)
    fake = commit()
    git("reset", "--quiet", "--soft", real)
    git("replace", real, fake)  # for plain Git, the secret is in the last commit already
    assert git("diff", "--cached") == ""
    assert staged()[1] == ["a:1:13"]


def test_the_settings_of_the_repository_do_not_change_the_result(staged, write, commit, git):
    write("src/a", "x\n" * 20)
    commit()
    git("mv", "src/a", "src/b")
    write("src/b", "x\n" * 20 + LEAK)
    write("c", LEAKS[1])
    git("add", ".")
    for setting in (
        *("diff.renames=copies", "diff.relative=true", "diff.orderFile=/missing"),
        *("diff.noprefix=true", "core.quotePath=true", "color.ui=always"),
        *("diff.ignoreSubmodules=all", "core.abbrev=4"),
    ):
        git("config", *setting.split("=", 1))
    assert staged(folder="src")[:2] == (EXIT_FOUND, ["c:1:13", "src/b:21:13"])


def test_the_repository_cannot_start_a_program(staged, write, git, tmp_path):
    write("a", LEAK)
    write(".gitattributes", "a diff=evil\n")
    git("add", ".")
    names = ["core.fsmonitor", "diff.evil.textconv", "diff.external"]
    for name in names:
        program = tmp_path / ".git" / name
        program.write_text("#!/bin/sh\ntouch $0.started\n")
        program.chmod(0o755)
        git("config", name, str(program))
    assert staged()[1] == ["a:1:13"]
    assert list((tmp_path / ".git").glob("*.started")) == []
    # The trap works with "git diff", the usual way to see what is staged.
    git("diff", "--cached")
    git("diff", "--cached", "--no-ext-diff")
    started = [path.stem for path in (tmp_path / ".git").glob("*.started")]
    assert sorted(started) == names


def test_strange_names(staged, write, git):
    write("a\n:1:1: b", LEAK)
    git("add", ".")
    assert staged()[1] == [r"a\n:1:1: b:1:13"]


# --- the hook ---


@pytest.fixture
def git_commit(git, commit, tmp_path, monkeypatch):
    """Run git commit with the hook. Returns if Git made the commit, and all output."""
    # The hook looks for the program as every shell does. Here it is next to Python.
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent), prepend=os.pathsep)
    commit()
    shutil.copy(HOOK, tmp_path / ".git/hooks/pre-commit")

    def _git_commit(*args, cwd=tmp_path, before=()):
        count = [*("git", *before), "rev-list", "--count", "HEAD"]
        commits = [subprocess.check_output(count, cwd=cwd)]  # noqa: S603
        done = subprocess.run(  # noqa: S603
            ["git", *before, "commit", "--quiet", "--message", "x", *args],  # noqa: S607
            cwd=cwd,
            capture_output=True,
            text=True,
        )
        commits.append(subprocess.check_output(count, cwd=cwd))  # noqa: S603
        made = commits[0] != commits[1]
        assert made == (done.returncode == 0)
        return made, done.stdout + done.stderr

    return _git_commit


def test_the_hook_stops_a_secret_and_nothing_else(git_commit, write, git):
    write("a", "clean\n")
    git("add", ".")
    assert git_commit()[0]
    write("b", LEAK)
    git("add", ".")
    made, output = git_commit()
    assert not made
    assert re.match(f"b:1:13: {WHAT}\n", output)
    assert output.endswith("Nothing was committed: secretsniff found a secret, or it failed.\n")
    git("rm", "--quiet", "--cached", "b")
    write("a", "clean again\n")
    git("add", "a")
    assert git_commit()[0]


@pytest.mark.parametrize("args", [["--all"], ["a"], ["--include", "a"], ["--amend", "--all"]])
def test_the_hook_sees_files_that_were_never_staged(git_commit, write, git, args):
    # Git puts them on a second list, and says only in GIT_INDEX_FILE where it is. The first list
    # is clean, so a hook that looks there would let the secret through.
    write("a", "clean\n")
    git("add", ".")
    assert git_commit()[0]
    write("a", LEAK)
    made, output = git_commit(*args)
    assert not made
    assert output.startswith("a:1:13: ")


def test_the_hook_in_a_subfolder(git_commit, write, git):
    leak = write("src/a", LEAK)
    git("add", ".")
    assert git_commit(cwd=leak.parent)[1].startswith("src/a:1:13: ")


@pytest.mark.parametrize("place", ["second working tree", "repository outside of the folder"])
def test_the_hook_in_other_places(git_commit, write, git, tmp_path, tmp_path_factory, place):
    write("old", LEAK)
    git("add", ".")
    assert git_commit("--no-verify")[0]  # it is in the last commit now, so it is not new
    folder, before = tmp_path_factory.mktemp("other") / "folder", ()
    if place == "second working tree":
        git("worktree", "add", "--quiet", str(folder))
    else:
        folder.mkdir()
        before = ("--git-dir", str(tmp_path / ".git"), "--work-tree", ".")
    (folder / "b").write_text(LEAKS[1])
    git(*before, "add", "b", cwd=folder)
    made, output = git_commit(before=before, cwd=folder)
    assert not made
    assert re.match(f"b:1:13: {WHAT}\nsecretsniff: files 1, ", output)


@pytest.mark.parametrize("problem", ["not installed", "crash"])
def test_a_broken_scanner_stops_the_commit(git_commit, write, git, tmp_path, monkeypatch, problem):
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("git", "sh"):
        (tools / name).symlink_to(shutil.which(name))
    if problem == "crash":
        (tools / "secretsniff").write_text("#!/bin/sh\nexit 1\n")
        (tools / "secretsniff").chmod(0o755)
    monkeypatch.setenv("PATH", str(tools))
    write("a", "clean\n")
    git("add", "a")
    made, output = git_commit()
    assert not made
    assert "Nothing was committed" in output


def test_history_finds_what_the_hook_did_not_see(git_commit, write, git, tmp_path, capsys):
    # Everybody can turn the hook off. So the same check runs again on the server.
    write("a", LEAK)
    git("add", ".")
    assert git_commit("--no-verify")[0]
    assert cli.main(["history", str(tmp_path)]) == EXIT_FOUND
    assert ":a:1:13: " in capsys.readouterr().out
