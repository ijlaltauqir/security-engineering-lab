"""The history command, with a real git."""

import os
import re
import shutil
import subprocess

import pytest
from fakes import BASE64, generic_value, pick, seeded

from secretsniff import cli
from secretsniff.git import GitError
from secretsniff.history import list_history, read_object, start_reader
from secretsniff.report import EXIT_FOUND, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE

VALUES = [generic_value(seeded(number)) for number in range(7)]
LEAKS = [f'password = "{value}"\n' for value in VALUES]
LEAK = LEAKS[0]
WHAT = r"Password, token or key with a random value \(generic-secret\), entropy \d\.\d"


@pytest.fixture
def history(monkeypatch, capsys, tmp_path):
    """Run history on tmp_path. Returns the exit code, the places of the secrets, and stderr."""
    monkeypatch.chdir(tmp_path)

    def _history(*options, folder="."):
        code = cli.main(["history", folder, *options])
        captured = capsys.readouterr()
        lines = captured.out.splitlines()
        assert all(re.search(f": {WHAT}$", line) for line in lines)
        assert not any(value in captured.out + captured.err for value in VALUES)
        return code, [re.split(f": {WHAT}", line)[0] for line in lines], captured.err.splitlines()

    return _history


def place(commit_id, path="a", line=1):
    return f"{commit_id[:12]}:{path}:{line}:13"


# --- which commit brought the secret in ---


def test_a_deleted_secret_is_found_with_its_commit(history, write, commit, tmp_path):
    write("src/a", "nothing\n")
    commit()
    write("src/a", f"nothing\n\n{LEAK}")
    guilty = commit()
    (tmp_path / "src/a").unlink()
    commit()
    code, out, err = history()
    assert code == EXIT_FOUND
    assert out == [place(guilty, "src/a", 3)]
    assert err == ["secretsniff: commits 3, files 2, binary 0, lines 4, rules 10, secrets 1"]
    assert cli.main(["scan", "."]) == EXIT_INCOMPLETE  # there is no file any more


def test_the_first_commit_counts_too(history, write, commit):
    write("a", LEAK)
    guilty = commit()
    assert history()[1] == [place(guilty)]


def test_a_secret_is_reported_once(history, write, commit, git):
    write("a", LEAK)
    first = commit()
    write("a", f"new line\n{LEAK}")  # another version
    write("b", f"{LEAK}{LEAK}")  # other files
    commit()
    git("mv", "a", "c")
    commit(f"add {LEAK}")
    git("rm", "--quiet", "b", "c")
    commit()
    write("a", LEAK)  # and it comes back
    write("b", LEAKS[1])
    second = commit()
    assert history()[1] == [place(first), place(second, "b")]


def test_two_keys_with_the_same_first_line_are_both_reported(monkeypatch, capsys, write, commit):
    # Every SSH key of the same type starts like this. So the second leak must not look like
    # the first one again.
    rng = seeded(1)
    dashes, same = "-" * 5, pick(rng, BASE64, 70)
    for name in ("id_old", "id_new"):
        lines = "\n".join([same, pick(rng, BASE64, 70), pick(rng, BASE64, 70)])
        head, end = (f"{dashes}{word} OPENSSH PRIVATE KEY{dashes}" for word in ("BEGIN", "END"))
        write(name, f"{head}\n{lines}\n{end}\n")
        commit()
    monkeypatch.chdir(write("x").parent)
    assert cli.main(["history", "."]) == EXIT_FOUND
    assert len(capsys.readouterr().out.splitlines()) == 2


def test_a_comment_allows_only_the_version_that_has_it(history, write, commit):
    write("a", LEAK)
    guilty = commit()
    write("a", LEAK.replace("\n", "  # secretsniff:allow generic-secret\n"))
    commit()
    code, out, err = history()
    assert (code, out) == (EXIT_FOUND, [place(guilty)])
    assert err[-1].endswith("secrets 1, allowed 1")


def test_an_allowed_secret_does_not_hide_a_later_one(history, write, commit):
    write("a", LEAK.replace("\n", "  # secretsniff:allow generic-secret\n"))
    commit()
    assert history()[:2] == (EXIT_OK, [])
    write("b", LEAK)
    guilty = commit()
    assert history()[:2] == (EXIT_FOUND, [place(guilty, "b")])
    code, out, _ = history("--no-allow")
    assert (code, len(out)) == (EXIT_FOUND, 1)
    assert out != [place(guilty, "b")]


def test_the_oldest_of_two_branches_counts(history, write, commit, git):
    commit(day=1)
    git("branch", "older")
    write("a", LEAK)
    commit(day=9)
    git("switch", "--quiet", "older")
    write("b", LEAK)
    guilty = commit(day=5)
    assert history()[1] == [place(guilty, "b")]


def test_a_wrong_clock_does_not_change_the_order(history, write, commit, git):
    # The second commit says that it is older than its parent. The parent still comes first.
    write("a", LEAK)
    guilty = commit(day=5)
    git("branch", "other")
    write("b", LEAK)
    commit(day=1)
    git("switch", "--quiet", "other")
    commit(day=9)  # without this branch, Git also gets the order right without --date-order
    assert history()[1] == [place(guilty)]


# --- places where a secret can hide ---


@pytest.mark.parametrize(
    "command",
    [
        "branch hidden",
        "tag hidden",
        "tag -a -m x hidden",
        "update-ref refs/remotes/origin/hidden HEAD",
        "update-ref refs/anything/hidden HEAD",
    ],
)
def test_a_commit_that_only_a_branch_or_tag_knows(history, write, commit, git, command):
    commit()
    write("a", LEAK)
    guilty = commit()
    git(*command.split())
    git("reset", "--quiet", "--hard", "HEAD~1")
    assert history()[1] == [place(guilty)]


def test_a_commit_without_any_branch(history, write, commit, git):
    # This is how CI servers check out a repository.
    commit()
    git("checkout", "--quiet", "--detach")
    write("a", LEAK)
    guilty = commit()
    assert history()[1] == [place(guilty)]


def test_a_stash(history, write, commit, git):
    write("a")
    commit()
    write("a", LEAK)
    write("new", LEAKS[1])
    git("stash", "--quiet", "--include-untracked")
    _, out, _ = history()
    assert sorted(found.split(":", 1)[1] for found in out) == ["a:1:13", "new:1:13"]


def test_a_secret_that_was_added_while_merging(history, write, commit, git):
    write("a", "1\n")
    commit()
    git("switch", "--quiet", "--create", "side")
    write("side", LEAKS[1])
    side = commit()
    git("switch", "--quiet", "-")
    write("a", "2\n")
    commit()
    git("merge", "--quiet", "--no-commit", "side")
    write("a", LEAK)
    merge = commit()
    _, out, err = history()
    assert out == [place(side, "side"), place(merge)]  # and "side" has its own commit
    assert "commits 4, files 4," in err[0]  # the merge does not count "side" again
    assert git("diff-tree", "-r", merge).count("\n") == 0  # plain Git says nothing about it


def test_the_message_of_a_commit(history, commit):
    guilty = commit(f"Fix login\n\nNow with\n{LEAK}\n")
    commit(f"Zoë {LEAKS[1]}")
    code, out, _ = history()
    assert code == EXIT_INCOMPLETE  # a repository without any file is strange
    assert out[0] == f"{guilty[:12]}: in line 4 of the commit message"
    assert len(out) == 2


def test_the_name_of_a_file(history, write, commit, git, tmp_path):
    # The content is the same as before. Only the name is new.
    write("a")
    commit()
    git("mv", "a", f"token={VALUES[0]}")
    guilty = commit()
    code, out, _ = history()
    assert (code, out) == (EXIT_FOUND, [f"{guilty[:12]}:token=[redacted]: in the file name"])


@pytest.mark.parametrize(
    "content",
    [LEAK.encode("utf-16"), b"\x7fELF\0\0\0" + LEAK.encode() + b"\0\xff"],
    ids=["utf-16", "binary"],
)
def test_content_that_git_calls_binary(history, write, commit, git, content):
    write("a", content)
    guilty = commit()
    assert history()[1][0].startswith(f"{guilty[:12]}:a:1:")
    assert "Binary files" in git("show", guilty)


def test_the_repository_cannot_say_that_a_file_is_binary(history, write, commit, git):
    write("a", LEAK)
    write(".gitattributes", "a -diff\n")
    guilty = commit()
    assert history()[1] == [place(guilty)]
    assert VALUES[0] not in git("show", guilty)


def test_strange_names(history, write, commit):
    names = ["a\nb", '"q"', "-rf", ":100644 x", "\N{GRINNING FACE}", " ", "c" * 40]
    for name, leak in zip(names, LEAKS, strict=True):
        write(name, leak + name)
    write("a\n0123", "x")
    guilty = commit()
    _, out, err = history()
    assert len(out) == len(LEAKS)
    assert rf"{guilty[:12]}:a\nb:1:13" in out
    assert f"{guilty[:12]}:-rf:1:13" in out
    assert "files 8," in err[0]


# --- which repository ---


def test_the_whole_repository_is_scanned_from_any_folder(history, write, commit):
    write("a", LEAK)
    write("src/b")
    guilty = commit()
    assert history(folder="src")[1] == [place(guilty)]


def test_a_repository_without_files(history, write, commit, git, tmp_path):
    # A clone with --mirror has every branch and tag of a server.
    write("a", LEAK)
    guilty = commit()
    git("clone", "--quiet", "--mirror", ".", "copy.git")
    assert history(folder="copy.git")[1] == [place(guilty)]


def test_a_repository_with_long_ids(history, write, commit, git, tmp_path):
    for path in sorted((tmp_path / ".git").rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()
    git("init", "--quiet", "--object-format=sha256")
    write("a", LEAK)
    guilty = commit()
    assert len(guilty) == 64
    assert history()[1] == [place(guilty)]


def test_a_hook_does_not_change_the_repository(history, write, commit, git, tmp_path, monkeypatch):
    write("a", LEAK)
    guilty = commit()
    git("init", "--quiet", "other")
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "other/.git"))
    assert history()[1] == [place(guilty)]


# --- what is not scanned ---


def test_ignored_files(history, write, commit, git, tmp_path):
    write("docs/a", LEAK)
    write("docs/b", LEAKS[1])
    commit()
    write("docs/a", "clean\n")
    write("src/a", LEAK)  # the same content as docs/a had, but nobody ignores it here
    guilty = commit()
    code, out, err = history("--ignore", "docs", "--show-skipped")
    assert out == [place(guilty, "src/a")]
    assert err[:3] == [
        "secretsniff: not scanned: docs/a: --ignore",
        "secretsniff: not scanned: docs/b: --ignore",
        "secretsniff: not scanned: --ignore 2",
    ]
    assert len(history("--ignore", "docs")[2]) == 2
    code, _, err = history("--ignore", "*")
    assert code == EXIT_INCOMPLETE
    assert "secretsniff: cannot scan .: there is no file to scan" in err


def test_a_submodule_is_counted(history, write, commit, git):
    write("a")
    commit()
    git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},module")
    git("commit", "--quiet", "--message=x")
    code, _, err = history()
    assert code == EXIT_OK
    assert err[0] == "secretsniff: not scanned: other Git repository 1"


def test_a_large_file_is_an_error_and_the_scan_goes_on(history, write, commit):
    # The answer of Git for the large file must not mix with the answer for the next one.
    for name, size in (("a", 2_500_000), ("b", 1_000_001), ("c", 1_000_000)):
        write(name, (name * 11 + "\n") * (size // 12) + name * (size % 12))
    write("d", LEAK)
    guilty = commit()
    code, out, err = history("--max-size", "1")
    assert (code, out) == (EXIT_INCOMPLETE, [place(guilty, "d")])
    reason = "more than 1,000,000 bytes, see --max-size"
    assert err[:2] == [
        f"secretsniff: cannot scan {guilty[:12]}:{name}: {reason}" for name in ("a", "b")
    ]
    assert "files 2," in err[2]


# --- a history that is not complete is never a pass ---


def test_a_large_commit_message_is_an_error(history, commit):
    guilty = commit("x" * 1_000_001)
    code, _, err = history("--max-size", "1")
    assert code == EXIT_INCOMPLETE
    assert err[0].startswith(f"secretsniff: cannot scan {guilty[:12]}: more than 1,000,000 bytes")


def test_a_shallow_clone(history, write, commit, git, tmp_path):
    write("a", LEAK)
    commit()
    write("a", "clean\n")
    commit()
    git("clone", "--quiet", "--depth=1", f"file://{tmp_path}", "copy")
    code, out, err = history(folder="copy")
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert "this is a shallow clone, so older commits are missing" in err[0]


def test_a_partial_clone(history, write, commit, git, tmp_path):
    write("a", LEAK)
    commit()
    write("a", "clean\n")
    commit()
    git("config", "uploadpack.allowFilter", "true")
    git("clone", "--quiet", "--filter=blob:none", f"file://{tmp_path}", "copy")
    code, out, err = history(folder="copy")
    assert (code, out) == (EXIT_INCOMPLETE, [])
    # What Git does here depends on its version: it stops, or it says that the object is missing.
    assert "it was never downloaded" in err[0] or "missing or damaged" in err[0]


def object_file(tmp_path, object_id):
    return tmp_path / ".git/objects" / object_id[:2] / object_id[2:]


@pytest.mark.parametrize("damage", ["missing", "no object at all", "cut off"])
def test_a_damaged_file(history, write, commit, git, tmp_path, damage):
    write("a", "".join(pick(seeded(1), BASE64, 100_000)))
    write("b", LEAK)
    guilty = commit()
    path = object_file(tmp_path, git("rev-parse", "HEAD:a").strip())
    content = path.read_bytes()
    path.unlink()
    if damage != "missing":
        path.write_bytes(content[:20_000] if damage == "cut off" else b"nonsense")
    code, out, err = history()
    assert code == EXIT_INCOMPLETE
    if damage != "cut off":  # then Git stops, and nothing more can be read
        assert out == [place(guilty, "b")]
        assert err[0].startswith(f"secretsniff: cannot scan {guilty[:12]}:a: missing or damaged")


def test_a_missing_commit(history, write, commit, git, tmp_path):
    write("a", LEAK)
    old = commit()
    commit()
    object_file(tmp_path, old).unlink()
    code, out, err = history()
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert old in err[0]


def test_a_broken_branch(history, write, commit, git, tmp_path):
    write("a")
    commit()
    (tmp_path / ".git/refs/heads/broken").write_text("nonsense")
    code, _, err = history()
    assert code == EXIT_INCOMPLETE
    assert "refs/heads/broken" in err[0]


@pytest.mark.parametrize("command", ["rev-parse", "rev-list", "diff-tree"])
def test_a_warning_of_git_is_a_problem(history, write, commit, tmp_path, monkeypatch, command):
    # Git often leaves something out, prints a warning, and still ends with code 0.
    write("a", LEAK)
    guilty = commit()
    real = shutil.which("git")
    fake = write("bin/git", f'#!/bin/sh\ncase "$*" in *{command}*) echo oh >&2;; esac\n{real} "$@"')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}/bin:{os.environ['PATH']}")
    code, out, err = history()
    assert (code, out) == (EXIT_INCOMPLETE, [place(guilty)])
    assert err[0] == "secretsniff: cannot scan .: git: oh"


def test_a_repository_without_commits(history, git):
    code, _, err = history()
    assert code == EXIT_INCOMPLETE
    assert err[0] == "secretsniff: cannot scan .: there is no file to scan"


@pytest.mark.parametrize("folder", [".", "missing"])
def test_no_repository(history, folder):
    code, out, err = history(folder=folder)
    assert (code, out) == (EXIT_INCOMPLETE, [])
    assert err[0].startswith(f"secretsniff: cannot scan {folder}: fatal: ")


def test_git_is_not_installed(history, commit, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path))
    code, _, err = history()
    assert code == EXIT_INCOMPLETE
    assert "cannot run git: No such file or directory" in err[0]


# --- a repository that hides its history, or attacks the scanner ---


def test_a_replaced_object_does_not_hide_the_real_one(history, write, commit, git):
    # After this, "git show" prints the clean file. But a push sends the real one.
    write("a", LEAK)
    guilty = commit()
    write("a", "clean\n")
    commit()
    old, new = (git("rev-parse", f"{rev}:a").strip() for rev in (guilty, "HEAD"))
    git("replace", old, new)
    assert git("show", f"{guilty}:a") == "clean\n"
    assert history()[1] == [place(guilty)]


@pytest.mark.parametrize("way", ["replace", "grafts"])
def test_replaced_parents_do_not_hide_older_commits(
    history, write, commit, git, tmp_path, way, monkeypatch
):
    write("a", LEAK)
    guilty = commit()
    write("a", "clean\n")
    top = commit()
    if way == "replace":
        git("replace", "--graft", top)
    else:
        (tmp_path / ".git/info/grafts").write_text(f"{top}\n")
    assert git("rev-list", "HEAD") == f"{top}\n"  # for plain Git, there is only one commit
    code, out, _ = history()
    assert (code, out) == (EXIT_FOUND, [place(guilty)])


def test_the_repository_cannot_start_a_program(history, write, commit, git, tmp_path):
    write("a", LEAK)
    write(".gitattributes", "a diff=evil\n")
    commit()
    # A signature, so that Git wants to start the program that checks it.
    signature = f"\ngpgsig {'-' * 5}BEGIN PGP SIGNATURE{'-' * 5}\n\n"
    text = git("cat-file", "commit", "HEAD").replace("\n\n", signature, 1)
    signed = git("hash-object", "-t", "commit", "-w", "--stdin", stdin=text).strip()
    git("update-ref", "HEAD", signed)
    git("config", "log.showSignature", "true")
    names = ["core.fsmonitor", "diff.evil.textconv", "gpg.program"]
    for name in names:
        program = tmp_path / ".git" / name
        program.write_text("#!/bin/sh\ntouch $0.started\n")
        program.chmod(0o755)
        git("config", name, str(program))
    assert history()[1] == [place(signed)]
    assert list((tmp_path / ".git").glob("*.started")) == []
    # The trap works, if somebody reads the history in the usual way.
    git("log", "--patch")
    git("status")
    started = [path.stem for path in (tmp_path / ".git").glob("*.started")]
    assert sorted(started) == names


def test_the_settings_of_the_repository_do_not_change_the_result(history, write, commit, git):
    write("src/a", LEAK)
    guilty = commit()
    git("mv", "src/a", "src/b")
    commit()
    before = history(folder="src")
    assert before[1] == [place(guilty, "src/a")]
    for setting in (
        *("diff.renames=copies", "diff.relative=true", "diff.orderFile=/missing"),
        *("log.showRoot=false", "log.diffMerges=off", "core.abbrev=4", "core.quotePath=true"),
        *("core.bigFileThreshold=1", "color.ui=always", "diff.ignoreSubmodules=all"),
    ):
        git("config", *setting.split("=", 1))
    assert history(folder="src") == before


def test_a_shortened_option_is_an_error(history, capsys):
    # If --max were --max-size today, a new option with the same start would break old scripts.
    with pytest.raises(SystemExit) as stopped:
        history("--max", "1")
    assert stopped.value.code == EXIT_USAGE
    assert "unrecognized arguments: --max" in capsys.readouterr().err


# --- the program that reads objects ---


def test_content_cannot_look_like_the_next_answer(write, git, tmp_path):
    texts = [f"x\n{'1' * 40} missing\n", f"{'1' * 40} blob 3\nabc\n", "", "\n", "no line break"]
    ids = [git("hash-object", "-w", "--stdin", stdin=text).strip() for text in texts]
    with start_reader(str(tmp_path)) as reader:
        for text, object_id in zip(texts, ids, strict=True):
            assert read_object(reader, object_id, 100) == text.encode()


def test_the_limit_is_exact(git, tmp_path):
    object_id = git("hash-object", "-w", "--stdin", stdin="12345").strip()
    with start_reader(str(tmp_path)) as reader:
        for _ in range(2):  # a refused object can be read again
            assert read_object(reader, object_id, 5) == b"12345"
            with pytest.raises(OSError, match="more than 4 bytes"):
                read_object(reader, object_id, 4)


@pytest.mark.parametrize("answer", ["", "printf 'x blob 9\\nshort'", "printf 'x blob 5\\nshort'"])
def test_a_git_that_stops_is_an_error(tmp_path, monkeypatch, answer):
    # Also if only the last line break is missing. Half a file must not look like a whole one.
    (tmp_path / "git").write_text(f"#!/bin/sh\nread line\n{answer}\n")
    (tmp_path / "git").chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    for limit in (100, 1):
        with start_reader(".") as reader, pytest.raises((GitError, OSError)) as error:
            read_object(reader, "1" * 40, limit)
        assert limit == 1 or "git stopped at the object 111" in str(error.value)


def test_a_git_that_is_already_gone(tmp_path, capfd):
    with start_reader(str(tmp_path / "missing")) as reader:
        reader.wait()
        with pytest.raises(GitError, match="git stopped at the object"):
            read_object(reader, "1" * 40, 100)
    # Git may repeat names from the repository, so it does not write to the terminal itself.
    assert capfd.readouterr().err == ""


def test_only_what_is_new_is_listed(write, commit, git, tmp_path):
    write("a", "1\n")
    write("b", "1\n")
    first = commit()
    write("a", "2\n")
    second = commit()
    git("revert", "--no-edit", "HEAD")
    third = git("rev-parse", "HEAD").strip()
    versions = list_history(str(tmp_path), []).versions
    assert [(version.commit, version.path) for version in versions] == [
        *((first, None), (first, "a"), (first, "b")),
        *((second, None), (second, "a")),
        (third, None),  # the content of "a" is the old one again
    ]


def test_a_history_with_many_files(history, write, commit):
    # Git gets all the IDs through one pipe, and answers through another one. If nobody read
    # the answers, both sides would wait for each other forever.
    for number in range(3000):
        write(f"{number % 50}/{number}", f"{number}\n" * 50)
    write("z", LEAK)
    guilty = commit()
    code, out, err = history()
    assert (code, out) == (EXIT_FOUND, [place(guilty, "z")])
    assert "commits 1, files 3,001," in err[0]


def test_the_result_cannot_be_written(write, commit, tmp_path):
    if not os.path.exists("/dev/full"):
        pytest.skip("needs /dev/full")
    write("a", LEAK)
    commit()
    with open("/dev/full", "w") as full:
        done = subprocess.run(  # noqa: S603  the command is fixed
            [*(cli.sys.executable, "-m", "secretsniff", "history"), str(tmp_path)],
            stdout=full,
            stderr=subprocess.PIPE,
            text=True,
        )
    assert done.returncode == EXIT_INCOMPLETE
    assert "cannot write the result: No space left on device" in done.stderr
