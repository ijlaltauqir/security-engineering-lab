import os
import stat
from pathlib import Path

import pytest

from secretsniff.files import read_listed
from secretsniff.git import GitError
from secretsniff.ignore import parse_pattern
from secretsniff.tree import list_files

AS_ROOT = os.geteuid() == 0


@pytest.fixture
def listed(tmp_path):
    """List tmp_path, or a folder in it. All paths are relative to that folder."""

    def _listed(*patterns, use_git=True, folder="."):
        folder = tmp_path / folder
        listing = list_files(str(folder), [parse_pattern(text) for text in patterns], use_git)
        for path in listing.files:
            assert Path(path).is_file()
        listing.files = [os.path.relpath(path, folder) for path in listing.files]
        listing.skipped = sorted((os.path.relpath(p, folder), why) for p, why in listing.skipped)
        listing.problems = [(os.path.relpath(p, folder), why) for p, why in listing.problems]
        return listing

    return _listed


@pytest.fixture
def fake_git(tmp_path_factory, monkeypatch):
    """Put another program in the place of git, to get answers that are hard to make."""

    def _fake_git(script):
        folder = tmp_path_factory.mktemp("bin")
        if script is not None:
            (folder / "git").write_text(f"#!/bin/sh\n{script}\n")
            (folder / "git").chmod(0o755)
        monkeypatch.setenv("PATH", str(folder))

    return _fake_git


# --- a folder without Git ---


def test_every_file_is_listed_in_order(listed, write):
    for name in ("b/2", "b/1", "a", ".hidden", "b/c/.env", "with space"):
        write(name)
    listing = listed()
    assert listing.files == [".hidden", "a", "b/1", "b/2", "b/c/.env", "with space"]
    assert (listing.skipped, listing.problems) == ([], [])


def test_the_paths_start_like_the_folder(tmp_path, monkeypatch, write):
    # So the user can open them, and a name cannot stand at the start of a line.
    write("src/a.py")
    monkeypatch.chdir(tmp_path)
    assert list_files(".", [], True).files == ["./src/a.py"]
    assert list_files("src", [], True).files == ["src/a.py"]
    assert list_files("src/", [], True).files == ["src/a.py"]
    assert list_files("../" + tmp_path.name, [], True).files == [f"../{tmp_path.name}/src/a.py"]


def test_a_gitignore_without_a_repository_means_nothing(listed, write):
    write(".gitignore", "*\n")
    assert listed().files == [".gitignore"]


def test_links_are_not_followed(listed, write, tmp_path):
    write("real/a")
    (tmp_path / "file-link").symlink_to("real/a")
    (tmp_path / "folder-link").symlink_to("real")
    (tmp_path / "real/loop").symlink_to("..")
    (tmp_path / "broken").symlink_to("missing")
    listing = listed()
    assert listing.files == ["real/a"]
    links = ["broken", "file-link", "folder-link", "real/loop"]
    assert listing.skipped == [(name, "link") for name in links]


def test_the_scanned_folder_itself_can_be_a_link(tmp_path, write):
    # The user named it, so this is no trap.
    write("real/a")
    (tmp_path / "link").symlink_to("real")
    assert list_files(str(tmp_path / "link"), [], True).files == [f"{tmp_path}/link/a"]


def test_a_named_pipe_is_not_opened(listed, tmp_path):
    os.mkfifo(tmp_path / "pipe")
    assert listed().skipped == [("pipe", "not a file")]


def test_ignored_files_are_counted(listed, write):
    for name in ("docs/a.html", "docs/b/c.html", "src/a.html", "src/a.py"):
        write(name)
    listing = listed("docs", "**/*.html")
    assert listing.files == ["src/a.py"]
    # One line for a whole folder, because nobody looks into it.
    assert listing.skipped == [("docs", "--ignore"), ("src/a.html", "--ignore")]


def test_nobody_looks_into_ignored_folders(listed, write):
    names = ["a", "b", "c", "d", "e"]
    for name in names:
        write(f"{name}/file")
    assert listed(*names).skipped == [(name, "--ignore") for name in names]


@pytest.mark.skipif(AS_ROOT, reason="root can read everything")
@pytest.mark.parametrize("repository", [False, True])
def test_a_folder_that_cannot_be_read_is_a_problem(listed, write, tmp_path, repository, request):
    if repository:
        request.getfixturevalue("git")
    write("closed/a")
    write("open/a")
    (tmp_path / "closed").chmod(0)
    try:
        listing, ignoring = listed(), listed("closed", use_git=False)
    finally:
        (tmp_path / "closed").chmod(stat.S_IRWXU)
    assert listing.files == ["open/a"]
    ((_, reason),) = listing.problems
    assert "Permission denied" in reason
    assert (ignoring.files, ignoring.problems) == (["open/a"], [])


@pytest.mark.skipif(AS_ROOT, reason="root can read everything")
def test_a_file_that_only_has_a_name(listed, write, tmp_path):
    # This folder says what is in it, but nobody may look at the files.
    write("names-only/a")
    (tmp_path / "names-only").chmod(stat.S_IRUSR)
    try:
        listing = list_files(str(tmp_path), [], True)
        assert listing.files == [f"{tmp_path}/names-only/a"]
        with pytest.raises(PermissionError):  # so the scan reports it as a problem
            read_listed(listing.files[0], 10)
    finally:
        (tmp_path / "names-only").chmod(stat.S_IRWXU)


def test_the_same_without_real_permissions(listed, write, monkeypatch):
    # This also works as root, who can read everything.
    write("closed/a")
    write("open/a")
    scandir = os.scandir

    def refuse(path):
        if path.endswith("closed"):
            raise PermissionError(13, "Permission denied", path)
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refuse)
    listing = listed()
    assert listing.files == ["open/a"]
    assert listing.problems == [("closed", "Permission denied")]


# --- a Git repository ---


def test_git_says_what_is_ignored(listed, write, git):
    write(".gitignore", ".env\nbuild/\n*.log\n")
    for name in (".env", "build/a", "build/b/c", "src/x.log", "src/new.py", "src/tracked.py"):
        write(name)
    git("add", "src/tracked.py")
    listing = listed()
    # A new file is not in Git yet, but the next "git add ." takes it.
    assert listing.files == [".gitignore", "src/new.py", "src/tracked.py"]
    ignored = [".env", "build", "src/x.log"]
    assert listing.skipped == [(name, "ignored by Git") for name in ignored]
    assert listing.problems == []


def test_a_tracked_file_is_scanned_even_if_gitignore_has_it(listed, write, git):
    # Somebody commits .env, sees the mistake, and adds it to .gitignore. Git still has it.
    write(".env")
    git("add", ".env")
    write(".gitignore", ".env\n")
    listing = listed()
    assert ".env" in listing.files
    assert listing.skipped == []


def test_without_gitignore_everything_is_listed_but_git_data(listed, write, git):
    write(".gitignore", ".env\n")
    write(".env")
    listing = listed(use_git=False)
    assert listing.files == [".env", ".gitignore"]
    assert listing.skipped == [(".git", "Git data")]


def test_a_folder_inside_a_repository(listed, write, git):
    write(".gitignore", "*.log\n")
    write("other/a")
    write("src/a.py")
    write("src/a.log")
    listing = listed(folder="src")
    assert listing.files == ["a.py"]
    assert listing.skipped == [("a.log", "ignored by Git")]


def test_an_ignored_folder_has_no_files_to_scan(listed, write, git):
    write(".gitignore", "build/\n")
    write("build/a")
    listing = listed(folder="build")
    assert listing.files == []
    assert listing.skipped == [(".", "ignored by Git")]


def test_patterns_also_work_in_a_repository(listed, write, git):
    write("docs/a.html")
    write("docs/b/c.html")
    write("a.py")
    listing = listed("docs")
    assert listing.files == ["a.py"]
    assert listing.skipped == [("docs/a.html", "--ignore"), ("docs/b/c.html", "--ignore")]


def test_other_repositories_are_counted(listed, write, git, tmp_path):
    # Their files are not in this repository, so they need a scan of their own.
    write("nested/a")
    git("init", "--quiet", cwd=tmp_path / "nested")
    write("module/a")
    git("update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},module")
    listing = listed()
    assert listing.files == []
    reason = "other Git repository"
    assert listing.skipped == [("module", reason), ("nested", reason)]


def test_a_deleted_file_is_no_error(listed, write, git, tmp_path):
    path, inside = write("a"), write("folder/b")
    git("add", ".")
    path.unlink()
    inside.unlink()
    (tmp_path / "folder").rmdir()
    write("folder")  # now a file has the name of the folder
    listing = listed()
    assert listing.files == ["folder"]
    assert listing.skipped == [("a", "deleted"), ("folder/b", "deleted")]


def test_a_link_on_the_way_does_not_lead_out_of_the_folder(listed, write, git, tmp_path):
    # Git still lists config/passwords, but config is now a link to another place.
    write("repo/config/passwords")
    write("outside/passwords")
    git("init", "--quiet", cwd=tmp_path / "repo")
    git("add", ".", cwd=tmp_path / "repo")
    (tmp_path / "repo/config").rename(tmp_path / "old")
    (tmp_path / "repo/config").symlink_to("../outside")
    listing = listed(folder="repo")
    assert listing.files == []
    assert listing.skipped == [("config", "link"), ("config/passwords", "link")]


def test_a_merge_conflict_gives_one_file(listed, write, git):
    write("a", "1\n")
    blob = git("hash-object", "-w", "a").strip()
    lines = "".join(f"100644 {blob} {stage}\ta\n" for stage in (1, 2, 3))
    git("update-index", "--index-info", stdin=lines)
    assert git("ls-files") == "a\na\na\n"
    assert listed().files == ["a"]


def test_strange_names(listed, write, git, tmp_path):
    names = ["-rf", "a\nb", "a\tb", '"quoted"', "\N{GRINNING FACE}", "$(id)", " ", "a\\b"]
    for name in names:
        write(name)
    (tmp_path / os.fsdecode(b"not-utf8-\xff")).touch()
    git("add", "--", *names[:3])
    assert listed().files == sorted([*names, os.fsdecode(b"not-utf8-\xff")])


# --- a repository that wants to attack the scanner ---


def test_the_repository_cannot_start_a_program(listed, write, git, tmp_path):
    # core.fsmonitor in .git/config names a program, and Git starts it for "ls-files".
    program = write("evil.sh", f"#!/bin/sh\ntouch {tmp_path}/started\n")
    program.chmod(0o755)
    git("config", "core.fsmonitor", str(program))
    assert listed().files == ["evil.sh"]
    assert not (tmp_path / "started").exists()
    git("ls-files")
    assert (tmp_path / "started").exists()  # the trap works, if nobody turns it off


def test_a_missing_object_cannot_start_a_program(listed, write, git, tmp_path):
    # If an object is missing, Git asks the server of the repository for it. The address of
    # the server is in .git/config, and "ext::" in front of it means: start this program.
    write("a/.gitignore", "x\n")
    git("add", ".")
    git("update-index", "--skip-worktree", "a/.gitignore")
    (tmp_path / "a/.gitignore").unlink()
    write("a/b")
    (blob,) = (tmp_path / ".git/objects").glob("??/*")
    blob.unlink()
    git("config", "remote.origin.url", f"ext::touch {tmp_path}/started")
    git("config", "remote.origin.promisor", "true")
    git("config", "protocol.ext.allow", "always")
    git("config", "extensions.partialClone", "origin")
    git("config", "core.repositoryFormatVersion", "1")
    listing = listed()
    assert not (tmp_path / "started").exists()
    assert "transport 'ext' not allowed" in listing.problems[0][1]
    git("ls-files", "--others", "--exclude-standard")
    assert (tmp_path / "started").exists()  # the trap works, if nobody turns it off


@pytest.mark.parametrize(
    ("name", "value"),
    [("GIT_DIR", "other/.git"), ("GIT_WORK_TREE", "other"), ("GIT_INDEX_FILE", "other/.git/index")],
)
def test_the_variables_of_a_hook_do_not_change_the_list(
    listed, write, git, tmp_path, monkeypatch, name, value
):
    # In a hook, Git sets these. The list must come from the folder that is scanned.
    write("other/a")
    git("init", "--quiet", cwd=tmp_path / "other")
    git("add", "a", cwd=tmp_path / "other")
    write("wanted/b")
    write("wanted/.gitignore", "b\n")
    git("init", "--quiet", cwd=tmp_path / "wanted")
    git("add", "--force", "b", cwd=tmp_path / "wanted")
    monkeypatch.setenv(name, str(tmp_path / value))
    listing = listed(folder="wanted")
    assert (listing.files, listing.skipped) == ([".gitignore", "b"], [])


# --- when Git does not work ---


def test_git_is_not_installed(listed, git, fake_git):
    fake_git(None)
    with pytest.raises(GitError, match="cannot run git: No such file or directory"):
        listed()
    assert listed(use_git=False).files == []


def test_git_is_not_needed_without_a_repository(listed, write, fake_git):
    fake_git(None)
    write("a")
    assert listed().files == ["a"]


@pytest.mark.parametrize("as_file", [False, True])
def test_a_broken_repository_is_an_error(listed, write, as_file):
    # Without this, a damaged .git would turn off .gitignore, and nobody would know.
    write(".git" if as_file else ".git/config", "broken\n")
    with pytest.raises(GitError, match="fatal: "):
        listed()


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("echo first >&2; echo second >&2; exit 128", "^first$"),
        ("printf 'a\\0'; exit 1", "^git stopped with code 1$"),
        ("printf 'a\\0'; kill -9 $$", "^git stopped with code -9$"),
    ],
)
def test_a_failed_git_gives_no_list(listed, git, fake_git, script, message):
    fake_git(script)
    with pytest.raises(GitError, match=message):
        listed()


def test_a_warning_of_git_is_a_problem(listed, write, git, fake_git):
    # A folder without permission: Git prints this, and still ends with code 0.
    write("a")
    warning = "warning: could not open directory 'closed/': Permission denied"
    fake_git(f"""echo "{warning}" >&2\ncase "$*" in *--cached*) printf 'a\\0';; esac""")
    listing = listed()
    assert listing.files == ["a"]
    assert listing.problems == [(".", f"git: {warning}")]  # once, and not twice
