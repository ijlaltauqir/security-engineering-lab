import subprocess
from collections.abc import Callable
from itertools import count
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def only_the_git_settings_of_the_test(monkeypatch):
    """The computer that runs the tests has its own settings, such as a global .gitignore."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def git(tmp_path) -> Callable[..., str]:
    """Run a real git in tmp_path, which is a new repository."""

    def _git(*args: str, cwd: Path = tmp_path, stdin: str = "") -> str:
        done = subprocess.run(  # noqa: S603  the commands are in the tests
            ["git", *args],  # noqa: S607
            cwd=cwd,
            input=stdin,
            check=True,
            capture_output=True,
            text=True,
        )
        return done.stdout

    _git("init", "--quiet")
    return _git


@pytest.fixture
def commit(git, monkeypatch) -> Callable[..., str]:
    """Commit everything in tmp_path and return the ID. Every commit is a day after the last."""
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "Test")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "test@example.com")
    days = count(1)

    def _commit(message: str = "x", day: int = 0, amend: bool = False) -> str:
        date = f"{1_700_000_000 + (day or next(days)) * 86_400} +0000"
        monkeypatch.setenv("GIT_AUTHOR_DATE", date)
        monkeypatch.setenv("GIT_COMMITTER_DATE", date)
        git("add", "--all")
        extra = ["--amend"] if amend else []
        git("commit", "--quiet", "--allow-empty", "--file=-", *extra, stdin=message)
        return git("rev-parse", "HEAD").strip()

    return _commit


@pytest.fixture
def write(tmp_path) -> Callable[..., Path]:
    """Write a file in tmp_path, together with the folders that it needs."""

    def _write(name: str, content: str | bytes = "x\n") -> Path:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    return _write
