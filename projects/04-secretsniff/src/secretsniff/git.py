"""Run Git on a repository that somebody else may have made.

Such a repository has its own settings. None of them may start a program here, and none of them
may hide a commit.
"""

from __future__ import annotations

import os
import subprocess

# These say which repository and which list of staged files Git works on. Git sets them when it
# starts a hook. For the scan of a folder they must go away, or the answer would come from another
# place. For the scan of the next commit they must stay, see list_staged.
_LOCATION_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


class GitError(Exception):
    """Git gave no answer. The text says why."""


def git_command(folder: str | None, *args: str) -> list[str]:
    """Without a folder, Git works on the repository that a hook was started for."""
    return [
        "git",
        # "git replace" shows another object in place of the real one. That can hide a secret,
        # but a push still sends the real one.
        "--no-replace-objects",
        # This setting names a program, and Git starts it to ask for changed files.
        *("-c", "core.fsmonitor=false"),
        # Otherwise Git complains about GIT_GRAFT_FILE below.
        *("-c", "advice.graftFileDeprecated=false"),
        *(() if folder is None else ("-C", folder)),
        *args,
    ]


def git_environment(folder: str | None) -> dict[str, str]:
    environment = dict(os.environ)
    if folder is not None:
        for name in _LOCATION_VARIABLES:
            environment.pop(name, None)
    # If an object is missing, Git asks a server for it. The repository sets the address, and
    # that can also be a program. So Git may not use any kind of connection.
    environment["GIT_ALLOW_PROTOCOL"] = ""
    # An old way to replace the parents of a commit, and so to hide everything before it.
    environment["GIT_GRAFT_FILE"] = os.devnull
    return environment


def run_git(folder: str | None, *args: str, stdin: bytes = b"") -> tuple[bytes, list[str]]:
    """Return the answer of Git and its warnings. Raises GitError if there is no full answer."""
    try:
        done = subprocess.run(  # noqa: S603  a list and no shell, so a name is never a command
            git_command(folder, *args),
            env=git_environment(folder),
            input=stdin,
            capture_output=True,
        )
    except OSError as error:
        raise GitError(f"cannot run git: {error.strerror}") from error
    messages = os.fsdecode(done.stderr).splitlines()
    if done.returncode != 0:
        raise GitError(messages[0] if messages else f"git stopped with code {done.returncode}")
    return done.stdout, messages
