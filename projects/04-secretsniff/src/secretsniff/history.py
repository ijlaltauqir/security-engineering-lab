"""Find every version of every file in the history of a Git repository, or in the next commit.

Git does not store changes. For every version of a file it stores the whole content, as an
object with an ID. So nothing here reads a diff: Git lists the commits and the versions that
each of them added, and then every version is read and scanned like a normal file.

The oldest commit comes first. So the first place of a secret is the commit that brought it in.
"""

from __future__ import annotations

import errno
import os
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field

from secretsniff.files import too_large
from secretsniff.git import GitError, git_command, git_environment, run_git
from secretsniff.ignore import is_ignored

_DELETED = b"000000"
_OTHER_REPOSITORY = b"160000"  # a submodule: Git stores only the ID of a commit there
_CHUNK = 1_000_000


@dataclass(frozen=True)
class Version:
    commit: str  # empty for the next commit, because it has no ID yet
    path: str | None  # None is the message of the commit
    object_id: str


@dataclass
class History:
    versions: list[Version] = field(default_factory=list)  # from the oldest to the newest
    skipped: dict[str, str] = field(default_factory=dict)  # path and reason
    problems: list[str] = field(default_factory=list)


def list_history(folder: str, patterns: Iterable[list[str]]) -> History:
    """List what every commit added. Raises GitError if Git cannot read the history."""
    history = History()
    if _ask(folder, history, "rev-parse", "--is-shallow-repository").strip() != b"false":
        history.problems.append(
            "this is a shallow clone, so older commits are missing. "
            "'git fetch --unshallow' gets them"
        )
    # --all: every branch, tag and stash, and not only the current branch.
    # --date-order: by date, but never a commit before its parents, even if a clock was wrong.
    commits = _ask(folder, history, "rev-list", "--all", "--date-order", "--reverse")
    changes = _ask(
        folder,
        history,
        *("diff-tree", "--stdin", "-r", "-z"),
        "--always",  # also name a commit without changes, because it has a message
        "--root",  # the first commit has nothing to compare with. This shows all its files
        # Without this, a merge shows nothing. But a person can add a secret while merging.
        "--diff-merges=first-parent",
        stdin=commits,
    )
    _read_changes(changes, patterns, history)
    return history


def list_staged(patterns: Iterable[list[str]]) -> History:
    """List what the next commit adds. Raises GitError if Git cannot say it.

    The files in the folder are not the answer, because they can have changes that are not staged.
    There is no folder as argument, because only Git knows what is in the next commit. For
    "git commit -a" it makes a second list of staged files, and tells only the hook where it is.
    """
    history = History()
    try:
        before = _ask(None, history, "rev-parse", "--verify", "HEAD^{tree}")
    except GitError:
        # There is no commit yet. So compare with an empty folder, and everything is new.
        before = _ask(None, history, "hash-object", "-t", "tree", "--stdin")
    changes = _ask(None, history, "diff-index", "--cached", "-z", before.decode().strip())
    _read_changes(changes, patterns, history)
    return history


def _ask(folder: str | None, history: History, *args: str, stdin: bytes = b"") -> bytes:
    output, warnings = run_git(folder, *args, stdin=stdin)
    history.problems += [f"git: {warning}" for warning in warnings]
    return output


def _read_changes(changes: bytes, patterns: Iterable[list[str]], history: History) -> None:
    """Read the answer of diff-tree or diff-index. There are two parts for each file:

    :100644 100644 <old object> <new object> M
    path/of/the/file

    diff-tree also gives the ID of every commit, in front of its files.
    """
    commit = ""
    seen = set()
    parts = iter(changes.split(b"\0"))
    for part in parts:
        if not part.startswith(b":"):
            if part:  # there is an empty part at the end
                commit = part.decode()
                history.versions.append(Version(commit, None, commit))
            continue
        path = os.fsdecode(next(parts))
        _, mode, _, object_id, status = part.split()
        if status == b"U":  # only in the next commit. There is no content before it is solved
            history.problems.append(f"merge conflict in {path}")
            continue
        # The same content at the same path comes again with every merge and every revert.
        if mode == _DELETED or (path, object_id) in seen:
            continue
        seen.add((path, object_id))
        if is_ignored(path, patterns):
            history.skipped[path] = "--ignore"
        elif mode == _OTHER_REPOSITORY:
            history.skipped[path] = "other Git repository"
        else:
            history.versions.append(Version(commit, path, object_id.decode()))


def start_reader(folder: str | None) -> subprocess.Popen[bytes]:
    """Start one Git that reads many objects. A new Git for each of them would be slow."""
    return subprocess.Popen(  # noqa: S603  a list and no shell, so a name is never a command
        git_command(folder, "cat-file", "--batch"),
        env=git_environment(folder),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        # Not the terminal, because the text can have anything from the repository in it. And not
        # a pipe, because nobody reads it, and a full pipe would stop Git forever.
        stderr=subprocess.DEVNULL,
    )


def read_object(reader: subprocess.Popen[bytes], object_id: str, limit: int) -> bytes:
    """Read one object. The answer is a line with ID, type and size, then the content.

    An OSError is about this object, and the next one can still be read. After a GitError,
    nothing more can be read.
    """
    try:
        os.write(reader.stdin.fileno(), f"{object_id}\n".encode())
    except BrokenPipeError:
        raise _stopped(object_id) from None
    header = reader.stdout.readline().split()
    if header[1:] == [b"missing"]:
        raise OSError(errno.ENOENT, "missing or damaged in this repository, see 'git fsck'")
    if len(header) != 3:
        raise _stopped(object_id)

    size = int(header[2])
    if size > limit:
        # Throw it away in small parts. If it stays there, the next answer starts with it.
        left = size + 1
        while left > 0 and (part := reader.stdout.read(min(left, _CHUNK))):
            left -= len(part)
        raise too_large(limit)
    content = reader.stdout.read(size + 1)  # Git adds a line break
    if len(content) <= size:
        raise _stopped(object_id)
    return content[:-1]


def _stopped(object_id: str) -> GitError:
    return GitError(
        f"git stopped at the object {object_id}. It can be damaged, or this is a partial clone "
        "and it was never downloaded"
    )
