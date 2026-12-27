"""The operations of the vault: create, add, get, names and delete.

Each one opens the file, does its work and forgets everything. Between two operations,
no password and no entry stays in a variable of this module.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from vaultlite.container import DEFAULT_COST, cost_of, seal, unseal
from vaultlite.entries import Entry, clean_name, decode, encode
from vaultlite.errors import EntryError
from vaultlite.kdf import Cost
from vaultlite.storage import (
    locked,
    read_file,
    refuse_existing_file,
    refuse_foreign_file,
    write_file,
)


def create(path: Path, master: str, cost: Cost = DEFAULT_COST) -> None:
    """Make a new, empty vault. A file that is already there is never replaced."""
    # The slow part comes first, so there is almost no time between the question if the
    # name is free and the write.
    sealed = seal(encode({}), master, cost)
    with locked(path):
        refuse_existing_file(path)
        write_file(path, sealed)


def add(path: Path, master: str, name: str, entry: Entry) -> None:
    name = clean_name(name)
    with _changing(path, master) as entries:
        _refuse_taken(entries, name)
        entries[name] = entry


def check_free(path: Path, master: str, name: str) -> None:
    """Raise the error that ``add`` would raise. It is only early news: ``add`` checks again."""
    _refuse_taken(_read(path, master), clean_name(name))


def get(path: Path, master: str, name: str) -> Entry:
    name = clean_name(name)
    return _existing(_read(path, master), name)


def names(path: Path, master: str) -> list[str]:
    """Return only the names, so that a list never shows a password by accident."""
    return sorted(_read(path, master), key=str.casefold)


def delete(path: Path, master: str, name: str) -> None:
    name = clean_name(name)
    with _changing(path, master) as entries:
        _existing(entries, name)
        del entries[name]


def _read(path: Path, master: str) -> dict[str, Entry]:
    # This needs no lock. A save replaces the file in one step, so there is always a
    # complete vault here, the old one or the new one.
    return decode(unseal(read_file(path), master))


@contextmanager
def _changing(path: Path, master: str) -> Iterator[dict[str, Entry]]:
    """Open the vault, let the caller change the entries, and save them.

    If the caller raises an error, nothing is saved.
    """
    # Before the lock, so that a wrong path or sudo leaves no lock file behind.
    refuse_foreign_file(path)
    # The lock is taken before the read. If two programs read the same old vault, the
    # second save would delete the entry of the first one.
    with locked(path):
        sealed = read_file(path)
        entries = decode(unseal(sealed, master))
        yield entries
        # The same cost as before. A stronger vault must not become weaker with a save.
        write_file(path, seal(encode(entries), master, cost_of(sealed)))


def _refuse_taken(entries: dict[str, Entry], name: str) -> None:
    if name in entries:
        # To replace it would destroy a password, maybe the only copy.
        raise EntryError("there is already an entry with this name")


def _existing(entries: dict[str, Entry], name: str) -> Entry:
    if name not in entries:
        # The name is not in the message. Maybe the user typed a password by mistake.
        raise EntryError("there is no entry with this name")
    return entries[name]
