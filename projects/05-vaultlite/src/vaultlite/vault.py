"""The operations of the vault, from create to audit.

Each one opens the file, does its work and forgets everything. Between two operations,
no password and no entry stays in a variable of this module.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from passaudit.strength import bundled_words

from vaultlite.container import DEFAULT_COST, cost_of, seal, unseal
from vaultlite.entries import Entry, clean_name, decode, encode
from vaultlite.errors import EntryError, UnusablePassword
from vaultlite.kdf import Cost, same_password
from vaultlite.storage import (
    locked,
    read_file,
    refuse_bad_target,
    refuse_foreign_file,
    write_file,
)
from vaultlite.weakness import Audit, judge


@dataclass
class _Opened:
    """Everything that a save writes. Each operation changes one of the three."""

    entries: dict[str, Entry]
    master: str = field(repr=False)
    cost: Cost


def create(path: Path, master: str, cost: Cost = DEFAULT_COST) -> None:
    """Make a new, empty vault. A file that is already there is never replaced."""
    # The slow part comes first, so there is almost no time between the question if the
    # name is free and the write.
    _write_new(path, seal(encode({}), master, cost))


def add(path: Path, master: str, name: str, entry: Entry) -> None:
    name = clean_name(name)
    with _changing(path, master) as vault:
        _refuse_taken(vault.entries, name)
        vault.entries[name] = entry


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
    with _changing(path, master) as vault:
        _existing(vault.entries, name)
        del vault.entries[name]


def change_master(path: Path, master: str, new_master: str) -> None:
    """Encrypt the vault with another master password.

    Copies that already exist do not change. They still open with the old password.
    """
    with _changing(path, master) as vault:
        if same_password(master, new_master):
            # The user believes afterwards that the old password is worth nothing.
            raise UnusablePassword("the new master password is the same as the old one")
        vault.master = new_master


def upgrade(
    path: Path,
    master: str,
    memory_kib: int = DEFAULT_COST.memory_kib,
    passes: int = DEFAULT_COST.passes,
) -> tuple[Cost, Cost]:
    """Make guesses more expensive, never cheaper. Return the cost before and after."""
    with _changing(path, master) as vault:
        before = vault.cost
        # The save runs Argon2id with the new cost. If this computer does not have enough
        # memory for it, that is an error before the old file is replaced.
        vault.cost = before.raised_to(memory_kib, passes)
    return before, vault.cost


def copy(source: Path, master: str, target: Path) -> int:
    """Make a backup, or bring one back. Return the number of entries.

    The copy is encrypted like the vault, because it has exactly the same bytes.
    """
    sealed = read_file(source)
    # A damaged file must not become a backup, and the user must know the password for it.
    count = len(decode(unseal(sealed, master)))
    # The bytes that were checked. A second read could find another file.
    _write_new(target, sealed)
    return count


def audit(path: Path, master: str, words: Mapping[str, int] | None = None) -> Audit:
    """Find weak and repeated passwords. ``words`` are common ones, the most common first."""
    return judge(_read(path, master), master, bundled_words() if words is None else words)


def _read(path: Path, master: str) -> dict[str, Entry]:
    # This needs no lock. A save replaces the file in one step, so there is always a
    # complete vault here, the old one or the new one.
    return decode(unseal(read_file(path), master))


def _write_new(path: Path, sealed: bytes) -> None:
    with locked(path):
        refuse_bad_target(path)
        write_file(path, sealed)


@contextmanager
def _changing(path: Path, master: str) -> Iterator[_Opened]:
    """Open the vault, let the caller change it, and save it.

    If the caller raises an error, nothing is saved.
    """
    # Before the lock, so that a wrong path or sudo leaves no lock file behind.
    refuse_foreign_file(path)
    # The lock is taken before the read. If two programs read the same old vault, the
    # second save would delete the entry of the first one.
    with locked(path):
        sealed = read_file(path)
        # Without a change, the cost stays the same. A stronger vault must not become
        # weaker with a save.
        vault = _Opened(decode(unseal(sealed, master)), master, cost_of(sealed))
        yield vault
        write_file(path, seal(encode(vault.entries), vault.master, vault.cost))


def _refuse_taken(entries: dict[str, Entry], name: str) -> None:
    if name in entries:
        # To replace it would destroy a password, maybe the only copy.
        raise EntryError("there is already an entry with this name")


def _existing(entries: dict[str, Entry], name: str) -> Entry:
    if name not in entries:
        # The name is not in the message. Maybe the user typed a password by mistake.
        raise EntryError("there is no entry with this name")
    return entries[name]
