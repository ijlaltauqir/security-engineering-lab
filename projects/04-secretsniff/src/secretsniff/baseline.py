"""A list of known secrets, so that a scan reports only the new ones.

The list is a file in the repository, and everybody who can read it must not learn a secret from
it. So it has only hashes. A normal hash is not enough for a weak password, because anybody can
hash a long list of passwords and compare. scrypt makes every single guess slow.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from pathlib import Path
from typing import NamedTuple

from secretsniff.engine import Finding

_VERSION = 1  # says how the hashes are made. If that changes, this number must change too
_SALT_BYTES = 16
# One of the settings that OWASP recommends for passwords. It needs 16 MB of memory.
SCRYPT = {"n": 2**14, "r": 8, "p": 5}


class BaselineError(Exception):
    """The file cannot be used. The text says why."""


class Entry(NamedTuple):
    """One known secret. All three must be the same, so an entry never covers more than it says."""

    path: str  # from the scanned folder on
    rule: str
    hash: str


class Baseline:
    def __init__(self, file: str, salt: bytes, entries: set[Entry]) -> None:
        self.file = file
        self.salt = salt
        self.entries = entries
        self.used: set[Entry] = set()
        self._places = {(entry.path, entry.rule) for entry in entries}
        self._hashes: dict[bytes, str] = {}

    def has(self, path: str, found: Finding) -> bool:
        # The hash is slow on purpose. So first look if it can make a difference.
        if (path, found.rule.id) not in self._places:
            return False
        entry = self._entry(path, found)
        if entry not in self.entries:
            return False
        self.used.add(entry)
        return True

    def add(self, path: str, found: Finding) -> None:
        self.entries.add(self._entry(path, found))

    def _entry(self, path: str, found: Finding) -> Entry:
        if found.fingerprint not in self._hashes:
            slow = hashlib.scrypt(found.fingerprint, salt=self.salt, dklen=32, **SCRYPT)
            self._hashes[found.fingerprint] = slow.hex()
        return Entry(path, found.rule.id, self._hashes[found.fingerprint])

    def save(self) -> None:
        document = {
            "version": _VERSION,
            "salt": self.salt.hex(),
            # Sorted, so that Git shows only what really changed.
            "known": [entry._asdict() for entry in sorted(self.entries)],
        }
        Path(self.file).write_text(json.dumps(document, indent=2) + "\n", encoding="ascii")


def new_baseline(file: str) -> Baseline:
    """Return an empty list for this file. It is written later, when the scan is done.

    If the file is there already, its salt stays. So the hash of an old secret stays the same too,
    and a reviewer sees only the new entries. A file that is no baseline is never overwritten.
    """
    if os.path.lexists(file):
        return Baseline(file, load_baseline(file).salt, set())
    return Baseline(file, secrets.token_bytes(_SALT_BYTES), set())


def load_baseline(file: str) -> Baseline:
    """Strict on purpose, as with the rules. Raises BaselineError for everything unknown."""
    try:
        document = json.loads(Path(file).read_bytes())
    except OSError as error:
        raise BaselineError(f"cannot read {file!r}: {error.strerror}") from error
    except (ValueError, RecursionError) as error:  # ValueError: no JSON, or no UTF-8
        raise BaselineError(f"{file!r} is not valid JSON: {error}") from error

    _check_names(document, ("version", "salt", "known"), repr(file))
    # type() and not only ==: for Python, true and 1.0 are also the number 1.
    if type(document["version"]) is not int or document["version"] != _VERSION:
        raise BaselineError(f"{file!r}: version must be {_VERSION}")
    salt = document["salt"]
    if not _is_hex(salt, _SALT_BYTES):
        raise BaselineError(f"{file!r}: salt must be {_SALT_BYTES} bytes in hex")
    if not isinstance(document["known"], list):
        raise BaselineError(f"{file!r}: known must be a list")
    entries = {
        _read_entry(entry, f"{file!r}: entry {number}")
        for number, entry in enumerate(document["known"], start=1)
    }
    return Baseline(file, bytes.fromhex(salt), entries)


def _read_entry(entry: object, place: str) -> Entry:
    _check_names(entry, Entry._fields, place)
    if not all(isinstance(value, str) and value for value in entry.values()):
        raise BaselineError(f"{place}: path, rule and hash must be texts, and not empty")
    if not _is_hex(entry["hash"], 32):
        raise BaselineError(f"{place}: hash must be 32 bytes in hex")
    return Entry(**entry)


def _check_names(table: object, wanted: tuple[str, ...], place: str) -> None:
    if not isinstance(table, dict) or set(table) != set(wanted):
        raise BaselineError(f"{place} must have exactly these names: {', '.join(wanted)}")


def _is_hex(value: object, size: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{size * 2}}}", value) is not None
