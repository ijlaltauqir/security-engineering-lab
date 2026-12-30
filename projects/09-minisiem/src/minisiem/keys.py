"""API keys: who may send events over HTTP.

The database has only the SHA-256 of a key. Who steals the database can check a guess with it, but
nobody can guess 256 random bits. This is why a fast hash is enough here. A password needs a slow
one, such as Argon2, because people choose passwords that can be guessed.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime

from minisiem.schema import format_time

# The name in front has no secret. With it, a scanner for secrets can find a key that somebody
# published by accident.
KEY = re.compile(r"minisiem_[0-9a-f]{64}")

TABLE = """CREATE TABLE IF NOT EXISTS api_keys (
    name TEXT PRIMARY KEY,
    hash TEXT NOT NULL UNIQUE,
    created TEXT NOT NULL,
    stored INTEGER NOT NULL DEFAULT 0,
    last_event TEXT NOT NULL DEFAULT ''
)"""


class NameTaken(Exception):
    """There is already a key with this name."""


@dataclass(frozen=True)
class Key:
    name: str
    hash: str
    created: str
    stored: int
    last_event: str  # when it arrived, or "" if there was never one


def create_key(db: sqlite3.Connection, name: str, now: datetime) -> str:
    """Return a new key. This is the only moment when anybody can see it."""
    key = f"minisiem_{secrets.token_hex(32)}"
    db.execute(TABLE)
    try:
        db.execute(
            "INSERT INTO api_keys (name, hash, created) VALUES (?, ?, ?)",
            (name, _hash(key), format_time(now)),
        )
    except sqlite3.IntegrityError as error:
        raise NameTaken(name) from error
    return key


def find_key(db: sqlite3.Connection, key: str) -> Key | None:
    """Return who has this key, or None."""
    if not KEY.fullmatch(key):
        return None
    # SQLite compares byte by byte, and stops at the first difference. For a password, this would be
    # a mistake: the time says how much of a guess is right. Here, it only says something about the
    # hash, and nobody can choose a key with a certain hash.
    found = db.execute(
        "SELECT name, hash, created, stored, last_event FROM api_keys WHERE hash = ?", (_hash(key),)
    ).fetchone()
    return Key(*found) if found else None


def count_events(db: sqlite3.Connection, key: Key, events: int, now: datetime) -> bool:
    """Write down that this key was used. False: somebody has revoked it."""
    # The hash and not the name, because there can be a new key with the old name.
    changed = db.execute(
        "UPDATE api_keys SET stored = stored + ?, last_event = ? WHERE hash = ?",
        (events, format_time(now), key.hash),
    )
    return changed.rowcount == 1


def list_keys(db: sqlite3.Connection) -> list[Key]:
    if not _table_exists(db):
        return []
    rows = db.execute("SELECT name, hash, created, stored, last_event FROM api_keys ORDER BY name")
    return [Key(*row) for row in rows]


def revoke_key(db: sqlite3.Connection, name: str) -> bool:
    """Delete a key. False: there is no key with this name."""
    if not _table_exists(db):
        return False
    return db.execute("DELETE FROM api_keys WHERE name = ?", (name,)).rowcount == 1


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _table_exists(db: sqlite3.Connection) -> bool:
    exists = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'api_keys'"
    return db.execute(exists).fetchone() is not None
