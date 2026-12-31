"""Who may use the dashboard: names, roles, passwords and logins.

A password is stored as Argon2id. Each guess then needs 64 MB of memory and a tenth of a second,
also for somebody who has stolen the database. A session has 256 random bits, which nobody can
guess, so SHA-256 is enough there. keys.py says more about this.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from passaudit.strength import bundled_words, estimate

from minisiem import audit
from minisiem.audit import Actor
from minisiem.schema import format_time
from minisiem.storage import writing

# Each role may do everything that the one before it may do.
ROLES = ("viewer", "analyst", "admin")

# RFC 9106 recommends this if 2 GB are too much. A flood of logins must not fill the memory.
HASHER = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)
# NIST SP 800-63B-4 wants 15 characters if there is no second factor.
SHORTEST_PASSWORD = 15
LONGEST_PASSWORD = 256
# What passaudit gives to a password that needs 10,000,000,000 guesses or more.
GOOD_SCORE = 4

# A session ends after half an hour without a click, and always after one working day.
IDLE = timedelta(minutes=30)
LONGEST_SESSION = timedelta(hours=12)
# Not for each page, because every write has to wait for the other programs that write.
WRITE_LAST_USED = timedelta(minutes=1)

TABLES = (
    """CREATE TABLE IF NOT EXISTS users (
        name TEXT PRIMARY KEY,
        role TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
        password TEXT NOT NULL,
        created TEXT NOT NULL,
        last_login TEXT NOT NULL DEFAULT ''
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        hash TEXT PRIMARY KEY,
        user TEXT NOT NULL,
        begun TEXT NOT NULL,
        last_used TEXT NOT NULL
    )""",
)


class UserError(Exception):
    """This is not possible. The text says why, and is safe to print."""


@dataclass(frozen=True)
class User:
    name: str
    role: str
    created: str
    last_login: str  # "" if there was never one

    def may(self, role: str) -> bool:
        """Is his role this one, or a higher one?"""
        return ROLES.index(self.role) >= ROLES.index(role)


def prepare(db: sqlite3.Connection) -> None:
    for table in TABLES:
        db.execute(table)


# --- for the operator, in the terminal


def create_user(db: sqlite3.Connection, name: str, role: str, now: datetime, actor: Actor) -> str:
    """Return the first password. It is random, so nobody begins with "Welcome2026"."""
    password = secrets.token_urlsafe(18)
    with writing(db, max_bytes=None):
        prepare(db)
        added = db.execute(
            "INSERT OR IGNORE INTO users (name, role, password, created) VALUES (?, ?, ?, ?)",
            (name, role, _hash_password(password), format_time(now)),
        )
        if not added.rowcount:
            raise UserError(f"there is already a user {name!r}")
        audit.write(db, actor, "user added", f"{name} as {role}", now)
    return password


def reset_password(db: sqlite3.Connection, name: str, now: datetime, actor: Actor) -> str:
    """Return a new password. Everybody who used the old one is logged out."""
    password = secrets.token_urlsafe(18)
    with writing(db, max_bytes=None):
        prepare(db)
        _change(db, name, "password", _hash_password(password))
        _end_sessions(db, name)
        audit.write(db, actor, "password reset", name, now)
    return password


def set_role(db: sqlite3.Connection, name: str, role: str, now: datetime, actor: Actor) -> None:
    """Change the role. It is read again for each page, so this works at once."""
    with writing(db, max_bytes=None):
        prepare(db)
        _change(db, name, "role", role)
        audit.write(db, actor, "role changed", f"{name} is now {role}", now)


def remove_user(db: sqlite3.Connection, name: str, now: datetime, actor: Actor) -> None:
    with writing(db, max_bytes=None):
        prepare(db)
        # Or his old session would work again when there is a new user with this name.
        _end_sessions(db, name)
        if not db.execute("DELETE FROM users WHERE name = ?", (name,)).rowcount:
            raise UserError(f"there is no user {name!r}")
        audit.write(db, actor, "user removed", name, now)


def list_users(db: sqlite3.Connection) -> list[User]:
    prepare(db)
    rows = db.execute("SELECT name, role, created, last_login FROM users ORDER BY name")
    return [User(*row) for row in rows]


def _change(db: sqlite3.Connection, name: str, column: str, value: str) -> None:
    # The column is one of two fixed words above.
    changed = db.execute(f"UPDATE users SET {column} = ? WHERE name = ?", (value, name))  # noqa: S608
    if not changed.rowcount:
        raise UserError(f"there is no user {name!r}")


# --- passwords


def _hash_password(password: str) -> str:
    return HASHER.hash(_normal(password))


def _normal(password: str) -> str:
    # An "é" is one character on one keyboard, and "e" with an accent on another one.
    return unicodedata.normalize("NFC", password)


def _is_right(stored: str, password: str) -> bool:
    try:
        return HASHER.verify(stored, _normal(password))
    except VerifyMismatchError:
        # Only this error means "wrong". All others, such as a damaged hash, go up. They are no
        # login either, but the operator must hear about them.
        return False


@cache
def _nobody() -> str:
    """The hash of a password that nobody knows."""
    return _hash_password(secrets.token_urlsafe(32))


def _check_new_password(name: str, password: str) -> None:
    if not SHORTEST_PASSWORD <= len(password) <= LONGEST_PASSWORD:
        raise UserError(f"a password needs {SHORTEST_PASSWORD} to {LONGEST_PASSWORD} characters")
    # His own name is the first word that an attacker tries.
    strength = estimate(password, {**bundled_words(), name: 1})
    if strength.score < GOOD_SCORE:
        raise UserError(f"this password is too easy to guess. {' '.join(strength.advice)}".strip())


# --- sessions


def log_in(
    db: sqlite3.Connection, name: str, password: str, now: datetime, sender: str
) -> str | None:
    """Return the secret of a new session, or None."""
    row = db.execute("SELECT password FROM users WHERE name = ?", (name,)).fetchone()
    # Also calculate if there is no such user. Or the answer would come much faster, and an
    # attacker could find out which names are right.
    stored = row[0] if row else _nobody()
    is_right = _is_right(stored, password)
    with writing(db, max_bytes=None):
        token = _begin_session(db, name, stored, now) if is_right else None
        if token:
            db.execute("UPDATE users SET last_login = ? WHERE name = ?", (format_time(now), name))
            audit.write(db, Actor(name, sender), "login", "", now)
        else:
            # Not the wrong name. Many people type their password into the wrong field.
            detail = f"as {name}" if row else "with a name that does not exist"
            audit.write(db, Actor("", sender), "login failed", detail, now)
    return token


def _begin_session(db: sqlite3.Connection, name: str, stored: str, now: datetime) -> str | None:
    old = format_time(now - IDLE), format_time(now - LONGEST_SESSION)
    db.execute("DELETE FROM sessions WHERE last_used < ? OR begun < ?", old)
    token = secrets.token_urlsafe(32)
    # The password was checked a moment ago. If the operator has changed it since then, the hash is
    # another one, and there is no session.
    added = db.execute(
        """INSERT INTO sessions (hash, user, begun, last_used)
        SELECT ?, name, ?, ? FROM users WHERE name = ? AND password = ?""",
        (_hash_token(token), format_time(now), format_time(now), name, stored),
    )
    return token if added.rowcount else None


def find_session(db: sqlite3.Connection, token: str, now: datetime) -> User | None:
    """Return who has this session. None: nobody, or it is over."""
    row = db.execute(
        """SELECT last_used, name, role, created, last_login
        FROM sessions JOIN users ON users.name = sessions.user
        WHERE hash = ? AND last_used >= ? AND begun >= ?""",
        (_hash_token(token), format_time(now - IDLE), format_time(now - LONGEST_SESSION)),
    ).fetchone()
    if row is None:
        return None
    last_used, *user = row
    if last_used < format_time(now - WRITE_LAST_USED):
        db.execute(
            "UPDATE sessions SET last_used = ? WHERE hash = ?",
            (format_time(now), _hash_token(token)),
        )
    return User(*user)


def log_out(db: sqlite3.Connection, token: str, now: datetime, actor: Actor) -> None:
    with writing(db, max_bytes=None):
        db.execute("DELETE FROM sessions WHERE hash = ?", (_hash_token(token),))
        audit.write(db, actor, "logout", "", now)


def change_password(
    db: sqlite3.Connection, name: str, old: str, new: str, now: datetime, sender: str
) -> str:
    """Return the secret of a new session. All old ones are over, also the one of a thief."""
    row = db.execute("SELECT password FROM users WHERE name = ?", (name,)).fetchone()
    # He is logged in, but maybe this is somebody else who found his computer open.
    if row is None or not _is_right(row[0], old):
        with writing(db, max_bytes=None):
            audit.write(
                db, Actor(name, sender), "password not changed", "the old one is wrong", now
            )
        raise UserError("the old password is wrong")
    _check_new_password(name, new)
    hashed = _hash_password(new)
    with writing(db, max_bytes=None):
        changed = db.execute(
            "UPDATE users SET password = ? WHERE name = ? AND password = ?", (hashed, name, row[0])
        )
        if not changed.rowcount:
            raise UserError("somebody else has changed this password a moment ago")
        _end_sessions(db, name)
        audit.write(db, Actor(name, sender), "password changed", "", now)
        return _begin_session(db, name, hashed, now)


def _end_sessions(db: sqlite3.Connection, name: str) -> None:
    db.execute("DELETE FROM sessions WHERE user = ?", (name,))


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
