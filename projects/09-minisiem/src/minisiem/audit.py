"""Remember who did what: logins, searches, and every change that a person makes.

An entry is written in the same transaction as the change. So there is no change without an entry,
and if the entry cannot be written, nothing changes.
"""

from __future__ import annotations

import os
import pwd
import sqlite3
from dataclasses import dataclass
from datetime import datetime

from minisiem.schema import format_time

TABLES = (
    # AUTOINCREMENT: a number is never used twice. So a gap in the numbers means that somebody has
    # deleted an entry.
    """CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT NOT NULL,
        who TEXT NOT NULL,
        sender TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL
    )""",
    """CREATE TRIGGER IF NOT EXISTS audit_never_changes BEFORE UPDATE ON audit
    BEGIN SELECT raise(ABORT, 'an entry of the audit log is never changed'); END""",
)


@dataclass(frozen=True)
class Actor:
    """Somebody who does something."""

    who: str  # only a name that was proven. "": nobody is logged in
    sender: str  # the address of his computer, or "" for the terminal


@dataclass(frozen=True)
class Entry:
    id: int
    time: str
    who: str
    sender: str
    action: str
    detail: str


def terminal() -> Actor:
    """Return who uses the command line."""
    # Not getpass.getuser(). It believes the variable LOGNAME, and everybody can change that one.
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:  # in a container, there is often a number without a name
        name = str(os.getuid())
    # A user of the dashboard cannot have a ":" in his name, so nobody can look like this.
    return Actor(f"terminal:{name}", "")


def write(db: sqlite3.Connection, actor: Actor, action: str, detail: str, now: datetime) -> None:
    """Add an entry. Call it inside of the transaction that makes the change."""
    prepare(db)
    db.execute(
        "INSERT INTO audit (time, who, sender, action, detail) VALUES (?, ?, ?, ?, ?)",
        (format_time(now), actor.who, actor.sender, action, detail),
    )


def prepare(db: sqlite3.Connection) -> None:
    for statement in TABLES:
        db.execute(statement)


def read(db: sqlite3.Connection, before: int, limit: int) -> list[Entry]:
    """Return the entries with a smaller number than this, the newest one first."""
    prepare(db)
    rows = db.execute(
        """SELECT id, time, who, sender, action, detail FROM audit
        WHERE id < ? ORDER BY id DESC LIMIT ?""",
        (before, limit),
    )
    return [Entry(*row) for row in rows]


def prune(db: sqlite3.Connection, before: datetime) -> int:
    """Delete the entries from before this time, and return how many."""
    # They have names and addresses of people, like the events. The caller writes a new entry about
    # it. So somebody who uses this to hide something cannot hide that he did it.
    prepare(db)
    return db.execute("DELETE FROM audit WHERE time < ?", (format_time(before),)).rowcount
