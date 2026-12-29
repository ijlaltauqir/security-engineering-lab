"""Copy the event log into SQLite, so that it can answer questions.

The log stays the original. The honeypot only adds lines to it, and this file only reads them. So
the database can be deleted and made again at any time.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from honeytrap.server import owner
from honeytrap.sessions import group
from honeytrap.tools import tools_in

# SQLite has a place for this in every file: "hon", and the version of the tables below.
FORMAT = int.from_bytes(b"hon\x01")

SCHEMA = (
    # How far each log was read.
    "CREATE TABLE logs (name TEXT PRIMARY KEY, position INTEGER NOT NULL)",
    # The line is kept as it was. The other columns are only to find it. The CHECK is here,
    # because one line that SQLite cannot read would break every later question about all lines.
    """CREATE TABLE events (
        id INTEGER PRIMARY KEY,
        time TEXT NOT NULL,
        event TEXT NOT NULL,
        connection TEXT,
        line TEXT NOT NULL CHECK (json_valid(line))
    )""",
    "CREATE INDEX events_by_connection ON events (connection)",
    """CREATE TABLE connections (
        id TEXT PRIMARY KEY,
        client TEXT NOT NULL,
        started TEXT NOT NULL,
        ended TEXT NOT NULL,
        trap TEXT,
        logins INTEGER NOT NULL,
        commands INTEGER NOT NULL,
        session TEXT
    )""",
    "CREATE INDEX connections_by_client ON connections (client, started)",
    "CREATE INDEX connections_by_session ON connections (session)",
    "CREATE TABLE tags (connection TEXT, tag TEXT, PRIMARY KEY (connection, tag))",
    """CREATE VIEW sessions AS SELECT
        session AS id,
        client,
        min(started) AS started,
        max(ended) AS ended,
        count(*) AS connections,
        sum(logins) AS logins,
        sum(commands) AS commands,
        group_concat(DISTINCT trap) AS traps,
        (SELECT group_concat(DISTINCT tag) FROM tags JOIN connections AS its
            ON its.id = tags.connection WHERE its.session = connections.session) AS tools
    FROM connections GROUP BY session""",
    f"PRAGMA application_id = {FORMAT}",
)

# Each event can tell something new about its connection. The first one creates the row. It is
# always "connect", and only this one knows the trap.
SAVE_CONNECTION = """
    INSERT INTO connections (id, client, started, ended, trap, logins, commands)
    VALUES (:connection, :client, :time, :time, :trap, :logins, :commands)
    ON CONFLICT (id) DO UPDATE SET
        started = min(started, excluded.started),
        ended = max(ended, excluded.ended),
        logins = logins + excluded.logins,
        commands = commands + excluded.commands
"""

# The honeypot cannot write a longer line. With --max-bytes at its maximum, there is 1 MB of
# data, and up to 12 characters for one of them ("\ud83d\ude00").
LONGEST_LINE = 16 * 1024 * 1024

WORD = re.compile(r"[a-z]{1,20}")
CONNECTION_ID = re.compile(r"[0-9a-f]{16}")


class WrongFile(Exception):
    """This is not our database, or not the log that it should be. Nothing was stored."""


class NotAnEvent(Exception):
    """A line that the honeypot did not write, or not to its end."""


@dataclass(frozen=True)
class Event:
    line: str
    time: str
    name: str
    connection: str | None  # None for events about the honeypot itself, such as "started"
    client: str | None
    trap: str | None  # only in the event "connect"
    has_login: bool
    data: str  # only in the event "data"


@dataclass(frozen=True)
class Stored:
    events: int
    unreadable: int  # lines
    first_unreadable: int | None  # where this line begins, in bytes


def open_database(path: Path, create: bool = False) -> sqlite3.Connection:
    if create:
        # SQLite would make a file that everybody can read, and there are passwords in it.
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    # "rw" does not create a file. It is also not "ro", because after a crash, the next one who
    # opens the file has to repair it.
    uri = f"{path.absolute().as_uri()}?mode=rw"
    # None: a transaction begins only where we write BEGIN.
    db = sqlite3.connect(uri, uri=True, isolation_level=None)
    try:
        if create:
            with db:
                db.execute("BEGIN IMMEDIATE")
                if not db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]:
                    for statement in SCHEMA:
                        db.execute(statement)
        # Or we would write our tables into the database of another program.
        if db.execute("PRAGMA application_id").fetchone()[0] != FORMAT:
            raise WrongFile("this is not a database of this version of honeytrap")
        if not create:
            # Only store() changes something. If another command tries it, SQLite refuses.
            db.execute("PRAGMA query_only = ON")
    except BaseException:
        db.close()
        raise
    return db


def store(db: sqlite3.Connection, path: Path) -> Stored:
    """Add all events that are new in this log. Either all of them are stored, or none."""
    # "with db" is one transaction: commit at the end, or rollback after an error. The events and
    # the position are in the same one. So after a crash, no event is missing or there twice.
    with open(path, "rb") as log, db:
        # IMMEDIATE: we get the right to write now, before we read the position. Or two programs
        # could read the same position, and store the same events.
        db.execute("BEGIN IMMEDIATE")
        # The first line has a time and is never changed. So it is a better name for a log than
        # the name of the file: a log that was moved is still the same log.
        name = hashlib.sha256(log.readline(LONGEST_LINE)).hexdigest()
        start = position = _find_position(db, log, name)

        clients: set[str] = set()
        events = unreadable = 0
        first_unreadable = None
        for line in _whole_lines(log, start):
            try:
                event = parse_line(line)
                _save(db, event)
            except (NotAnEvent, sqlite3.IntegrityError):
                unreadable += 1
                if first_unreadable is None:
                    first_unreadable = position
            else:
                events += 1
                if event.client:
                    clients.add(event.client)
            position += len(line)

        if unreadable and not events and start == 0:
            raise WrongFile("no line in it is an event. Is this the right file?")
        for client in clients:
            _find_sessions(db, client)
        if position > start:
            db.execute("INSERT OR REPLACE INTO logs VALUES (?, ?)", (name, position))
    return Stored(events, unreadable, first_unreadable)


def _find_position(db: sqlite3.Connection, log: BinaryIO, name: str) -> int:
    """Say how much of this log is in the database already."""
    row = db.execute("SELECT position FROM logs WHERE name = ?", (name,)).fetchone()
    if row is None:
        return 0
    # There was the end of a line. If the file is shorter now, read() gives nothing.
    log.seek(row[0] - 1)
    if log.read(1) != b"\n":
        raise WrongFile("the log was cut or changed since the last time")
    return row[0]


def _whole_lines(log: BinaryIO, start: int) -> Iterator[bytes]:
    log.seek(start)
    # The honeypot can be in the middle of the last line. It is not an event before its newline,
    # so it has to wait for the next time.
    while (line := log.readline(LONGEST_LINE)).endswith(b"\n"):
        yield line
    if len(line) == LONGEST_LINE:
        raise WrongFile(f"there is a line with more than {LONGEST_LINE} bytes. This is no log")


def parse_line(line: bytes) -> Event:
    """Check everything that goes into a column. The columns are shown without escaping."""
    try:
        fields = json.loads(line.decode("ascii"))
        time = datetime.fromisoformat(fields["time"])
        if time.tzinfo is None:
            raise ValueError("a time without a zone")
        has_client = "id" in fields
        words = [fields["event"], fields.get("trap", "none")]
        if not all(WORD.fullmatch(word) for word in words):
            raise ValueError("a strange name")
        if has_client and not CONNECTION_ID.fullmatch(fields["id"]):
            raise ValueError("a strange id")
        data = fields.get("data", "")
        if not isinstance(data, str):
            raise ValueError("data that is no text")
        return Event(
            line=line.decode("ascii").rstrip("\n"),
            # Always in the same form, so that sorting the text is sorting the time.
            time=time.astimezone(UTC).isoformat(timespec="milliseconds"),
            name=fields["event"],
            connection=fields["id"] if has_client else None,
            client=owner(fields["source"]) if has_client else None,
            trap=fields.get("trap"),
            # The HTTP trap has its passwords in the event "request".
            has_login=fields["event"] == "login" or fields.get("password") is not None,
            data=data,
        )
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError) as error:
        raise NotAnEvent from error


def _save(db: sqlite3.Connection, event: Event) -> None:
    db.execute(
        "INSERT INTO events (time, event, connection, line) VALUES (?, ?, ?, ?)",
        (event.time, event.name, event.connection, event.line),
    )
    if event.connection is None:
        return
    db.execute(
        SAVE_CONNECTION,
        {
            "connection": event.connection,
            "client": event.client,
            "time": event.time,
            "trap": event.trap,
            "logins": int(event.has_login),
            "commands": int(event.name == "command"),
        },
    )
    if event.name == "data":
        db.executemany(
            "INSERT OR IGNORE INTO tags VALUES (?, ?)",
            [(event.connection, tool) for tool in tools_in(event.data)],
        )


def _find_sessions(db: sqlite3.Connection, client: str) -> None:
    # From the beginning each time. An older log can come later and join two sessions.
    connections = db.execute(
        "SELECT id, started, ended FROM connections WHERE client = ? ORDER BY started, id",
        (client,),
    )
    # list(): first read everything, and only then change the same table.
    for session, connection in list(group(connections)):
        db.execute(
            "UPDATE connections SET session = ? WHERE id = ? AND session IS NOT ?",
            (session, connection, session),
        )
