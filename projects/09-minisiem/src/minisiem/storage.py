"""Keep the events in SQLite, with an index of all words, and delete the old ones."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from minisiem.schema import Event, format_time

# SQLite has a place for this in every file: "sie", and the version of the tables below.
FORMAT = int.from_bytes(b"sie\x01")

# Another program can be writing. Better wait than lose events.
WAIT_SECONDS = 60
# How many events are deleted before others may write again.
DELETE_AT_ONCE = 10_000


def column(name: str) -> str:
    """Return the SQL for one field. The name must be a name from the schema.

    SQL has no "?" for names, only for values. So this is the one place where a text goes
    into the SQL, and nothing that a user types may come here before find_field() has seen it.
    """
    return f"json_extract(fields, '$.\"{name}\"')"


# The fields that people ask for most. Without an index, SQLite has to read all events.
INDEXED = ("source.ip", "user.name", "host.name")

SCHEMA = (
    # AUTOINCREMENT: without it, the number of a deleted event can be given to a new one. Then
    # an old alert would point to the wrong event.
    """CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fields TEXT NOT NULL CHECK (json_valid(fields))
    )""",
    """CREATE TRIGGER events_never_change BEFORE UPDATE ON events
    BEGIN SELECT raise(ABORT, 'an event is never changed'); END""",
    f"CREATE INDEX events_by_time ON events ({column('@timestamp')})",
    *(
        f'CREATE INDEX "events_by_{name}" ON events ({column(name)}, {column("@timestamp")})'
        for name in INDEXED
    ),
    # All values of an event as one text. The times are not in it, or "12" would find everything.
    # Not json_each: it returns a list as JSON, and there, "caf\u00e9" is not the word "café".
    """CREATE VIEW texts AS SELECT id, (
        SELECT group_concat(atom, ' ') FROM json_tree(fields)
        WHERE key NOT IN ('@timestamp', 'event.ingested', 'minisiem.claimed_time')
    ) AS text FROM events""",
    # The index of all words. content='' means that it has no second copy of the texts.
    "CREATE VIRTUAL TABLE words USING fts5 (text, content='')",
    # The database itself keeps the index up to date, so nobody can forget it.
    """CREATE TRIGGER add_words AFTER INSERT ON events BEGIN
        INSERT INTO words (rowid, text) SELECT id, text FROM texts WHERE id = new.id;
    END""",
    # Without a copy, FTS5 needs the old text again, to know which words to remove.
    """CREATE TRIGGER delete_words BEFORE DELETE ON events BEGIN
        INSERT INTO words (words, rowid, text)
            SELECT 'delete', id, text FROM texts WHERE id = old.id;
    END""",
    f"PRAGMA application_id = {FORMAT}",
)


class WrongFile(Exception):
    """This is not our database. Nothing was changed."""


@dataclass(frozen=True)
class Pruned:
    events: int
    gone: bool  # False: the events are deleted, but their bytes can still be in the "-wal" file


def open_database(path: Path, create: bool = False) -> sqlite3.Connection:
    if create:
        # SQLite would make a file that everybody can read. Logs have names and addresses in them.
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    # "rw" does not create a file. So a wrong name is an error, and not a new, empty database
    # where nothing was found.
    uri = f"{path.absolute().as_uri()}?mode=rw"
    # None: a transaction begins only where we write BEGIN.
    # check_same_thread: "collect" writes in other threads, but never in two at the same time.
    db = sqlite3.connect(
        uri, uri=True, isolation_level=None, timeout=WAIT_SECONDS, check_same_thread=False
    )
    try:
        if create:
            with db:
                db.execute("BEGIN IMMEDIATE")
                if not db.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]:
                    _create_tables(db)
        # Or we would write our tables into the database of another program.
        if db.execute("PRAGMA application_id").fetchone()[0] != FORMAT:
            raise WrongFile("this is not a database of this version of minisiem")
        if create:
            # Changes go into a second file ("-wal") first. So people can search while events
            # come in.
            db.execute("PRAGMA journal_mode = WAL")
        # SQLite only marks deleted data as free. With this, it writes zeros over it.
        db.execute("PRAGMA secure_delete = ON")
    except BaseException:
        db.close()
        raise
    return db


def open_in_memory() -> sqlite3.Connection:
    """Return an empty database that is gone when it is closed. The tests of rules use it."""
    db = sqlite3.connect(":memory:", isolation_level=None)
    _create_tables(db)
    return db


def _create_tables(db: sqlite3.Connection) -> None:
    for statement in SCHEMA:
        db.execute(statement)


@contextmanager
def writing(db: sqlite3.Connection, max_bytes: int | None) -> Iterator[None]:
    """One transaction: everything in the block is stored or, after any error, nothing."""
    # A full database refuses new events and keeps the old ones. If it made room, an attacker
    # could wash away his traces with a flood of harmless events. None is for alerts. They have no
    # limit, or the same flood would switch them off.
    if max_bytes is not None:
        pages = max_bytes // db.execute("PRAGMA page_size").fetchone()[0]
        db.execute(f"PRAGMA max_page_count = {pages}")
    # "with db" is commit at the end, or rollback after an error.
    with db:
        db.execute("BEGIN IMMEDIATE")
        yield


def insert(db: sqlite3.Connection, event: Event) -> None:
    # json.dumps escapes everything that is not ASCII. So the text is also harmless when
    # somebody prints it.
    line = json.dumps(event, separators=(",", ":"))
    db.execute("INSERT INTO events (fields) VALUES (?)", (line,))


def add(db: sqlite3.Connection, events: Iterable[Event], max_bytes: int | None) -> int:
    """Store all of these events or, after any error, none of them. Return how many."""
    count = 0
    with writing(db, max_bytes):
        for event in events:
            insert(db, event)
            count += 1
    return count


def stored_events(db: sqlite3.Connection, since: str = "") -> Iterator[tuple[int, Event]]:
    """Give all events that arrived since this time, with their number, in this order."""
    rows = db.execute(
        f"SELECT id, fields FROM events WHERE {column('event.ingested')} >= ? ORDER BY id",  # noqa: S608
        (since,),
    )
    for number, fields in rows:
        yield number, json.loads(fields)


def prune(db: sqlite3.Connection, before: datetime) -> Pruned:
    """Delete all events that arrived before this time, so that nobody can read them again."""
    # The time of arrival comes from our own clock. @timestamp comes from the sender. With that
    # one, an attacker could send events from 1970, and they would be deleted right away.
    old = f"SELECT id FROM events WHERE {column('event.ingested')} < ? LIMIT ?"  # noqa: S608
    delete = f"DELETE FROM events WHERE id IN ({old})"  # noqa: S608 - only fixed names
    deleted = 0
    while count := db.execute(delete, (format_time(before), DELETE_AT_ONCE)).rowcount:
        deleted += count
    # FTS5 only writes down that these words are deleted. They stay in the file until it builds the
    # index again, which is what "optimize" does.
    db.execute("INSERT INTO words (words) VALUES ('optimize')")
    # And the old pages are still in the "-wal" file. This empties it, if nobody is reading.
    busy = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
    return Pruned(deleted, gone=not busy)
