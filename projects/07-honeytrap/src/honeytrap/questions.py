"""What the dashboard asks the database. Nothing here changes anything.

An attacker chooses how often something happens. If one client tries a password a thousand times,
this says little. So the lists count how many clients did something, and only then how often.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

# On one page. An attacker can make a million sessions, and a browser cannot show them all.
ROWS = 100
IN_A_LIST = 10
BARS = 60

# "->" gives the value as JSON: "null" with quotes is a text, and without them it is no value. If
# the event does not have the field at all, it is NULL. This is not != 'null' either.
TOP = """
    SELECT line -> :field AS value, count(DISTINCT client) AS clients, count(*) AS times
    FROM events JOIN connections ON connections.id = events.connection
    WHERE event IN ('login', 'request', 'command') AND value != 'null'
    GROUP BY value ORDER BY clients DESC, times DESC, value LIMIT :limit
"""

TOP_TOOLS = """
    SELECT tag, count(DISTINCT client) AS clients, count(*) AS times
    FROM tags JOIN connections ON connections.id = tags.connection
    GROUP BY tag ORDER BY clients DESC, times DESC, tag LIMIT ?
"""

# Every address gets another false password. So whoever uses it has read it, or knows the reader.
REUSED = """
    WITH given AS (
        SELECT DISTINCT line -> '$.bait' AS bait, client AS reader
        FROM events JOIN connections ON connections.id = events.connection
        WHERE event = 'request' AND bait != 'null'
    )
    SELECT DISTINCT reader, client, bait
    FROM events JOIN connections ON connections.id = events.connection
        JOIN given ON bait = line -> '$.password'
    WHERE event IN ('login', 'request')
    ORDER BY reader, client LIMIT ?
"""

SESSIONS = """
    SELECT id, client, started, ended, connections, logins, commands, traps, tools FROM sessions
"""
EVENTS = """
    SELECT time, event, connection, line
    FROM connections JOIN events ON events.connection = connections.id
    WHERE session = ? ORDER BY time, events.id
"""


@dataclass(frozen=True)
class Step:
    """What one bar of the picture stands for."""

    name: str
    length: timedelta
    letters: int  # this much of "2026-12-29T12:00:59" is the name of the bar


STEPS = (
    Step("minute", timedelta(minutes=1), 16),
    Step("hour", timedelta(hours=1), 13),
    Step("day", timedelta(days=1), 10),
)


@dataclass(frozen=True)
class Count:
    value: str
    clients: int
    times: int


@dataclass(frozen=True)
class Session:
    id: str
    client: str
    started: str
    ended: str
    connections: int
    logins: int
    commands: int
    traps: str | None
    tools: str | None


@dataclass(frozen=True)
class Event:
    time: str
    name: str
    connection: str
    line: str


@dataclass(frozen=True)
class Overview:
    totals: dict[str, int]
    first: str | None  # None if nobody was here
    last: str | None
    step: Step
    activity: list[tuple[str, int]]  # the name of each bar, and how many clients came
    reused: list[tuple[str, str, str]]  # who read the false password, who used it, and which one
    passwords: list[Count]
    usernames: list[Count]
    commands: list[Count]
    targets: list[Count]
    tools: list[Count]
    sessions: list[Session]  # the first page


def overview(db: sqlite3.Connection) -> Overview:
    # Not in one transaction. "store" would have to wait until the last question is answered.
    *numbers, first, last = db.execute(
        "SELECT count(DISTINCT client), count(DISTINCT session), count(*), "
        "coalesce(sum(logins), 0), coalesce(sum(commands), 0), min(started), max(ended) "
        "FROM connections"
    ).fetchone()
    names = ("clients", "sessions", "connections", "logins", "commands")
    step, bars = activity(db, first, last) if first else (STEPS[0], [])
    reused = db.execute(REUSED, (IN_A_LIST,))
    return Overview(
        totals=dict(zip(names, numbers, strict=True)),
        first=first,
        last=last,
        step=step,
        activity=bars,
        reused=[(reader, user, as_text(bait)) for reader, user, bait in reused],
        passwords=top(db, "$.password"),
        usernames=top(db, "$.username"),
        commands=top(db, "$.command"),
        targets=top(db, "$.target"),
        tools=[Count(*row) for row in db.execute(TOP_TOOLS, (IN_A_LIST,))],
        sessions=newest_sessions(db, 1)[0],
    )


def activity(db: sqlite3.Connection, first: str, last: str) -> tuple[Step, list[tuple[str, int]]]:
    """Count the clients of the last 60 minutes, hours or days. Take the smallest that fits."""
    for step in STEPS:
        start, end = (datetime.fromisoformat(time[: step.letters]) for time in (first, last))
        if (end - start) // step.length < BARS:
            break
    # Always 60 of them, also those where nobody came. If even the days are not enough, the older
    # ones are missing.
    moments = [end - step.length * back for back in reversed(range(BARS))]
    names = [moment.isoformat()[: step.letters] for moment in moments]
    counts = dict(
        db.execute(
            "SELECT substr(started, 1, ?), count(DISTINCT client) FROM connections "
            "WHERE started >= ? GROUP BY 1",
            (step.letters, names[0]),
        ).fetchall()
    )
    return step, [(name, counts.get(name, 0)) for name in names]


def top(db: sqlite3.Connection, field: str) -> list[Count]:
    rows = db.execute(TOP, {"field": field, "limit": IN_A_LIST})
    return [Count(as_text(value), clients, times) for value, clients, times in rows]


def as_text(value: str) -> str:
    """Decode a value that SQLite gave us as JSON.

    Not with "->>" in SQL. For a broken letter such as "\\ud800", sqlite3 would raise an error,
    and one event would be enough to hide all others.
    """
    found = json.loads(value)
    return found if isinstance(found, str) else value


def newest_sessions(db: sqlite3.Connection, page: int) -> tuple[list[Session], bool]:
    """Return the sessions of a page, and if there are more after it."""
    rows, has_more = _page(db, f"{SESSIONS} ORDER BY ended DESC, id", (), page)
    return [Session(*row) for row in rows], has_more


def find_session(db: sqlite3.Connection, session: str) -> Session | None:
    row = db.execute(f"{SESSIONS} WHERE id = ?", (session,)).fetchone()
    return Session(*row) if row else None


def events_of(db: sqlite3.Connection, session: str, page: int) -> tuple[list[Event], bool]:
    """Return the events of a session in the order of time, and if there are more after them."""
    rows, has_more = _page(db, EVENTS, (session,), page)
    return [Event(*row) for row in rows], has_more


def _page(
    db: sqlite3.Connection, question: str, values: tuple[str, ...], page: int
) -> tuple[list[tuple], bool]:
    # One row more than we show. So we know if there is another page, without counting all.
    limits = ROWS + 1, ROWS * (page - 1)
    rows = db.execute(f"{question} LIMIT ? OFFSET ?", (*values, *limits)).fetchall()
    return rows[:ROWS], len(rows) > ROWS


def in_order(words: str | None) -> str:
    """SQLite gives the words of a list in any order, and NULL if there are none."""
    return ",".join(sorted(words.split(","))) if words else "-"
