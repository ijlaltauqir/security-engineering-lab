"""Make alerts of what the rules find, and remember what people do with them.

500 attempts to guess a password are one attack, and nobody reads 500 messages. So everything that
the same rule finds about the same computer, user or address goes into one alert, until somebody
closes it. The next event after this makes a new alert, so a closed alert never hides an attack.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from itertools import groupby

from minisiem import audit
from minisiem.audit import Actor
from minisiem.correlation import Correlation, Hit, find_complete
from minisiem.rules import LEVELS, Loaded, Rule
from minisiem.schema import Event, format_time
from minisiem.storage import column, writing

STATES = ("open", "acknowledged", "closed")
# A correlation says what belongs together. For all other rules, it is this.
SUBJECT = ("host.name", "user.name", "source.ip")
# "Acknowledged" means: somebody works on it. He has seen what was there at this moment, but not
# what happens a day later. So then it is open again.
ACKNOWLEDGED_FOR = timedelta(days=1)
# How many events are checked before others may write again.
CHECK_AT_ONCE = 10_000

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)

TABLES = (
    # Which events has each rule found? For a correlation, this is the event that completed it.
    # So a correlation can use another correlation like a normal rule.
    # AUTOINCREMENT for the same reason as for events: a number is never used again.
    """CREATE TABLE IF NOT EXISTS matches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event INTEGER NOT NULL,
        rule TEXT NOT NULL,
        time INTEGER NOT NULL,
        UNIQUE (event, rule)
    )""",
    "CREATE INDEX IF NOT EXISTS matches_by_time ON matches (rule, time)",
    # How far is each rule? A rule looks at events, and a correlation looks at matches. Each rule
    # has its own number. So if a rule has a mistake for a week, it gets the events of this week
    # after the repair.
    """CREATE TABLE IF NOT EXISTS progress (
        rule TEXT PRIMARY KEY,
        last_event INTEGER NOT NULL DEFAULT 0,
        last_match INTEGER NOT NULL DEFAULT 0,
        checked TEXT NOT NULL
    )""",
    # The title and the level are copies, because the file of the rule can change.
    """CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule TEXT NOT NULL,
        title TEXT NOT NULL,
        level INTEGER NOT NULL,
        techniques TEXT NOT NULL,
        subject TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('open', 'acknowledged', 'closed')),
        changed TEXT NOT NULL,
        events INTEGER NOT NULL DEFAULT 0,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL
    )""",
    # The database itself refuses a second alert for the same thing.
    """CREATE UNIQUE INDEX IF NOT EXISTS one_alert ON alerts (rule, subject)
    WHERE state <> 'closed'""",
    """CREATE TABLE IF NOT EXISTS alert_events (
        alert INTEGER NOT NULL,
        event INTEGER NOT NULL,
        PRIMARY KEY (alert, event)
    ) WITHOUT ROWID""",
    "CREATE INDEX IF NOT EXISTS alerts_by_event ON alert_events (event)",
    """CREATE TABLE IF NOT EXISTS alert_history (
        alert INTEGER NOT NULL,
        time TEXT NOT NULL,
        state TEXT NOT NULL,
        why TEXT NOT NULL,
        who TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS history_by_alert ON alert_history (alert)",
    # "prune" deletes events. What points to them goes too.
    """CREATE TRIGGER IF NOT EXISTS forget_event AFTER DELETE ON events BEGIN
        DELETE FROM matches WHERE event = old.id;
        DELETE FROM alert_events WHERE event = old.id;
    END""",
    """CREATE TRIGGER IF NOT EXISTS forget_alert AFTER DELETE ON alerts BEGIN
        DELETE FROM alert_events WHERE alert = old.id;
        DELETE FROM alert_history WHERE alert = old.id;
    END""",
)
ALERT = """SELECT id, rule, title, level, techniques, subject, state, changed, events, first_seen,
    last_seen FROM alerts"""


class AlertError(Exception):
    """This is not possible. The text says why, and is safe to print."""


@dataclass(frozen=True)
class Alert:
    id: int
    rule: str
    title: str
    level: str
    techniques: list[str]
    subject: dict[str, str | int]  # who or what it is about, such as {"source.ip": "192.0.2.1"}
    state: str
    changed: str  # since when it has this state. This and the history are our own clock
    events: int
    first_seen: str  # @timestamp of the first event and of the last one
    last_seen: str


@dataclass
class Changes:
    events: int = 0  # how many were checked
    alerts: dict[int, None] = field(default_factory=dict)  # a dict and no set: it has an order
    # Of these, the ones that are new or open again. Only they need a look.
    opened: dict[int, None] = field(default_factory=dict)


def prepare(db: sqlite3.Connection) -> None:
    """Create the tables, also in a database from before there were users."""
    with writing(db, max_bytes=None):
        for table in TABLES:
            db.execute(table)
        columns = [name for _, name, *_ in db.execute("PRAGMA table_info(alert_history)")]
        if "who" not in columns:
            db.execute("ALTER TABLE alert_history ADD COLUMN who TEXT NOT NULL DEFAULT ''")


# --- finding


def update(db: sqlite3.Connection, loaded: Loaded, now: datetime) -> Changes:
    """Check everything that is new for a rule, and make alerts of it."""
    prepare(db)
    work = _Update(db, now, loaded.with_alerts())
    more = True
    while more:
        # A transaction for each part. If the program is killed, nothing is half done, and the next
        # start goes on at this place. And two of them can run at the same time.
        with writing(db, max_bytes=None):
            more = work.check_events(loaded.rules)
            for correlation in loaded.correlations:
                work.check_matches(correlation)
    return work.changes


@dataclass
class _Update:
    db: sqlite3.Connection
    now: datetime
    with_alerts: set[str]
    changes: Changes = field(default_factory=Changes)

    def check_events(self, rules: Sequence[Rule]) -> bool:
        """Compare the next events with the rules. Return if there can be more."""
        done = dict(self.db.execute("SELECT rule, last_event FROM progress"))
        begin = min((done.get(rule.id, 0) for rule in rules), default=0)
        rows = self.db.execute(
            "SELECT id, fields FROM events WHERE id > ? ORDER BY id LIMIT ?", (begin, CHECK_AT_ONCE)
        ).fetchall()
        for number, fields in rows:
            event = json.loads(fields)
            hit = Hit(to_number(event["@timestamp"]), number, rule=0)
            for rule in rules:
                if number > done.get(rule.id, 0) and rule.matches(event):
                    self.add_match(rule, hit)
                    subject = {name: event[name] for name in SUBJECT if name in event}
                    self.add_to_alert(rule, subject, [hit])
        last = rows[-1][0] if rows else 0
        for rule in rules:
            self.save_progress(rule, "last_event", max(done.get(rule.id, 0), last))
        self.changes.events += len(rows)
        return len(rows) == CHECK_AT_ONCE

    def check_matches(self, correlation: Correlation) -> None:
        """Look at the windows around all matches that are new for this correlation."""
        done = self.db.execute(
            "SELECT last_match FROM progress WHERE rule = ?", (correlation.id,)
        ).fetchone()
        last = self.db.execute("SELECT max(id) FROM matches").fetchone()[0] or 0
        marks = ", ".join("?" * len(correlation.rules))
        new = self.db.execute(
            f"SELECT time FROM matches WHERE id > ? AND rule IN ({marks}) ORDER BY time",  # noqa: S608
            (done[0] if done else 0, *correlation.rules),
        ).fetchall()
        for begin, end in _spans([time for (time,) in new], correlation.timespan):
            for subject, hits in _read_groups(self.db, correlation, begin, end):
                windows = find_complete(correlation, hits, partial(self.add_match, correlation))
                found = [hit for window in windows for hit in window]
                if found:
                    self.add_to_alert(correlation, subject, found)
        self.save_progress(correlation, "last_match", last)

    def add_match(self, rule: Rule | Correlation, hit: Hit) -> bool:
        """Write down that a rule has found an event. False: this was already known."""
        added = self.db.execute(
            "INSERT OR IGNORE INTO matches (event, rule, time) VALUES (?, ?, ?)",
            (hit.event, rule.id, hit.time),
        )
        return added.rowcount == 1

    def add_to_alert(
        self, rule: Rule | Correlation, subject: dict[str, str | int], hits: Sequence[Hit]
    ) -> None:
        """Put the events into the alert about this subject, or into a new one."""
        if rule.id not in self.with_alerts:
            return
        about, now = json.dumps(subject), format_time(self.now)
        times = [hit.time for hit in hits]
        first, last = to_time(min(times)), to_time(max(times))
        found = self.db.execute(
            """SELECT id, state, changed FROM alerts
            WHERE rule = ? AND subject = ? AND state <> 'closed'""",
            (rule.id, about),
        ).fetchone()
        if found is None:
            level, techniques = LEVELS.index(rule.level), json.dumps(rule.techniques)
            number = self.db.execute(
                """INSERT INTO alerts (rule, title, level, techniques, subject, state, changed,
                    first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?)""",
                (rule.id, rule.title, level, techniques, about, now, first, last),
            ).lastrowid
            _write_history(self.db, number, "open", "new", now, who="")
            self.changes.opened[number] = None
        else:
            number, state, changed = found
            if state == "acknowledged" and format_time(self.now - ACKNOWLEDGED_FOR) > changed:
                why = "it goes on after more than a day"
                _set_state(self.db, number, "open", why, now, who="")
                self.changes.opened[number] = None
        added = self.db.executemany(
            "INSERT OR IGNORE INTO alert_events (alert, event) VALUES (?, ?)",
            [(number, hit.event) for hit in hits],
        ).rowcount
        self.db.execute(
            """UPDATE alerts SET events = events + ?, first_seen = min(first_seen, ?),
                last_seen = max(last_seen, ?) WHERE id = ?""",
            (added, first, last, number),
        )
        self.changes.alerts[number] = None

    def save_progress(self, rule: Rule | Correlation, what: str, last: int) -> None:
        self.db.execute(
            f"""INSERT INTO progress (rule, {what}, checked) VALUES (?, ?, ?)
            ON CONFLICT DO UPDATE SET {what} = excluded.{what}, checked = excluded.checked""",  # noqa: S608
            (rule.id, last, format_time(self.now)),
        )


def _spans(times: Iterable[int], timespan: int) -> list[tuple[int, int]]:
    """Return when something can be different because of new matches at these times.

    Events do not always arrive in the right order. So a new one can also complete a window that
    ends after it. Without the spans, one event from 1970 would mean to look at all years since.
    """
    spans: list[tuple[int, int]] = []
    for time in times:
        begin, end = time - timespan, time + timespan
        if spans and begin <= spans[-1][1]:
            begin, _ = spans.pop()
        spans.append((begin, end))
    return spans


def _read_groups(
    db: sqlite3.Connection, correlation: Correlation, begin: int, end: int
) -> Iterator[tuple[dict[str, str | int], Iterator[Hit]]]:
    """Give the matches between these times, for each group, sorted by time."""
    # The names were checked when the rule was loaded. See column().
    value = column(correlation.field) if correlation.field else "NULL"
    groups = "".join(f", {column(name)}" for name in correlation.group_by)
    order = "".join(f"{number}, " for number in range(5, 5 + len(correlation.group_by)))
    # At the same second, the order of the rules counts, because many logs have no smaller times.
    rows = db.execute(
        f"""WITH rules (place, rule) AS (VALUES {", ".join(["(?, ?)"] * len(correlation.rules))})
        SELECT matches.time, matches.event, rules.place, {value}{groups}
        FROM rules CROSS JOIN matches USING (rule) CROSS JOIN events ON events.id = matches.event
        WHERE matches.time BETWEEN ? AND ?
        ORDER BY {order}matches.time, rules.place, matches.event""",  # noqa: S608
        (*(part for pair in enumerate(correlation.rules) for part in pair), begin, end),
    )
    for group, hits in groupby(rows, key=lambda row: row[4:]):
        # Not in the event: this is a group too. If minisiem ignored these events, nobody would
        # notice that a sender forgets the address.
        subject = dict(zip(correlation.group_by, group, strict=True))
        yield subject, (Hit(*row[:4]) for row in hits)


def rules_with_matches(db: sqlite3.Connection) -> set[str]:
    """Return the ids of the rules that have found something."""
    return {rule for (rule,) in db.execute("SELECT DISTINCT rule FROM matches")}


def to_number(time: str) -> int:
    """Return a time of the schema in microseconds since 1970.

    With a number, "ten minutes earlier" always works. With a datetime, it is an error in the year
    1, and an attacker who sends such an event would stop all rules.
    """
    return (datetime.fromisoformat(time) - EPOCH) // MICROSECOND


def to_time(number: int) -> str:
    return format_time(EPOCH + number * MICROSECOND)


# --- people


def list_alerts(db: sqlite3.Connection, states: Sequence[str], limit: int) -> list[Alert]:
    """Return the alerts with these states: open ones first, then the worst, then the newest."""
    # The newest is the one with the highest number. The sender can choose last_seen, and with a
    # time from 1970, his alert would be the last one in the list.
    rows = db.execute(
        f"""{ALERT} WHERE state IN ({", ".join("?" * len(states))})
        ORDER BY state = 'open' DESC, level DESC, id DESC LIMIT ?""",
        (*states, limit),
    )
    return [_read_alert(row) for row in rows]


def count_alerts(db: sqlite3.Connection) -> dict[str, int]:
    return dict(db.execute("SELECT state, count(*) FROM alerts GROUP BY state"))


def find_alert(db: sqlite3.Connection, number: int) -> Alert:
    row = db.execute(f"{ALERT} WHERE id = ?", (number,)).fetchone()
    if row is None:
        raise AlertError(f"there is no alert {number}")
    return _read_alert(row)


def _read_alert(row: Sequence[object]) -> Alert:
    number, rule, title, level, techniques, subject, *rest = row
    return Alert(
        number, rule, title, LEVELS[level], json.loads(techniques), json.loads(subject), *rest
    )


def read_history(db: sqlite3.Connection, number: int) -> list[tuple[str, str, str, str]]:
    """Return when the state of an alert changed, the new state, why, and who did it.

    An empty name means that it was minisiem itself, or that this was before there were users.
    """
    return db.execute(
        "SELECT time, state, why, who FROM alert_history WHERE alert = ? ORDER BY rowid", (number,)
    ).fetchall()


def count_events(db: sqlite3.Connection, number: int) -> int:
    """Return how many events of an alert are still in the database."""
    return db.execute("SELECT count(*) FROM alert_events WHERE alert = ?", (number,)).fetchone()[0]


def events_of(db: sqlite3.Connection, number: int) -> Iterator[tuple[int, Event]]:
    rows = db.execute(
        f"""SELECT id, fields FROM alert_events JOIN events ON events.id = alert_events.event
        WHERE alert = ? ORDER BY {column("@timestamp")}, id""",  # noqa: S608
        (number,),
    )
    for event, fields in rows:
        yield event, json.loads(fields)


def newest_events_of(db: sqlite3.Connection, number: int, limit: int) -> list[Event]:
    rows = db.execute(
        f"""SELECT fields FROM alert_events JOIN events ON events.id = alert_events.event
        WHERE alert = ? ORDER BY {column("@timestamp")} DESC, id DESC LIMIT ?""",  # noqa: S608
        (number, limit),
    )
    return [json.loads(fields) for (fields,) in rows]


def change_state(
    db: sqlite3.Connection,
    number: int,
    state: str,
    why: str,
    now: datetime,
    actor: Actor,
    seen: int | None = None,
) -> Alert:
    """Change the state of an alert, and write down who did it. Return the alert as it is now.

    seen: how many events he has looked at. If there are more now, nothing changes.
    """
    if state == "closed" and not why.strip():
        raise AlertError("a closed alert needs a reason")
    try:
        with writing(db, max_bytes=None):
            before = find_alert(db, number)
            if before.state == state:
                raise AlertError(f"alert {number} is already {state}")
            if seen is not None and before.events != seen:
                # Or he would close something that nobody has ever seen.
                raise AlertError(f"alert {number} has new events: {before.events - seen:,}")
            _set_state(db, number, state, why, format_time(now), actor.who)
            audit.write(db, actor, "alert changed", f"{number}: {before.state} to {state}", now)
            return find_alert(db, number)
    except sqlite3.IntegrityError as error:
        raise AlertError(f"there is a newer alert about the same as alert {number}") from error


def _set_state(
    db: sqlite3.Connection, number: int, state: str, why: str, now: str, who: str
) -> None:
    db.execute("UPDATE alerts SET state = ?, changed = ? WHERE id = ?", (state, now, number))
    _write_history(db, number, state, why, now, who)


def _write_history(
    db: sqlite3.Connection, number: int, state: str, why: str, now: str, who: str
) -> None:
    db.execute(
        "INSERT INTO alert_history (alert, time, state, why, who) VALUES (?, ?, ?, ?, ?)",
        (number, now, state, why, who),
    )


def last_update(db: sqlite3.Connection) -> tuple[str, int] | None:
    """Return when the rules were last used, and how many events are newer. None: never."""
    exists = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'progress'"
    if not db.execute(exists).fetchone():
        return None
    checked, last = db.execute("SELECT max(checked), max(last_event) FROM progress").fetchone()
    if checked is None:
        return None  # the dashboard has created the tables, but no rule was ever used
    newer = db.execute("SELECT count(*) FROM events WHERE id > ?", (last,)).fetchone()[0]
    return checked, newer


def prune_alerts(db: sqlite3.Connection, before: datetime) -> tuple[int, int]:
    """Delete the alerts that were closed before this time.

    Return how many, and how many of the same age are not closed. They stay, because nobody has
    finished them. If they were deleted, an attacker would only have to wait.
    """
    if last_update(db) is None:
        return 0, 0
    old = (format_time(before),)
    with writing(db, max_bytes=None):
        deleted = db.execute("DELETE FROM alerts WHERE state = 'closed' AND changed < ?", old)
        left = db.execute("SELECT count(*) FROM alerts WHERE changed < ?", old).fetchone()[0]
    return deleted.rowcount, left
