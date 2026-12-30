"""Know if every source still works.

A source that is silent looks like a quiet day. But maybe an attacker has stopped the log. So
silence is a state of its own, and not "ok".
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

from minisiem.follow import Place

# "collect" writes at least this often that it is still there.
HEARTBEAT_SECONDS = 10
# Without a sign of life for so long, it has stopped.
STOPPED_AFTER = timedelta(seconds=60)
# How long something that is over can still be seen.
REMEMBER = timedelta(hours=1)

TABLE = "CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, health TEXT NOT NULL)"


@dataclass
class Health:
    reads: str  # "udp 127.0.0.1:5514"
    since: str  # all times here are our own clock, in the form of the schema
    checked: str
    silent_minutes: int
    stored: int = 0
    refused: int = 0  # lines that are no events, and senders that are not allowed
    lost: int = 0  # datagrams that nobody has read
    last_event: str = ""
    problem: str = ""  # it does not work now
    trouble: str = ""  # something went wrong, but it goes on
    trouble_at: str = ""
    place: Place | None = None  # only for a file


@dataclass(frozen=True)
class Verdict:
    state: str  # "ok", or what is wrong
    why: str = ""


def judge(health: Health, now: datetime) -> Verdict:
    """Return the worst thing that is true."""
    # First, because all the rest is only as new as this. abs(), because a time in the future is
    # wrong too, and must not look like a good sign.
    if abs(now - _time(health.checked)) > STOPPED_AFTER:
        return Verdict("stopped", f"nobody collects since {health.checked[:19]}Z")
    if health.problem:
        return Verdict("failing", health.problem)
    # The time of arrival. The sender chooses @timestamp, and could look alive for ever.
    quiet = now - _time(health.last_event or health.since)
    if quiet > timedelta(minutes=health.silent_minutes):
        return Verdict("silent", f"no event for {quiet // timedelta(minutes=1):,} minutes")
    if health.trouble:
        return Verdict("trouble", health.trouble)
    return Verdict("ok")


def forget_old_trouble(health: Health, now: datetime) -> None:
    if health.trouble and abs(now - _time(health.trouble_at)) > REMEMBER:
        health.trouble = health.trouble_at = ""


def load_health(db: sqlite3.Connection) -> dict[str, Health]:
    exists = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sources'"
    if not db.execute(exists).fetchone():
        return {}  # "collect" was never used with this database
    found = {}
    for name, text in db.execute("SELECT name, health FROM sources ORDER BY name"):
        fields = json.loads(text)
        place = fields.pop("place")
        found[name] = Health(**fields, place=Place(**place) if place else None)
    return found


def to_rows(all_health: dict[str, Health]) -> list[tuple[str, str]]:
    return [(name, json.dumps(asdict(health))) for name, health in all_health.items()]


def save_rows(db: sqlite3.Connection, rows: Iterable[tuple[str, str]]) -> None:
    db.executemany("INSERT OR REPLACE INTO sources (name, health) VALUES (?, ?)", rows)


def forget_others(db: sqlite3.Connection, names: Iterable[str]) -> list[str]:
    """Remove the sources that are not in the settings any more. Return their names."""
    others = sorted(load_health(db).keys() - set(names))
    db.executemany("DELETE FROM sources WHERE name = ?", [(name,) for name in others])
    return others


def _time(text: str) -> datetime:
    return datetime.fromisoformat(text)
