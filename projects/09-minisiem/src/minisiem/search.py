"""Find events by their words, their fields and their time."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

from minisiem.schema import Event, SchemaError, find_field, text
from minisiem.storage import column


@dataclass(frozen=True)
class Query:
    """An event must fit all of it."""

    words: Sequence[str] = ()  # "failed", "failed password" (in this order), or "fail*"
    where: Sequence[tuple[str, str]] = ()  # a field, and the value that it must have
    since: str | None = None  # in the form of the schema
    until: str | None = None  # not with this time itself
    limit: int = 100


@dataclass(frozen=True)
class Result:
    events: list[Event]  # the newest one first
    more: bool  # there are more than the limit


def search(db: sqlite3.Connection, query: Query) -> Result:
    conditions: list[str] = []
    values: list[str | int] = []
    if query.words:
        conditions.append("id IN (SELECT rowid FROM words WHERE words MATCH ?)")
        values.append(" AND ".join(as_phrase(word) for word in query.words))
    for name, value in query.where:
        condition, wanted = _compare(name, value)
        conditions.append(condition)
        values.append(wanted)
    if query.since is not None:
        conditions.append(f"{column('@timestamp')} >= ?")
        values.append(query.since)
    if query.until is not None:
        conditions.append(f"{column('@timestamp')} < ?")
        values.append(query.until)
    rows = db.execute(
        # Only names from the schema are in this text. All values are behind a "?".
        f"SELECT fields FROM events WHERE {' AND '.join(conditions) or 'true'} "  # noqa: S608
        f"ORDER BY {column('@timestamp')} DESC, id DESC LIMIT ?",
        # One more than wanted, to know if there are more.
        [*values, query.limit + 1],
    ).fetchall()
    events = [json.loads(row[0]) for row in rows]
    return Result(events[: query.limit], more=len(events) > query.limit)


def as_phrase(word: str) -> str:
    """Return the word for FTS5, which has a small language of its own.

    In this language, NOT, OR, "-", ":" and "(" have a meaning. Between quotation marks,
    everything is only text.
    """
    word = text(word)
    if not any(character.isalnum() for character in word):
        # FTS5 finds nothing then. This would look like "there is no such event".
        raise SchemaError(f"no letter and no number in {word[:60]!a}")
    phrase = '"' + word.replace('"', '""') + '"'
    return phrase + "*" if word.endswith("*") else phrase


def _compare(name: str, value: str) -> tuple[str, str | int]:
    field = find_field(name)
    try:
        # The same check as for an event. So 2001:DB8::1 also finds 2001:db8::1.
        wanted = field.check(value)
    except SchemaError as error:
        raise SchemaError(f"{name}: {error}") from error
    if field.many:
        path = f"'$.\"{name}\"'"
        return f"EXISTS (SELECT 1 FROM json_each(fields, {path}) WHERE value = ?)", wanted  # noqa: S608
    return f"{column(name)} = ?", wanted
