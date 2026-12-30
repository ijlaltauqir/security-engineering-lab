"""Take events over HTTP, from programs that have a key.

    POST /v1/events
    Authorization: Bearer minisiem_...
    Content-Type: application/x-ndjson

    {"@timestamp": "2026-12-31T08:14:01Z", "user.name": "root"}
    {"@timestamp": "2026-12-31T08:14:03Z", "user.name": "bob"}

The answer 200 means that every event is on the disk. Every other answer means that nothing of this
request is stored. So a program always knows if it must send the events again. Syslog has no such
answer.

The checks are in the order of their price. Who has no key cannot make us do more than one search
in the database, and a request that is too large is refused before we read it.
"""

from __future__ import annotations

import asyncio
import io
import math
import re
import sqlite3
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.requests import ClientDisconnect

from minisiem.keys import Key, count_events, find_key
from minisiem.reader import Summary, read_events
from minisiem.schema import Event, address
from minisiem.storage import insert, writing

MOST_BYTES = 1024 * 1024
MOST_EVENTS = 1_000
# How long one request waits for the others, and then for another program that writes. After that,
# the sender hears "try it later". This is better than a long queue: he still has his events.
WAIT_SECONDS = 10
MESSAGE_EVERY_SECONDS = 60

BEARER = re.compile(r"(?i:bearer) ([!-~]+)")


class Refused(Exception):
    """The answer to a request that stores nothing."""

    def __init__(
        self,
        status: int,
        error: str,
        who: str,
        detail: str = "",
        headers: dict[str, str] | None = None,
        lines: list[dict[str, int | str]] | None = None,
    ) -> None:
        super().__init__(error)
        self.status = status
        self.error = error
        self.headers = headers
        self.lines = lines
        # Only for the operator, and never in the answer.
        self.who = who
        self.detail = detail


class Bucket:
    """A limit for requests, called "token bucket".

    A bucket is full of tokens, and each request takes one. New ones drop in all the time, always
    with the same speed. So a program may send many requests at once, but not for long.
    """

    def __init__(self, per_minute: int, now: float) -> None:
        self._size = per_minute
        self._tokens = float(per_minute)
        self._at = now

    def take(self, now: float) -> float:
        """Take a token and return 0, or return in how many seconds there is one."""
        per_second = self._size / 60
        self._tokens = min(self._size, self._tokens + (now - self._at) * per_second)
        self._at = now
        if self._tokens < 1:
            return (1 - self._tokens) / per_second
        self._tokens -= 1
        return 0


class Complaints:
    """Tell the operator what goes wrong, but only once in a minute for each kind.

    Or a flood of bad requests would become a flood of messages, and fill his disk.
    """

    def __init__(self, say: Callable[[str], None]) -> None:
        self._say = say
        self._said: dict[str, float] = {}
        self._silent: Counter[str] = Counter()

    def note(self, who: str, what: str) -> None:
        now = time.monotonic()
        if who in self._said and now - self._said[who] < MESSAGE_EVERY_SECONDS:
            self._silent[who] += 1
            return
        more = f" (and {self._silent[who]:,} times before)" if self._silent[who] else ""
        self._say(f"[{who}] {what}{more}")
        self._said[who] = now
        self._silent[who] = 0


class Ingest:
    """The way of one request, from the key to the database."""

    def __init__(
        self,
        reader: sqlite3.Connection,
        writer: sqlite3.Connection,
        max_bytes: int,
        per_minute: int,
        clock: Callable[[], datetime],
    ) -> None:
        # Two connections. While one waits for the database, the other one can still check keys.
        self._reader = reader
        self._writer = writer
        self._max_bytes = max_bytes
        self._per_minute = per_minute
        self._clock = clock
        self._one_writes = asyncio.Lock()
        self._buckets: dict[str, Bucket] = {}
        writer.execute(f"PRAGMA busy_timeout = {WAIT_SECONDS * 1000}")

    async def take(self, request: Request) -> int:
        """Store all events of a request, and return how many. Or raise Refused."""
        sender = _sender(request)
        # A normal call, and not Depends() of FastAPI. When FastAPI could not read the type there,
        # it made "?key=" out of it, and the check did not run. There was no error at the start.
        key = self._check_key(request, sender)
        self._check_rate(key)
        _check_headers(request, key)
        try:
            body = await request.body()
        except ClientDisconnect as error:
            raise Refused(400, "the connection broke", key.name) from error
        # In a thread, because a large body needs a moment, and the others should not wait for it.
        events = await asyncio.to_thread(self._parse, body, key, sender)
        await self._store(events, key, sender)
        return len(events)

    def _check_key(self, request: Request, sender: str) -> Key:
        # A header can be there twice. Then two programs could see two different keys.
        values = request.headers.getlist("authorization")
        match = BEARER.fullmatch(values[0]) if len(values) == 1 else None
        key = find_key(self._reader, match[1]) if match else None
        if key is None:
            raise _wrong_key(sender)
        return key

    def _check_rate(self, key: Key) -> None:
        now = time.monotonic()  # nobody can change this clock
        bucket = self._buckets.setdefault(key.hash, Bucket(self._per_minute, now))
        if seconds := bucket.take(now):
            raise Refused(
                429,
                f"more than {self._per_minute:,} requests in a minute",
                key.name,
                headers={"Retry-After": str(math.ceil(seconds))},
            )

    def _parse(self, body: bytes, key: Key, sender: str) -> list[Event]:
        if body.rstrip().count(b"\n") >= MOST_EVENTS:
            raise Refused(413, f"more than {MOST_EVENTS:,} lines", key.name)
        summary = Summary()
        events = list(read_events(io.BytesIO(body), summary, self._clock))
        if summary.bad:
            lines = [{"line": number, "error": why} for number, why in summary.problems]
            number, why = summary.problems[0]
            raise Refused(
                422,
                f"lines that are no events: {summary.bad:,}",
                key.name,
                f"line {number}: {why}",
                lines=lines,
            )
        if not events:
            # Success would sound as if something was stored.
            raise Refused(422, "there is no event", key.name)
        for event in events:
            # Not from the event itself. The sender can write everything there. "api:" is in front,
            # because a source of "collect" can have the same name.
            event["minisiem.source"] = f"api:{key.name}"
            event["minisiem.sender"] = sender
        return events

    async def _store(self, events: list[Event], key: Key, sender: str) -> None:
        try:
            async with asyncio.timeout(WAIT_SECONDS):
                await self._one_writes.acquire()
            try:
                await asyncio.to_thread(self._write, events, key, sender)
            finally:
                self._one_writes.release()
        except (sqlite3.Error, TimeoutError) as error:
            # Full, or locked for too long. The sender does not need to know which one.
            raise Refused(
                503,
                "the database cannot take events now",
                "database",
                str(error) or "other requests need too long",
                {"Retry-After": "30"},
            ) from error

    def _write(self, events: list[Event], key: Key, sender: str) -> None:
        # After any error in this block, nothing is stored.
        with writing(self._writer, self._max_bytes):
            # The key was good at the beginning. But a slow request can need a minute, and maybe
            # the operator has revoked it, because somebody has stolen it.
            if not count_events(self._writer, key, len(events), self._clock()):
                raise _wrong_key(sender)
            for event in events:
                insert(self._writer, event)


def create_app(ingest: Ingest, complaints: Complaints) -> FastAPI:
    # FastAPI can show a page about the API. It is for everybody, and loads code from the internet.
    # And with redirect_slashes, "/v1/events/" would send the client to the "Host" of his request.
    app = FastAPI(openapi_url=None, redirect_slashes=False)

    @app.post("/v1/events")
    async def post_events(request: Request) -> dict[str, int]:
        return {"stored": await ingest.take(request)}

    @app.exception_handler(Refused)
    async def refuse(request: Request, refused: Refused) -> JSONResponse:
        detail = f" ({refused.detail})" if refused.detail else ""
        complaints.note(refused.who, f"refused ({refused.status}): {refused.error}{detail}")
        answer: dict[str, object] = {"stored": 0, "error": refused.error}
        if refused.lines:
            answer["lines"] = refused.lines
        return JSONResponse(answer, refused.status, refused.headers)

    return app


def _wrong_key(sender: str) -> Refused:
    # Always the same answer. "This key was revoked" would tell a thief that it was a real one.
    return Refused(
        401,
        "a valid key is necessary",
        "no key",
        f"from {sender}",
        {"WWW-Authenticate": "Bearer"},
    )


def _check_headers(request: Request, key: Key) -> None:
    headers = request.headers
    kind = headers.get("content-type", "").partition(";")[0].strip().lower()
    if kind != "application/x-ndjson":
        raise Refused(415, "Content-Type must be application/x-ndjson", key.name)
    if "content-encoding" in headers:
        # 1 MB can become 1 GB when it is unpacked.
        raise Refused(415, "Content-Encoding is not supported", key.name)
    # Without a length, we would have to read the body to see that it is too long. h11 makes sure
    # that the body is not longer than its length. But if both headers are there, h11 only looks at
    # "transfer-encoding", and the length could be a lie.
    if "transfer-encoding" in headers or "content-length" not in headers:
        raise Refused(411, "Content-Length is necessary", key.name)
    if int(headers["content-length"]) > MOST_BYTES:
        raise Refused(413, f"more than {MOST_BYTES:,} bytes", key.name)


def _sender(request: Request) -> str:
    if request.client is None:
        # The client was gone before uvicorn could ask Linux who he is.
        raise Refused(400, "the connection broke", "no address")
    return address(request.client.host)
