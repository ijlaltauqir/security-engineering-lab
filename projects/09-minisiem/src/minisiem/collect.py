"""Read all sources at the same time, and write everything through one door into the database.

    source --\\
    source ---> Buffer --> database
    source --/

Sources can be faster than the database. Then something must give. If the buffer could grow, a flood
would use all memory, and the program would be killed. So the buffer has a limit, and when it is
full, put() waits. This is called back-pressure, and what happens next depends on the source:

- A file can wait. It is read later.
- With TCP, we do not read. Then the buffer of Linux gets full, and Linux tells the sender to wait.
- UDP has no way to say "wait". Linux throws away what does not fit. We cannot stop this, but Linux
  counts it, and "minisiem health" shows the number.
"""

from __future__ import annotations

import asyncio
import socket
import sqlite3
import struct
import traceback
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta

from minisiem.follow import Follower, Place
from minisiem.frames import LONGEST, BadCount, Lines, SyslogStream
from minisiem.health import (
    HEARTBEAT_SECONDS,
    TABLE,
    Health,
    forget_old_trouble,
    forget_others,
    load_health,
    save_rows,
    to_rows,
)
from minisiem.reader import understand
from minisiem.schema import Event, SchemaError, address, format_time
from minisiem.sources import Source
from minisiem.storage import insert, writing

CHUNK = 64 * 1024
MOST_BYTES = 32 * 1024 * 1024
# What an event needs in memory, besides its text. Without this, a million empty lines are free.
EVENT_BYTES = 2_000
# For each source. A connection is open for days, so there is no limit for its time.
MOST_CONNECTIONS = 100
POLL_SECONDS = 0.5
RETRY_SECONDS = 5
# Linux gives not more than net.core.rmem_max. This is the room for a flood of datagrams.
RECEIVE_BUFFER = 8 * 1024 * 1024
# From linux/sock_diag.h. Python has no names for them.
SO_MEMINFO = 55
MEMINFO = struct.Struct("9I")
DROPS = 8


class StopRequested(Exception):
    """Ends the TaskGroup. It has no other way to cancel its tasks."""


@dataclass(frozen=True)
class Entry:
    """One line on its way to the database."""

    source: str
    size: int
    events: Sequence[Event] = ()  # mostly one
    refused: str = ""  # why it is no event
    place: Place | None = None


class Buffer:
    def __init__(self, most_bytes: int) -> None:
        self._most_bytes = most_bytes
        self._bytes = 0
        self._entries: list[Entry] = []
        self._has_room = asyncio.Event()
        self._has_entries = asyncio.Event()

    async def put(self, entry: Entry) -> None:
        # Give the others a turn. Without this, a source that always has more to read would never
        # stop, and nobody would hear the others. An attacker could cover them with noise.
        await asyncio.sleep(0)
        # Not "if": when there is room, all who wait wake up, and the first ones can fill it again.
        while self._bytes >= self._most_bytes:
            self._has_room.clear()
            await self._has_room.wait()
        self._entries.append(entry)
        self._bytes += entry.size
        self._has_entries.set()

    async def take(self, seconds: float) -> list[Entry]:
        """Return everything that is there. If nothing comes in this time, return nothing."""
        with suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await self._has_entries.wait()
        entries, self._entries, self._bytes = self._entries, [], 0
        self._has_entries.clear()
        self._has_room.set()
        return entries

    def wake(self) -> None:
        self._has_entries.set()


def open_socket(source: Source) -> socket.socket:
    family = socket.AF_INET6 if ":" in source.host else socket.AF_INET
    if source.kind == "tcp":
        sock = socket.create_server((source.host, source.port), family=family)
    else:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
            sock.bind((source.host, source.port))
            count_drops(sock)  # better no UDP than losing events and not knowing it
        except OSError:
            sock.close()
            raise
    sock.setblocking(False)
    return sock


def count_drops(sock: socket.socket) -> int:
    """Return how many datagrams Linux threw away, because this socket was not read in time."""
    answer = sock.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, MEMINFO.size)
    return MEMINFO.unpack(answer)[DROPS]


class Collector:
    def __init__(
        self,
        inputs: Sequence[tuple[Source, socket.socket | None]],
        db: sqlite3.Connection,
        max_bytes: int,
        clock: Callable[[], datetime],
        say: Callable[[str], None],
    ) -> None:
        self._inputs = inputs
        self._db = db
        self._max_bytes = max_bytes
        self._clock = clock
        self._say = say
        self._buffer = Buffer(MOST_BYTES)
        self._connections: Counter[str] = Counter()
        self._drops: Counter[str] = Counter()
        self._health = self._load_health()

    async def run(self, stop: asyncio.Event) -> None:
        """Work until stop is set. Raises sqlite3.Error if the last events cannot be stored."""
        collecting = asyncio.create_task(self._collect(stop))

        def end(_: asyncio.Task[None]) -> None:
            stop.set()  # also after a crash
            self._buffer.wake()

        collecting.add_done_callback(end)
        # The writer is not in the group with the others. When they are cancelled, it must still
        # write what they have already read.
        while not collecting.done():
            await self._store(await self._buffer.take(HEARTBEAT_SECONDS), stop)
        await self._store(await self._buffer.take(0), stop)
        await collecting  # raises the error if this was not a normal end

    async def _collect(self, stop: asyncio.Event) -> None:
        try:
            async with asyncio.TaskGroup() as group:
                for source, sock in self._inputs:
                    if source.kind == "file":
                        group.create_task(self._read_file(source))
                    elif source.kind == "udp":
                        group.create_task(self._read_udp(source, sock))
                    else:
                        group.create_task(self._read_tcp(source, sock, group))
                await stop.wait()
                raise StopRequested
        except* StopRequested:
            pass

    # --- the three kinds of sources

    async def _read_file(self, source: Source) -> None:
        def warn(text: str) -> None:
            self._note_trouble(source, text)

        follower = Follower(source.path, self._health[source.name].place, warn)
        try:
            while True:
                try:
                    for line, place in follower.new_lines():
                        await self._put(source, line, place=place)
                    self._set_problem(source, "")
                except OSError as error:
                    self._set_problem(source, f"cannot read the file: {error.strerror}")
                await asyncio.sleep(POLL_SECONDS)
        finally:
            follower.close()

    async def _read_udp(self, source: Source, sock: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                data, (peer, *_) = await loop.sock_recvfrom(sock, CHUNK)
            except OSError as error:
                self._set_problem(source, f"cannot receive: {error.strerror}")
                await asyncio.sleep(1)
                continue
            self._set_problem(source, "")
            sender = address(peer)
            if source.allows(sender):
                await self._put(source, data, sender)
            else:
                await self._put_refused(source, f"the sender {sender} is not allowed")

    async def _read_tcp(
        self, source: Source, server: socket.socket, group: asyncio.TaskGroup
    ) -> None:
        loop = asyncio.get_running_loop()
        while True:
            try:
                sock, (peer, *_) = await loop.sock_accept(server)
            except OSError as error:
                # Too many open files, for example. This can be over in a moment.
                self._set_problem(source, f"cannot accept connections: {error.strerror}")
                await asyncio.sleep(1)
                continue
            self._set_problem(source, "")
            sender = address(peer)
            if not source.allows(sender):
                sock.close()
                await self._put_refused(source, f"the sender {sender} is not allowed")
            elif self._connections[source.name] >= MOST_CONNECTIONS:
                sock.close()
                await self._put_refused(source, f"more than {MOST_CONNECTIONS} connections")
            else:
                self._connections[source.name] += 1
                group.create_task(self._serve(source, sock, sender))

    async def _serve(self, source: Source, sock: socket.socket, sender: str) -> None:
        loop = asyncio.get_running_loop()
        lines = SyslogStream() if source.format == "syslog" else Lines()
        try:
            # Linux asks from time to time if the other side is still there. Or a computer that
            # lost its power would keep its place for ever.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            with suppress(OSError):  # the connection broke
                while data := await loop.sock_recv(sock, CHUNK):
                    for line, _ in lines.feed(data):
                        await self._put(source, line, sender)
            # The last line can have no end. This is no reason to throw it away.
            await self._put(source, lines.finish()[0], sender)
        except BadCount as error:
            await self._put_refused(source, f"from {sender}: {error}")
        finally:
            sock.close()
            self._connections[source.name] -= 1

    # --- from a line to an entry

    async def _put(
        self, source: Source, line: bytes, sender: str = "", place: Place | None = None
    ) -> None:
        events, refused = [], ""
        if line.strip():
            try:
                events = self._parse(source, line)
            except SchemaError as error:
                refused = str(error)
            except Exception as error:
                # A bug in our own code. An attacker who finds one with a strange line must not stop
                # all other sources with it.
                place_of_bug = traceback.extract_tb(error.__traceback__)[-1]
                refused = f"a bug: {type(error).__name__} in {place_of_bug.name}"
            for event in events:
                event["minisiem.source"] = source.name
                if sender:
                    event["minisiem.sender"] = sender
        # Also an empty line has an entry, because of its place.
        size = max(1, len(events)) * (len(line) + EVENT_BYTES)
        await self._buffer.put(Entry(source.name, size, events, refused, place))

    async def _put_refused(self, source: Source, why: str) -> None:
        await self._buffer.put(Entry(source.name, EVENT_BYTES, refused=why))

    def _parse(self, source: Source, line: bytes) -> list[Event]:
        # A syslog message that is cut off is still a text. Half of a JSON object is nothing.
        if source.format != "syslog" and len(line) > LONGEST:
            raise SchemaError(f"a line with more than {LONGEST:,} bytes")
        return understand(line, source.format, self._clock(), source.zone)

    # --- the database

    def _load_health(self) -> dict[str, Health]:
        now = format_time(self._clock())
        result = {}
        with writing(self._db, self._max_bytes):
            self._db.execute(TABLE)
            for name in forget_others(self._db, [source.name for source, _ in self._inputs]):
                self._say(f"[{name}] is not in the settings any more, so its health is deleted")
            old = load_health(self._db)
            for source, _ in self._inputs:
                minutes = source.silent_after // timedelta(minutes=1)
                health = old.get(source.name)
                if health is None or health.reads != source.describe():
                    health = Health(source.describe(), now, now, minutes)
                health.silent_minutes = minutes
                health.problem = ""
                health.checked = now
                result[source.name] = health
            # Now, and not with the first events. "minisiem health" should know them at once.
            save_rows(self._db, to_rows(result))
        return result

    async def _store(self, entries: list[Entry], stop: asyncio.Event) -> None:
        for entry in entries:
            self._count(entry)
        self._count_lost()
        events = [event for entry in entries for event in entry.events]
        failed = False
        while True:
            now = self._clock()
            for health in self._health.values():
                health.checked = format_time(now)
                forget_old_trouble(health, now)
            try:
                # In a thread, because this can take a minute if somebody else is writing. The
                # sources are still read in the meantime, until the buffer is full.
                await asyncio.to_thread(self._write, events, to_rows(self._health))
            except sqlite3.OperationalError as error:
                # Full or locked. This can get better, for example after "minisiem prune". Until
                # then, all sources wait.
                if stop.is_set():
                    self._say(f"{len(events):,} events are NOT stored")
                    raise
                if not failed:
                    self._say(f"cannot write, so everything waits: {error}")
                failed = True
                with suppress(TimeoutError):
                    async with asyncio.timeout(RETRY_SECONDS):
                        await stop.wait()
            else:
                if failed:
                    self._say("can write again")
                return

    def _write(self, events: list[Event], rows: list[tuple[str, str]]) -> None:
        # The events and the places in the files are one transaction. So after a crash, no line is
        # missing, and no line is there twice.
        with writing(self._db, self._max_bytes):
            for event in events:
                insert(self._db, event)
            save_rows(self._db, rows)

    def _count(self, entry: Entry) -> None:
        health = self._health[entry.source]
        if entry.events:
            health.stored += len(entry.events)
            health.last_event = str(entry.events[-1]["event.ingested"])
        elif entry.refused:
            health.refused += 1
            self._note(health, entry.source, entry.refused)
        if entry.place is not None:
            health.place = entry.place

    def _count_lost(self) -> None:
        for source, sock in self._inputs:
            if source.kind == "udp":
                drops = count_drops(sock)
                # Linux begins at 0 again after 2**32.
                if new := (drops - self._drops[source.name]) % 2**32:
                    health = self._health[source.name]
                    health.lost += new
                    self._note(health, source.name, "datagrams came too fast and are lost")
                self._drops[source.name] = drops

    def _note_trouble(self, source: Source, text: str) -> None:
        self._note(self._health[source.name], source.name, text)

    def _note(self, health: Health, name: str, text: str) -> None:
        # Only the first one is printed. A flood of bad lines must not become a flood of messages.
        if not health.trouble:
            self._say(f"[{name}] {text}")
        health.trouble = text
        health.trouble_at = format_time(self._clock())

    def _set_problem(self, source: Source, text: str) -> None:
        health = self._health[source.name]
        if text != health.problem:
            self._say(f"[{source.name}] {text or 'works again'}")
        health.problem = text
