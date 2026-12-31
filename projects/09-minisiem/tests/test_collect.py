import asyncio
import functools
import json
import os
import random
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace

import pytest

from minisiem import collect, health, reader
from minisiem.collect import Buffer, Collector, Entry, open_socket
from minisiem.health import Health, judge, load_health
from minisiem.sources import Source
from minisiem.storage import open_database
from minisiem.tools import NOT_COPIED

BIG = 1_000_000_000
AT = "2026-12-30T08:14:01Z"


def in_loop(test):
    @functools.wraps(test)
    def run(*args, **kwargs):
        async def limited():
            async with asyncio.timeout(30):
                await test(*args, **kwargs)

        asyncio.run(limited())

    return run


@pytest.fixture
def path(tmp_path):
    return tmp_path / "siem.sqlite3"


@pytest.fixture
def db(path):
    """Only for reading. The collector has its own connection."""
    db = open_database(path, create=True)
    yield db
    db.close()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(collect, "POLL_SECONDS", 0.01)
    monkeypatch.setattr(collect, "HEARTBEAT_SECONDS", 0.05)
    monkeypatch.setattr(collect, "RETRY_SECONDS", 0.05)


def source(kind="tcp", format="syslog", name="a", **more):
    if kind != "file":
        more = {"host": "127.0.0.1", **more}
    return Source(name=name, format=format, kind=kind, zone=None, **more)


@asynccontextmanager
async def running(db, *sources, max_bytes=BIG):
    inputs = [(each, None if each.kind == "file" else open_socket(each)) for each in sources]
    said = []
    mine = open_database(Path(db.execute("PRAGMA database_list").fetchone()[2]))
    collector = Collector(inputs, mine, max_bytes, lambda: datetime.now(UTC), said.append)
    stop = asyncio.Event()
    task = asyncio.create_task(collector.run(stop))
    addresses = {each.name: sock.getsockname() for each, sock in inputs if sock}
    try:
        yield SimpleNamespace(it=collector, said=said, at=addresses, stop=stop, task=task)
        stop.set()
        await task
    finally:
        mine.close()
        for _, sock in inputs:
            if sock:
                sock.close()


def events(db):
    return [json.loads(row[0]) for row in db.execute("SELECT fields FROM events ORDER BY id")]


def messages(db):
    return [event["message"] for event in events(db)]


async def until(condition):
    while not condition():
        await asyncio.sleep(0.01)


async def send(address, data):
    _, writer = await asyncio.open_connection(*address[:2])
    writer.write(data)
    await writer.drain()
    writer.close()
    await writer.wait_closed()


def send_udp(address, *datagrams):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for each in datagrams:
            sock.sendto(each, address)


def line(text):
    return f"<38>1 {AT} web01 app 7 - - {text}".encode()


def as_json(**fields):
    return json.dumps({"@timestamp": AT, **fields}).encode() + b"\n"


# --- the way of an event


@in_loop
async def test_all_sources_at_the_same_time(db, tmp_path):
    log = tmp_path / "app.log"
    log.write_text(f"{AT} web01 app: from a file\n")
    sources = [
        source("file", name="log", path=log),
        source("udp", name="datagrams"),
        source("tcp", name="stream"),
        source("tcp", "json", name="objects"),
        source("udp", "json", name="small-objects"),
    ]
    async with running(db, *sources) as run:
        send_udp(run.at["datagrams"], line("from udp\nwith two lines"), b"")
        send_udp(
            run.at["small-objects"], b'{"@timestamp": "' + AT.encode() + b'",\n"message": "j"}'
        )
        await send(run.at["stream"], line("one") + b"\n\n" + line("two") + b"\n" + line("no end"))
        await send(run.at["objects"], as_json(message="object"))
        await until(lambda: len(events(db)) == 7)
    found = {event["message"]: event for event in events(db)}
    assert set(found) == {
        *("from a file", "from udp\nwith two lines", "j", "one", "two", "no end", "object")
    }
    assert found["one"]["host.name"] == "web01"
    assert found["one"]["minisiem.source"] == "stream"
    assert found["one"]["minisiem.sender"] == "127.0.0.1"
    assert found["from a file"]["minisiem.source"] == "log"
    assert "minisiem.sender" not in found["from a file"]
    assert {name: each.stored for name, each in load_health(db).items()} == {
        **{"log": 1, "datagrams": 1, "stream": 3, "objects": 1, "small-objects": 1}
    }
    # Silence counts from this time. It is our clock, and not the time in the message.
    assert load_health(db)["log"].last_event == found["from a file"]["event.ingested"]
    assert run.said == []


def has_ipv6():
    try:
        open_socket(source("udp", host="::1")).close()
    except OSError:
        return False
    return True


@pytest.mark.skipif(not has_ipv6(), reason="this computer has no IPv6")
@in_loop
async def test_ipv6(db):
    async with running(db, source("tcp", host="::1"), source("udp", name="b", host="::1")) as run:
        await send(run.at["a"], line("x"))
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.sendto(line("y"), run.at["b"])
        await until(lambda: len(events(db)) == 2)
    assert {event["minisiem.sender"] for event in events(db)} == {"::1"}


@in_loop
async def test_what_is_no_event_is_counted(db):
    bad = [
        as_json(**{"source.adress": "192.0.2.1"}),
        b"no json\n",
        b"[" * 5000 + b"\n",
        # Only minisiem says from where an event came.
        as_json(**{"minisiem.sender": "192.0.2.1"}),
        as_json(message="x" * collect.LONGEST),
    ]
    async with running(db, source("tcp", "json")) as run:
        for each in bad:
            await send(run.at["a"], each + as_json(message="good"))
        await until(lambda: len(events(db)) == 5)
    now = load_health(db)["a"]
    assert (now.stored, now.refused) == (5, 5)
    assert now.trouble == "a line with more than 1,048,576 bytes"
    assert judge(now, datetime.now(UTC)).state == "trouble"
    # Only the first one is printed, or a flood of bad lines is a flood of messages.
    assert run.said == ["[a] unknown field 'source.adress'"]


@in_loop
async def test_a_long_syslog_message_is_cut_and_not_refused(db):
    async with running(db, source("tcp")) as run:
        await send(run.at["a"], line("x" * 2 * collect.LONGEST) + b"\n" + line("next"))
        await until(lambda: len(events(db)) == 2)
    long, after = events(db)
    assert long["minisiem.cut"] == ["message"]
    assert (long["host.name"], after["message"]) == ("web01", "next")


@in_loop
async def test_one_line_can_be_several_events(db):
    login = "Failed password for root from 198.51.100.7 port 40101 ssh2"
    many = f"<38>1 {AT} web01 sshd 7 - - message repeated 4 times: [ {login}]\n".encode()
    async with running(db, source("tcp")) as run:
        await send(run.at["a"], many + line("next"))
        await until(lambda: len(events(db)) == 5)
    *attempts, _ = events(db)
    assert {each["source.ip"] for each in attempts} == {"198.51.100.7"}
    # Where it came from is in every one of them.
    assert {each["minisiem.source"] for each in attempts} == {"a"}
    assert {each["minisiem.sender"] for each in attempts} == {"127.0.0.1"}
    assert load_health(db)["a"].stored == 5


@in_loop
async def test_a_line_with_many_events_needs_more_room(db, monkeypatch):
    # The buffer has a limit in bytes. If this line counted only once, a sender could use a hundred
    # times more memory than the limit allows.
    login = "Failed password for root from 198.51.100.7 port 40101 ssh2"
    many = f"<38>1 {AT} web01 sshd 7 - - message repeated 100 times: [ {login}]\n".encode()
    sizes = {}
    async with running(db, source("tcp")) as run:
        put = run.it._buffer.put

        async def watch(entry):
            sizes[len(entry.events)] = entry.size
            await put(entry)

        monkeypatch.setattr(run.it._buffer, "put", watch)
        await send(run.at["a"], many + line("one") + b"\n")
        await until(lambda: len(events(db)) == 101)
    length = len(many) - 1
    assert sizes[100] == 100 * (length + collect.EVENT_BYTES)
    assert sizes[1] == len(line("one")) + collect.EVENT_BYTES
    assert sizes[0] == collect.EVENT_BYTES  # the end of the connection


HONEYPOT = (Path(__file__).parent / "honeypot.jsonl").read_bytes()


@in_loop
async def test_the_log_of_the_honeypot(db, tmp_path):
    log = tmp_path / "events.jsonl"
    pot = source("file", "honeytrap", path=log)
    lines = HONEYPOT.splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:20]))
    async with running(db, pot):
        await until(lambda: events(db))
    # The end of the first part is a line that is not copied. It must not be read again.
    before = len(events(db))
    with log.open("ab") as file:
        file.write(b"".join(lines[20:]) + b"rubbish from an intruder\n")
    async with running(db, pot) as run:
        await until(lambda: load_health(db)["a"].refused == 1)
    expected = [each for each in map(json.loads, lines) if each["event"] not in NOT_COPIED]
    assert [each["event.action"] for each in events(db)] == [each["event"] for each in expected]
    assert 0 < before < len(expected)
    assert run.said == ["[a] not valid JSON"]
    assert load_health(db)["a"].stored == len(expected)


@in_loop
async def test_lines_that_are_not_copied_are_no_trouble(db, tmp_path):
    log = tmp_path / "events.jsonl"
    data = b'{"time": "2026-12-30T08:00:00Z", "event": "data", "id": "x", "data": "secret"}\n'
    log.write_bytes(data * 3)
    async with running(db, source("file", "honeytrap", path=log)) as run:
        await until(lambda: load_health(db)["a"].place is not None)
        await until(lambda: load_health(db)["a"].place.position == 3 * len(data))
    now = load_health(db)["a"]
    assert (now.stored, now.refused, now.trouble, run.said) == (0, 0, "", [])


@in_loop
async def test_a_connection_that_breaks_in_the_middle_of_a_line(db):
    async with running(db, source("tcp")) as run:
        sock = socket.create_connection(run.at["a"])
        sock.sendall(line("one") + b"\n" + line("half"))
        await until(lambda: len(events(db)) == 1)
        # With this option, close() sends a reset, as if the computer had crashed.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.close()
        await until(lambda: len(events(db)) == 2)
    assert messages(db) == ["one", "half"]


@in_loop
async def test_a_wrong_length_ends_the_connection(db):
    async with running(db, source("tcp")) as run:
        reader, writer = await asyncio.open_connection(*run.at["a"])
        good = line("good")
        writer.write(b"%d %s" % (len(good), good) + b"wrong")
        assert await reader.read() == b""  # the other side has closed it
        writer.close()
        await until(lambda: load_health(db)["a"].refused == 1)
    assert messages(db) == ["good"]
    assert run.said == ["[a] from 127.0.0.1: a message without its length in front"]


@pytest.mark.parametrize("kind", ["udp", "tcp", "file"])
@in_loop
async def test_a_bug_does_not_stop_the_others(db, tmp_path, monkeypatch, kind):
    def broken(data, now, zone):
        if b"attack" in data:
            raise ZeroDivisionError
        return parse_syslog(data, now, zone)

    parse_syslog = reader.parse_syslog
    monkeypatch.setattr(reader, "parse_syslog", broken)
    log = tmp_path / "app.log"
    log.touch()
    more = {"path": log} if kind == "file" else {}
    async with running(db, source(kind, **more)) as run:
        for text in ("before", "attack", "after"):
            if kind == "udp":
                send_udp(run.at["a"], line(text))
            elif kind == "tcp":
                await send(run.at["a"], line(text))
            else:
                with log.open("a") as file:
                    file.write(line(text).decode() + "\n")
        await until(lambda: len(events(db)) == 2)
    assert sorted(messages(db)) == ["after", "before"]
    assert run.said == ["[a] a bug: ZeroDivisionError in broken"]


# --- who may send


@pytest.mark.parametrize("kind", ["udp", "tcp"])
@in_loop
async def test_a_sender_that_is_not_allowed(db, kind):
    allowed = (ip_network("192.0.2.0/24"),)
    async with running(db, source(kind, allow=allowed)) as run:
        if kind == "udp":
            send_udp(run.at["a"], line("false"))
        else:
            reader, writer = await asyncio.open_connection(*run.at["a"])
            assert await reader.read() == b""
            writer.close()
        await until(lambda: load_health(db)["a"].refused == 1)
    assert events(db) == []
    assert run.said == ["[a] the sender 127.0.0.1 is not allowed"]


@in_loop
async def test_too_many_connections(db, monkeypatch):
    monkeypatch.setattr(collect, "MOST_CONNECTIONS", 2)
    async with running(db, source("tcp"), source("tcp", name="b")) as run:
        held = [await asyncio.open_connection(*run.at["a"]) for _ in range(2)]
        reader, writer = await asyncio.open_connection(*run.at["a"])
        assert await reader.read() == b""
        writer.close()
        await send(run.at["b"], line("another source has its own places"))
        for _, writer in held:
            writer.write(line("still works"))
            writer.close()
        await until(lambda: len(events(db)) == 3)
        await send(run.at["a"], line("there is room again"))
        await until(lambda: len(events(db)) == 4)
        await until(lambda: run.it._connections["a"] == run.it._connections["b"] == 0)
    assert run.said == ["[a] more than 2 connections"]


@pytest.mark.parametrize("kind", ["udp", "tcp"])
@in_loop
async def test_an_error_of_the_network_is_not_the_end(db, monkeypatch, kind):
    loop = asyncio.get_running_loop()
    name = "sock_accept" if kind == "tcp" else "sock_recvfrom"
    real = getattr(loop, name)
    errors = [OSError(24, "Too many open files")]

    def broken(*arguments):
        if errors:
            raise errors.pop()
        return real(*arguments)

    monkeypatch.setattr(loop, name, broken)
    async with running(db, source(kind)) as run:
        await until(lambda: load_health(db)["a"].problem)
        assert judge(load_health(db)["a"], datetime.now(UTC)).state == "failing"
        if kind == "tcp":
            await send(run.at["a"], line("x"))
        else:
            send_udp(run.at["a"], line("x"))
        await until(lambda: len(events(db)) == 1)
        await until(lambda: not load_health(db)["a"].problem)
    assert run.said[0].endswith("Too many open files")
    assert run.said[1:] == ["[a] works again"]


# --- back-pressure


def entry(name, size=1):
    return Entry(name, size)


@in_loop
async def test_the_buffer_waits_when_it_is_full():
    buffer = Buffer(10)
    for _ in range(10):
        await buffer.put(entry("a"))
    waiting = asyncio.create_task(buffer.put(entry("b")))
    await asyncio.sleep(0.05)
    assert not waiting.done()
    assert len(await buffer.take(1)) == 10
    await waiting
    assert [each.source for each in await buffer.take(1)] == ["b"]


@in_loop
async def test_an_empty_buffer_waits_only_for_some_time():
    buffer = Buffer(10)
    assert await buffer.take(0.01) == []
    later = asyncio.create_task(buffer.take(20))
    await asyncio.sleep(0.01)
    await buffer.put(entry("a"))
    assert len(await later) == 1
    # And the second time as well. If not, the program would run in circles all day.
    again = asyncio.create_task(buffer.take(20))
    await asyncio.sleep(0.05)
    assert not again.done()
    await buffer.put(entry("b"))
    assert len(await again) == 1


@pytest.mark.parametrize("most", [50, 1_000_000])
@in_loop
async def test_a_loud_source_does_not_cover_a_quiet_one(most):
    buffer = Buffer(most)

    async def loud():
        while True:
            await buffer.put(entry("loud"))

    async def quiet():
        for _ in range(20):
            await buffer.put(entry("quiet"))

    noise = [asyncio.create_task(loud()) for _ in range(4)]
    voice = asyncio.create_task(quiet())
    taken = []
    while not voice.done():
        await asyncio.sleep(0)
        taken += [each.source for each in await buffer.take(1)]
    for each in noise:
        each.cancel()
    # Everybody has a turn. So with four loud ones, one of five entries is from the quiet one.
    assert len(taken) < 20 * 5 * 2


@in_loop
async def test_a_slow_database_slows_the_sender_down(db, path, monkeypatch):
    most = 200_000
    monkeypatch.setattr(collect, "MOST_BYTES", most)
    other = sqlite3.connect(path, isolation_level=None)
    async with running(db, source("tcp")) as run:
        other.execute("BEGIN IMMEDIATE")  # now nobody else can write
        client = socket.create_connection(run.at["a"])
        client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 10_000)
        client.setblocking(False)
        number = 0
        silence = 0
        rest = b""
        while silence < 100:  # one second in which not one byte goes out
            if not rest:
                rest = line(f"{number:06} " + "x" * 1000) + b"\n"
                number += 1
            try:
                rest = rest[client.send(rest) :]
                silence = 0
            except BlockingIOError:
                silence += 1
                await asyncio.sleep(0.01)
            assert run.it._buffer._bytes < most + 10_000
        assert events(db) == []
        other.execute("ROLLBACK")
        client.setblocking(True)
        await asyncio.to_thread(client.sendall, rest)
        client.close()
        await until(lambda: len(events(db)) == number)
    other.close()
    # Nothing is missing, and the order is right.
    assert [int(text[:6]) for text in messages(db)] == list(range(number))
    assert load_health(db)["a"].trouble == ""


@in_loop
async def test_lost_datagrams_are_counted(db, path, monkeypatch):
    monkeypatch.setattr(collect, "MOST_BYTES", 100_000)
    monkeypatch.setattr(collect, "RECEIVE_BUFFER", 20_000)
    other = sqlite3.connect(path, isolation_level=None)
    async with running(db, source("udp")) as run:
        other.execute("BEGIN IMMEDIATE")
        for number in range(3000):
            send_udp(run.at["a"], line(str(number)))
            await asyncio.sleep(0)
        other.execute("ROLLBACK")

        def all_known():
            now = load_health(db)["a"]
            return now.stored + now.lost == 3000

        await until(all_known)
    other.close()
    now = load_health(db)["a"]
    assert now.lost > 0 and now.stored == len(events(db)) > 0
    assert judge(now, datetime.now(UTC)).why == "datagrams came too fast and are lost"


# --- the database


@in_loop
async def test_a_full_database(db, tmp_path):
    log = tmp_path / "app.log"
    log.write_text("".join(f"{AT} web01 app: {n} {'x' * 500}\n" for n in range(1000)))
    async with running(db, source("file", path=log), max_bytes=400_000) as run:
        await until(lambda: run.said)
        assert run.said == ["cannot write, so everything waits: database or disk is full"]
        tries = []
        write = run.it._write
        run.it._write = lambda *arguments: (tries.append(1), write(*arguments))
        await asyncio.sleep(0.3)
        assert 1 <= len(tries) <= 10  # not as often as the processor can
        assert len(run.said) == 1
        stored = len(events(db))
        assert stored < 1000
        run.it._max_bytes = BIG
        await until(lambda: len(events(db)) == 1000)
    assert run.said[1:] == ["can write again"]
    assert [int(text.split()[0]) for text in messages(db)] == list(range(1000))


@in_loop
async def test_stop_with_a_full_database(db, tmp_path):
    log = tmp_path / "app.log"
    log.write_text("".join(f"{AT} web01 app: {n} {'x' * 500}\n" for n in range(1000)))
    with pytest.raises(sqlite3.OperationalError, match="full"):
        async with running(db, source("file", path=log), max_bytes=400_000) as run:
            await until(lambda: run.said)
    assert "events are NOT stored" in run.said[-1]
    # The place in the file was not saved either. So they are not lost.
    async with running(db, source("file", path=log)):
        await until(lambda: len(events(db)) == 1000)
    assert [int(text.split()[0]) for text in messages(db)] == list(range(1000))


@in_loop
async def test_what_was_read_is_stored_before_the_end(db, monkeypatch):
    real = Buffer.take

    async def slow(self, seconds):
        await asyncio.sleep(0.3 if seconds else 0)
        return await real(self, seconds)

    monkeypatch.setattr(Buffer, "take", slow)
    async with running(db, source("tcp")) as run:
        await send(run.at["a"], line("x") + b"\n" + line("y"))
        await asyncio.sleep(0.1)
        assert events(db) == []
    assert messages(db) == ["x", "y"]


@in_loop
async def test_stop_while_somebody_else_is_writing(db, path):
    other = sqlite3.connect(path, isolation_level=None)
    async with running(db, source("tcp")) as run:
        other.execute("BEGIN IMMEDIATE")
        await send(run.at["a"], line("one"))
        await asyncio.sleep(0.2)  # now the writer waits with "one", and "two" is in the buffer
        await send(run.at["a"], line("two"))
        await asyncio.sleep(0.1)
        run.stop.set()
        await asyncio.sleep(0.1)
        other.execute("ROLLBACK")
    other.close()
    assert messages(db) == ["one", "two"]


@in_loop
async def test_a_crash_is_not_silent(db, monkeypatch):
    async def broken(self, source, sock, group):
        await self._put(source, line("before"))
        raise ZeroDivisionError

    monkeypatch.setattr(Collector, "_read_tcp", broken)
    with pytest.raises(ExceptionGroup) as error:
        async with running(db, source("tcp")) as run:
            await run.task
    assert error.group_contains(ZeroDivisionError)
    assert messages(db) == ["before"]


@in_loop
async def test_a_crash_with_a_full_database_does_not_hang(db, monkeypatch):
    async def broken(self, source, sock, group):
        raise ZeroDivisionError

    def full(self, events, rows):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(Collector, "_read_tcp", broken)
    monkeypatch.setattr(Collector, "_write", full)
    with pytest.raises(sqlite3.OperationalError):
        async with running(db, source("tcp")) as run:
            await run.task


# --- health


@in_loop
async def test_a_sign_of_life_without_events(db):
    async with running(db, source("tcp")):
        first = load_health(db)["a"].checked
        await until(lambda: load_health(db)["a"].checked > first)


@in_loop
async def test_a_file_that_comes_later(db, tmp_path):
    log = tmp_path / "app.log"
    async with running(db, source("file", path=log)) as run:
        await until(lambda: load_health(db)["a"].problem)
        log.write_text(f"{AT} web01 app: x\n")
        await until(lambda: len(events(db)) == 1 and not load_health(db)["a"].problem)
    assert run.said == [
        "[a] cannot read the file: No such file or directory",
        "[a] works again",
    ]


@in_loop
async def test_after_a_restart(db, tmp_path):
    log = tmp_path / "app.log"
    log.write_text(f"{AT} web01 app: one\n")
    old = [source("file", path=log), source("tcp", name="gone"), source("tcp", name="moved")]
    async with running(db, *old):
        await until(lambda: len(events(db)) == 1)
    before = load_health(db)
    with log.open("a") as file:
        file.write(f"{AT} web01 app: two\n\n")
    new = [
        source("file", path=log, silent_after=timedelta(minutes=7)),
        source("udp", name="moved"),
    ]
    async with running(db, *new) as run:
        await until(lambda: len(events(db)) == 2)
    assert messages(db) == ["one", "two"]
    now = load_health(db)
    assert set(now) == {"a", "moved"}
    assert (now["a"].stored, now["a"].since) == (2, before["a"].since)
    assert now["a"].silent_minutes == 7
    assert now["a"].place.position == log.stat().st_size  # with the empty line
    assert now["moved"].since > before["moved"].since
    assert run.said == ["[gone] is not in the settings any more, so its health is deleted"]


@in_loop
async def test_old_trouble_does_not_stay_for_ever(db):
    one = source("tcp")
    long_ago = "2020-01-01T00:00:00.000000Z"
    old = Health(one.describe(), long_ago, long_ago, 5, trouble="x", trouble_at=long_ago)
    old.problem = "y"
    db.execute(health.TABLE)
    health.save_rows(db, health.to_rows({"a": old}))
    async with running(db, one):
        # A new start is a new chance, so nobody knows of a problem yet.
        now = load_health(db)["a"]
        assert now.problem == "" and now.checked > now.since == long_ago
        await until(lambda: not load_health(db)["a"].trouble)


@in_loop
async def test_an_emptied_file_is_trouble(db, tmp_path):
    log = tmp_path / "app.log"
    log.write_text(f"{AT} web01 app: login of the attacker\n")
    async with running(db, source("file", path=log)):
        await until(lambda: len(events(db)) == 1)
        os.truncate(log, 0)
        await until(lambda: load_health(db)["a"].trouble)
    assert load_health(db)["a"].trouble.startswith("emptied")
    # The attacker deleted the line on the server. Here, it is still there.
    assert messages(db) == ["login of the attacker"]


def test_a_port_that_is_in_use():
    for kind in ("udp", "tcp"):
        first = open_socket(source(kind))
        port = first.getsockname()[1]
        with pytest.raises(OSError, match="in use"):
            open_socket(source(kind, port=port))
        first.close()


def test_no_udp_if_nobody_counts_what_is_lost(monkeypatch):
    monkeypatch.setattr(collect, "SO_MEMINFO", 9999)
    with pytest.raises(OSError, match="not available"):
        open_socket(source("udp"))


# --- the real program


def test_kill_minus_nine_again_and_again(path, tmp_path):
    log = tmp_path / "app.log"
    settings = tmp_path / "sources.toml"
    settings.write_text(f'[app]\nfile = "{log}"\nformat = "syslog"\n')
    command = [sys.executable, "-m", "minisiem", "collect", "--config", str(settings)]
    chance = random.Random(1)  # noqa: S311 - always the same times
    count = 0
    with log.open("a") as file:
        for _ in range(8):
            program = subprocess.Popen([*command, "--db", str(path)], stderr=subprocess.DEVNULL)  # noqa: S603
            end = time.monotonic() + 0.4 + chance.random() * 0.4
            while time.monotonic() < end:
                for _ in range(50):
                    file.write(f"{AT} web01 app: {count}\n")
                    count += 1
                file.flush()
                time.sleep(0.01)
            program.kill()
            program.wait()
    program = subprocess.Popen([*command, "--db", str(path)], stderr=subprocess.DEVNULL)  # noqa: S603
    db = open_database(path)
    end = time.monotonic() + 20
    while len(messages(db)) < count and time.monotonic() < end:
        time.sleep(0.1)
    program.send_signal(signal.SIGTERM)
    assert program.wait() == 0
    # Not one line is missing, and not one is there twice.
    assert messages(db) == [str(number) for number in range(count)]
    assert load_health(db)["app"].stored == count
    assert health.judge(load_health(db)["app"], datetime.now(UTC)).state == "ok"
    db.close()
