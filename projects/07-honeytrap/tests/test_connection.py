import asyncio
import json
import socket
import struct
import time

import pytest

from honeytrap.connection import READ_SIZE, Connection, Ended, Limits
from honeytrap.eventlog import EventLog


@pytest.fixture
def pair():
    """Two connected sockets: ours, and the one of the client."""
    ours, client = socket.socketpair()
    ours.setblocking(False)
    with ours, client:
        yield ours, client


@pytest.fixture
def log(tmp_path):
    return EventLog(tmp_path / "events.jsonl", 100_000)


def read(connection: Connection) -> bytes:
    return asyncio.run(connection.read())


def test_reads_what_the_client_sends(pair, log):
    ours, client = pair
    connection = Connection(ours, "192.0.2.7", log, Limits())
    client.sendall(b"hello")
    assert read(connection) == b"hello"
    client.sendall(b"\x00\xff")
    assert read(connection) == b"\x00\xff"
    assert connection.data == b"hello\x00\xff"


def test_never_takes_more_at_once_than_one_block(pair, log):
    ours, client = pair
    client.sendall(b"x" * 3 * READ_SIZE)
    assert len(read(Connection(ours, "192.0.2.7", log, Limits()))) == READ_SIZE


def test_the_end_of_the_client_is_never_empty_data(pair, log):
    # A trap that loops until it has a whole line would loop for ever on b"".
    ours, client = pair
    client.sendall(b"bye")
    client.close()
    connection = Connection(ours, "192.0.2.7", log, Limits())
    assert read(connection) == b"bye"
    with pytest.raises(Ended, match=r"^client$"):
        read(connection)


def test_stops_at_the_maximum_and_leaves_the_rest(pair, log):
    ours, client = pair
    client.sendall(b"0123456789")
    connection = Connection(ours, "192.0.2.7", log, Limits(received_bytes=8))
    assert read(connection) == b"01234567"
    with pytest.raises(Ended, match=r"^size$"):
        read(connection)
    assert ours.recv(100) == b"89"


def test_what_a_trap_removes_is_still_counted(pair, log):
    # The SSH trap removes what is encrypted. The log must still say how much came.
    ours, client = pair
    client.sendall(b"0123456789")
    connection = Connection(ours, "192.0.2.7", log, Limits(received_bytes=8))
    assert read(connection) == b"01234567"
    del connection.data[2:]
    assert read(connection) == b"89"  # there is room again
    assert (connection.data, connection.received) == (b"0189", 10)


def test_a_client_that_sends_nothing_is_ended(pair, log):
    connection = Connection(pair[0], "192.0.2.7", log, Limits(idle_seconds=0.1))
    start = time.monotonic()
    with pytest.raises(Ended, match=r"^idle$"):
        read(connection)
    assert 0.09 < time.monotonic() - start < 5


def test_a_reset_is_not_a_normal_end(log):
    with socket.create_server(("127.0.0.1", 0)) as server:
        client = socket.create_connection(server.getsockname())
        ours, _ = server.accept()
    with ours:
        ours.setblocking(False)
        # With this option, close() sends a reset. Port scanners do this.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        client.close()
        with pytest.raises(Ended, match=r"^lost$"):
            read(Connection(ours, "127.0.0.1", log, Limits()))


def test_a_timeout_of_the_network_is_not_called_idle(pair, log, monkeypatch):
    # The system can give up on a client too, and this is a TimeoutError as well.
    async def broken(*_):
        raise TimeoutError(110, "Connection timed out")

    async def attempt():
        monkeypatch.setattr(asyncio.get_running_loop(), "sock_recv", broken)
        await Connection(pair[0], "192.0.2.7", log, Limits()).read()

    with pytest.raises(Ended, match=r"^lost$"):
        asyncio.run(attempt())


def test_the_answer_arrives_and_the_client_can_still_send(pair, log):
    ours, client = pair
    connection = Connection(ours, "192.0.2.7", log, Limits())
    asyncio.run(connection.send_last(b"answer"))
    assert client.recv(100) == b"answer"
    assert client.recv(100) == b""  # no more will come
    client.sendall(b"but why?")
    assert read(connection) == b"but why?"


def test_more_than_one_answer(pair, log):
    ours, client = pair
    connection = Connection(ours, "192.0.2.7", log, Limits())
    asyncio.run(connection.send(b"one "))
    asyncio.run(connection.send(b"two"))
    assert client.recv(100) == b"one two"


@pytest.mark.parametrize("method", ["send", "send_last"])
def test_a_client_that_does_not_take_the_answer_is_ended(pair, log, method):
    connection = Connection(pair[0], "192.0.2.7", log, Limits(idle_seconds=0.1))
    with pytest.raises(Ended, match=r"^idle$"):
        asyncio.run(getattr(connection, method)(b"x" * 10_000_000))


@pytest.mark.parametrize("method", ["send", "send_last"])
def test_a_client_that_is_gone_before_the_answer(pair, log, method):
    pair[1].close()
    connection = Connection(pair[0], "192.0.2.7", log, Limits())
    with pytest.raises(Ended, match=r"^lost$"):
        asyncio.run(getattr(connection, method)(b"answer"))


def test_every_event_has_the_id_and_the_source(pair, log, tmp_path):
    first = Connection(pair[0], "192.0.2.7", log, Limits())
    second = Connection(pair[0], "192.0.2.7", log, Limits())
    first.record("data", data="x")
    assert first.id != second.id
    event = json.loads((tmp_path / "events.jsonl").read_text())
    assert (event["id"], event["source"], event["data"]) == (first.id, "192.0.2.7", "x")
