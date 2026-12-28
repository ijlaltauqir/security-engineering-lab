"""The simplest trap: an open port that never answers, and keeps what it is told."""

from __future__ import annotations

from honeytrap.connection import Connection


async def silent(connection: Connection) -> None:
    data = bytearray()
    try:
        while True:
            data += await connection.read()
    finally:
        # One event at the end, however the end comes. With one event for each read(), a
        # client that sends single bytes would make 200 bytes of log from each of them.
        if data:
            # In latin-1, every byte is one character. So nothing is lost, and the text in it
            # can be read. data.encode("latin-1") gives the bytes back.
            connection.record("data", data=data.decode("latin-1"))
