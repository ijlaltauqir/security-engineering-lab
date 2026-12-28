"""One client, and the limits that hold whatever the client does.

A trap never gets the socket. It can only call read() and send(), so it cannot forget a limit.
"""

from __future__ import annotations

import asyncio
import secrets
import socket
from dataclasses import dataclass

from honeytrap.eventlog import EventLog

READ_SIZE = 4096


@dataclass(frozen=True)
class Limits:
    connections: int = 200  # open at the same time
    per_address: int = 10  # of these, from one address
    per_minute: int = 60  # new ones from one address, or it could fill the log in seconds
    idle_seconds: float = 30  # without a new byte
    total_seconds: float = 300  # for the whole connection
    received_bytes: int = 16 * 1024  # for the whole connection, if they go into the log


class Ended(Exception):
    """The connection is over. The text is the reason that goes into the log."""


class Connection:
    def __init__(self, sock: socket.socket, source: str, log: EventLog, limits: Limits) -> None:
        # Random and not 1, 2, 3, because the same log is used again after a restart.
        self.id = secrets.token_hex(8)
        self.source = source
        self.limits = limits
        self.data = bytearray()  # what the client has sent. The server writes it to the log
        self.received = 0  # not always len(data). The SSH trap removes what is encrypted
        self._socket = sock
        self._log = log

    def record(self, event: str, **fields: object) -> None:
        self._log.write(event, id=self.id, source=self.source, **fields)

    async def read(self) -> bytes:
        """Wait for the next bytes. There is always at least one, or it raises Ended."""
        room = self.limits.received_bytes - len(self.data)
        if room == 0:
            raise Ended("size")
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(self.limits.idle_seconds) as timer:
                # Not with the streams of asyncio. They take up to 256 KB from the client at
                # once, and only then can we count them.
                data = await loop.sock_recv(self._socket, min(room, READ_SIZE))
        except OSError as error:  # a TimeoutError is an OSError too
            raise Ended("idle" if timer.expired() else "lost") from error
        if not data:
            raise Ended("client")
        self.data += data
        self.received += len(data)
        return data

    async def send(self, answer: bytes) -> None:
        loop = asyncio.get_running_loop()
        try:
            # A client that does not take the answer would hold its place, like one that is silent.
            async with asyncio.timeout(self.limits.idle_seconds) as timer:
                await loop.sock_sendall(self._socket, answer)
        except OSError as error:
            raise Ended("idle" if timer.expired() else "lost") from error

    async def send_last(self, answer: bytes) -> None:
        """Send an answer, and say that no more will come. The client can still send."""
        await self.send(answer)
        try:
            self._socket.shutdown(socket.SHUT_WR)
        except OSError as error:
            raise Ended("lost") from error
