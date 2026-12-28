"""Accept clients, give each one to a trap, and stop when the log cannot be written.

All tasks are in one TaskGroup. If one of them fails, the group cancels all others. This is
right for a broken log, and wrong for a broken trap. So errors in a trap are caught in _serve.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import time
import traceback
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address

from honeytrap import __version__
from honeytrap.connection import Connection, Ended, Limits
from honeytrap.eventlog import EventLog, LogFailed

Trap = Callable[[Connection], Awaitable[None]]


class StopRequested(Exception):
    """Ends the TaskGroup. It has no other way to cancel its tasks."""


@dataclass(frozen=True)
class Listener:
    socket: socket.socket
    trap: Trap
    address: str
    port: int

    def describe(self) -> dict[str, object]:
        return {"trap": self.trap.__name__, "address": self.address, "port": self.port}


@dataclass
class Totals:
    """Counted since the start. One event for each refused client would help a flood."""

    accepted: int = 0
    refused_full: int = 0
    refused_address: int = 0
    refused_rate: int = 0
    accept_errors: int = 0
    trap_errors: int = 0


def listen(address: IPv4Address | IPv6Address, port: int, trap: Trap) -> Listener:
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    server = socket.create_server((str(address), port), family=family)
    server.setblocking(False)
    # Port 0 means "any free port", so ask which one it is.
    return Listener(server, trap, str(address), server.getsockname()[1])


def owner(address: str) -> str:
    """Who counts as one client. With IPv6, one customer gets a /64: 2**64 addresses."""
    ip = ip_address(address)
    return str(ip if ip.version == 4 else IPv6Network((int(ip), 64), strict=False))


class Honeypot:
    def __init__(self, log: EventLog, limits: Limits, status_seconds: float = 60) -> None:
        self.totals = Totals()
        self._log = log
        self._limits = limits
        self._status_seconds = status_seconds
        self._open: Counter[str] = Counter()  # connections of each client
        self._this_minute: Counter[str] = Counter()  # new ones of each client
        self._minute = 0

    async def run(self, listeners: Sequence[Listener], stop: asyncio.Event) -> None:
        """Work until stop is set. Raises LogFailed if an event could not be written."""
        self._log.write(
            "started",
            version=__version__,
            listeners=[listener.describe() for listener in listeners],
            limits=asdict(self._limits),
        )
        failure: LogFailed | None = None
        try:
            async with asyncio.TaskGroup() as group:
                for listener in listeners:
                    group.create_task(self._accept(listener, group))
                group.create_task(self._report_status())
                await stop.wait()
                raise StopRequested
        except* StopRequested:
            pass
        except* LogFailed as failures:
            failure = failures.exceptions[0]

        with contextlib.suppress(LogFailed):  # if the log is broken, this fails as well
            reason = str(failure) if failure else "signal"
            self._log.write("stopped", reason=reason, **self._status())
        if failure:
            raise failure

    async def _accept(self, listener: Listener, group: asyncio.TaskGroup) -> None:
        loop = asyncio.get_running_loop()
        while True:
            # If the next client is already waiting, sock_accept() does not give the other
            # tasks a turn. In a flood, no timeout would end, and no open client be served.
            await asyncio.sleep(0)
            try:
                sock, (source, source_port, *_) = await loop.sock_accept(listener.socket)
            except OSError:
                # The computer has no free file descriptors, for example. Ending here would be
                # an easy way to switch the honeypot off. The pause is for the processor.
                self.totals.accept_errors += 1
                await asyncio.sleep(1)
                continue

            # Decided here and not in the new task, because the task starts later. Until then,
            # more clients could come in.
            if self._admit(owner(source)):
                group.create_task(self._serve(listener, sock, source, source_port))
            else:
                sock.close()

    def _admit(self, client: str) -> bool:
        """Take a place for this client if no limit is reached. Count it in any case."""
        minute = int(time.monotonic() // 60)
        if minute != self._minute:
            self._minute = minute
            self._this_minute.clear()

        if self._open.total() >= self._limits.connections:
            self.totals.refused_full += 1
        elif self._open[client] >= self._limits.per_address:
            self.totals.refused_address += 1
        elif self._this_minute[client] >= self._limits.per_minute:
            self.totals.refused_rate += 1
        else:
            self.totals.accepted += 1
            self._open[client] += 1
            self._this_minute[client] += 1
            return True
        return False

    async def _serve(
        self, listener: Listener, sock: socket.socket, source: str, source_port: int
    ) -> None:
        loop = asyncio.get_running_loop()
        start = loop.time()
        connection = Connection(sock, source, self._log, self._limits)
        reason = "stopped"  # stays, if the honeypot is stopped while the trap runs
        try:
            connection.record("connect", source_port=source_port, **listener.describe())
            # Around the whole trap. A client that sends one byte in time, again and again, is
            # never idle, but it holds a place that others need.
            async with asyncio.timeout(self._limits.total_seconds):
                await listener.trap(connection)
            reason = "server"
        except Ended as ended:
            reason = str(ended)
        except TimeoutError:
            reason = "time"
        except LogFailed:
            raise
        except Exception as error:
            # A bug in a trap. An attacker who finds one must not end the honeypot with it.
            reason = "error"
            self.totals.trap_errors += 1
            place = traceback.extract_tb(error.__traceback__)[-1]
            connection.record(
                "error", type=type(error).__name__, function=place.name, line=place.lineno
            )
        finally:
            sock.close()
            client = owner(source)
            self._open[client] -= 1
            if not self._open[client]:
                del self._open[client]  # or the memory would keep every address for ever
            # One event at the end, however the end comes. With one event for each read(), a
            # client that sends single bytes would make 200 bytes of log from each of them.
            if connection.data:
                # In latin-1, every byte is one character. So nothing is lost, and the text in it
                # can be read. data.encode("latin-1") gives the bytes back.
                connection.record("data", data=connection.data.decode("latin-1"))
            connection.record(
                "disconnect",
                reason=reason,
                seconds=round(loop.time() - start, 3),
                received=len(connection.data),
            )

    async def _report_status(self) -> None:
        # Also when nothing happens. Silence would look the same as a honeypot that crashed.
        while True:
            await asyncio.sleep(self._status_seconds)
            self._log.write("status", **self._status())

    def _status(self) -> dict[str, object]:
        return {"open": self._open.total(), **asdict(self.totals)}
