"""Run the API or the dashboard with uvicorn, and close the doors that uvicorn leaves open."""

from __future__ import annotations

import asyncio
import functools
import signal
import socket
import ssl
from pathlib import Path

import uvicorn
from starlette.types import ASGIApp
from uvicorn.protocols.http.h11_impl import H11Protocol

from minisiem.api import Complaints
from minisiem.schema import address

# From the first byte to the answer. 1 MB in this time is possible even with a very slow network.
REQUEST_SECONDS = 60
IDLE_SECONDS = 5
# Each request can need 1 MB of memory, so this is also a limit for the memory.
MOST_CONNECTIONS = 100
MOST_FROM_ONE_SENDER = 20
STOP_SECONDS = 15


class LimitedProtocol(H11Protocol):
    """One connection, with a limit for its time, and for how many there are.

    uvicorn waits for ever for a client that sends nothing, or one byte in a minute. With some
    hundred of them, nobody else gets a place. This attack is called Slowloris.
    """

    def __init__(self, *args: object, complaints: Complaints, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self._complaints = complaints
        self._timer: asyncio.TimerHandle | None = None

    def connection_made(self, transport: asyncio.Transport) -> None:
        super().connection_made(transport)  # it adds this one to self.connections
        same = sum(each.sender() == self.sender() for each in self.connections)
        if len(self.connections) > MOST_CONNECTIONS or same > MOST_FROM_ONE_SENDER:
            self._complaints.note(
                "connections", f"too many, so one from {self.sender() or 'nowhere'} is closed"
            )
            transport.abort()
        else:
            self._start_timer()

    def connection_lost(self, exc: Exception | None) -> None:
        self._stop_timer()
        super().connection_lost(exc)

    def on_response_complete(self) -> None:
        # The next request on this connection has its own time.
        self._start_timer()
        super().on_response_complete()

    def sender(self) -> str:
        return address(self.client[0]) if self.client else ""

    def _start_timer(self) -> None:
        self._stop_timer()
        self._timer = self.loop.call_later(REQUEST_SECONDS, self.transport.abort)

    def _stop_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()


def listen(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.create_server((host, port), family=family)
    # Linux collects small packets before it sends them, and the other side waits before it says
    # that it got one. Together, each answer needs 40 ms more. asyncio only switches this off for
    # sockets that it has made itself. The connections get this setting from here.
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def load_certificate(certificate: Path, key: Path) -> ssl.SSLContext:
    """Raises OSError if the files cannot be used. This is also the parent of SSLError."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # it has no weak ciphers to choose
    context.load_cert_chain(certificate, key)
    return context


def make_server(app: ASGIApp, complaints: Complaints, tls: ssl.SSLContext | None) -> uvicorn.Server:
    config = uvicorn.Config(
        app,
        http=functools.partial(LimitedProtocol, complaints=complaints),
        ws="none",
        loop="asyncio",
        lifespan="off",
        ssl_context_factory=(lambda *_: tls) if tls else None,
        # Normally, uvicorn believes the header X-Forwarded-For if it comes from this computer. Then
        # every program here could choose the address in "minisiem.sender".
        proxy_headers=False,
        server_header=False,
        # Only errors. A line for each request would be a second, uncontrolled log.
        access_log=False,
        log_config=None,
        log_level="error",
        timeout_keep_alive=IDLE_SECONDS,
        timeout_graceful_shutdown=STOP_SECONDS,
    )
    return uvicorn.Server(config)


def stop_on_signals(server: uvicorn.Server) -> None:
    """End normally after Ctrl+C or SIGTERM, so that the database is closed."""

    # uvicorn has its own handlers, but only while it runs. Before that, a signal would kill the
    # program. And at the end, uvicorn sends the signal a second time.
    def stop(*_: object) -> None:
        server.should_exit = True

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
