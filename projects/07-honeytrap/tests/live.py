"""Run a real honeypot on 127.0.0.1 inside a test, and talk to it with normal sockets."""

from __future__ import annotations

import asyncio
import json
import socket
import threading
import time
from collections.abc import Callable
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from honeytrap.connection import Limits
from honeytrap.eventlog import EventLog
from honeytrap.server import Honeypot, Trap, listen
from honeytrap.silent import silent

Event = dict[str, Any]
PATIENCE = 10  # seconds. Only a test that fails waits this long.


class Live:
    """The server has its own thread, so a test can use simple sockets that wait."""

    def __init__(
        self,
        log: Path,
        limits: Limits | None = None,
        trap: Trap = silent,
        max_log: int = 10_000_000,
        status_seconds: float = 60,
        host: str = "127.0.0.1",
    ) -> None:
        self.path = log
        self.listener = listen(ip_address(host), 0, trap)
        self._log = EventLog(log, max_log)
        self.honeypot = Honeypot(self._log, limits or Limits(), status_seconds)
        self.failure: BaseException | None = None
        self._loop = asyncio.new_event_loop()
        self._stop = asyncio.Event()
        self._thread = threading.Thread(target=self._run)

    def _run(self) -> None:
        try:
            self._loop.run_until_complete(self.honeypot.run([self.listener], self._stop))
        except BaseException as error:
            self.failure = error
        finally:
            self._loop.close()
            self.listener.socket.close()
            self._log.close()

    def __enter__(self) -> Live:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()

    def stop(self) -> None:
        if self._thread.is_alive() and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._stop.set)
        self.wait_for_end()

    def wait_for_end(self) -> None:
        self._thread.join(PATIENCE)
        assert not self._thread.is_alive(), "the honeypot did not stop"

    def connect(self, source: str = "127.0.0.1") -> socket.socket:
        # On Linux, all of 127.0.0.0/8 is this computer. So one test can be many clients.
        address = (self.listener.address, self.listener.port)
        return socket.create_connection(address, PATIENCE, source_address=(source, 0))

    def events(self, *names: str) -> list[Event]:
        # The server can be in the middle of a long line. It is not an event before its newline.
        *lines, _ = self.path.read_text().split("\n")
        found = [json.loads(line) for line in lines]
        return [event for event in found if not names or event["event"] in names]

    def wait_for(self, name: str, number: int = 1) -> list[Event]:
        eventually(lambda: len(self.events(name)) >= number, f"{number} x {name}")
        return self.events(name)


def eventually(condition: Callable[[], bool], what: str) -> None:
    end = time.monotonic() + PATIENCE
    while not condition():
        assert time.monotonic() < end, f"never happened: {what}"
        time.sleep(0.005)


def is_closed(client: socket.socket) -> bool:
    """Wait until the other side closes. A reset is a close too."""
    try:
        return client.recv(1) == b""
    except ConnectionError:
        return True
