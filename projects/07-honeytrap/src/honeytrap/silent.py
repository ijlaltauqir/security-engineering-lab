"""The simplest trap: an open port that never answers."""

from __future__ import annotations

from honeytrap.connection import Connection


async def silent(connection: Connection) -> None:
    while True:
        await connection.read()
