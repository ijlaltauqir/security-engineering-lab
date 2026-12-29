"""Group connections into sessions.

One connection is not enough to understand somebody. A web scanner makes thousands of them. So
a session is everything that one client does, until it is quiet for half an hour.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta

QUIET = timedelta(minutes=30)


def group(connections: Iterable[tuple[str, str, str]]) -> Iterator[tuple[str, str]]:
    """For each connection of one client, give the session and the connection.

    A connection is (id, start, end), and they must be sorted by their start. The name of a
    session is the id of its first connection. So it stays the same when more of them come.
    """
    session = ""
    busy_until: datetime | None = None
    for connection, start, end in connections:
        started, ended = datetime.fromisoformat(start), datetime.fromisoformat(end)
        if busy_until is None or started - busy_until > QUIET:
            session, busy_until = connection, ended
        # Not simply the end of this one. An older connection can be open for longer.
        busy_until = max(busy_until, ended)
        yield session, connection
