from datetime import UTC, datetime, timedelta

from honeytrap.sessions import group

NOON = datetime(2026, 12, 29, 12, tzinfo=UTC)


def grouped(*connections):
    """Each connection is (id, start, end), and the times are minutes after noon."""
    rows = [
        (name, *((NOON + timedelta(minutes=minutes)).isoformat() for minutes in times))
        for name, *times in connections
    ]
    return dict((connection, session) for session, connection in group(rows))


def test_nobody():
    assert grouped() == {}


def test_one_connection_is_a_session():
    assert grouped(("a", 0, 1)) == {"a": "a"}


def test_after_half_an_hour_there_is_a_new_session():
    assert grouped(("a", 0, 1), ("b", 31, 32), ("c", 62.01, 63)) == {"a": "a", "b": "a", "c": "c"}


def test_a_session_can_be_long_if_there_is_no_break():
    connections = [(str(n), n * 29, n * 29 + 1) for n in range(100)]
    assert set(grouped(*connections).values()) == {"0"}


def test_the_break_begins_at_the_end_of_a_connection():
    assert grouped(("a", 0, 100), ("b", 125, 126)) == {"a": "a", "b": "a"}


def test_a_short_connection_does_not_hide_a_long_one():
    # b ends long before a. The client was busy until 100, and not until 6.
    assert grouped(("a", 0, 100), ("b", 5, 6), ("c", 125, 126)) == {"a": "a", "b": "a", "c": "a"}


def test_the_long_connection_of_an_old_session_does_not_count():
    result = grouped(("a", 0, 100), ("b", 200, 201), ("c", 240, 241))
    assert result == {"a": "a", "b": "b", "c": "c"}


def test_connections_at_the_same_time():
    assert grouped(("a", 0, 0), ("b", 0, 0)) == {"a": "a", "b": "a"}
