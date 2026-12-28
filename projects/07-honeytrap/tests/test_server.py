import asyncio
import errno
import gc
import json
import os
import resource
import socket
import time

import pytest
from live import Live, eventually, is_closed

from honeytrap import __version__
from honeytrap.connection import Limits
from honeytrap.eventlog import RESERVED, EventLog, LogFailed
from honeytrap.server import Honeypot, owner


@pytest.fixture
def log(tmp_path):
    return tmp_path / "events.jsonl"


# --- one client


def test_the_whole_story_of_one_client(log):
    with Live(log) as live, live.connect() as client:
        client.sendall(b"GET / HTTP/1.0\r\n\r\n")
        client.shutdown(socket.SHUT_WR)
        assert is_closed(client)
        source_port = client.getsockname()[1]
        live.wait_for("disconnect")

    started, connect, data, disconnect, stopped = live.events()
    where = {"trap": "silent", "address": "127.0.0.1", "port": live.listener.port}
    assert started["event"] == "started"
    assert started["version"] == __version__
    assert started["listeners"] == [where]
    assert started["limits"]["received_bytes"] == 16384
    assert connect.items() >= {"event": "connect", "source_port": source_port, **where}.items()
    assert data["data"] == "GET / HTTP/1.0\r\n\r\n"
    assert disconnect["reason"] == "client"
    assert disconnect["received"] == 18
    assert {event["id"] for event in (connect, data, disconnect)} == {connect["id"]}
    assert {event["source"] for event in (connect, data, disconnect)} == {"127.0.0.1"}
    assert (stopped["event"], stopped["reason"]) == ("stopped", "signal")
    assert (stopped["open"], stopped["accepted"]) == (0, 1)


def test_the_honeypot_never_answers(log):
    with Live(log, Limits(idle_seconds=0.2)) as live, live.connect() as client:
        client.sendall(b"HELP\r\n")
        assert client.recv(100) == b""


def test_every_byte_can_be_read_back_from_the_log(log):
    body = bytes(range(256)) * 2
    with Live(log) as live:
        with live.connect() as client:
            client.sendall(body)
        live.wait_for("disconnect")
    [data] = live.events("data")
    assert data["data"].encode("latin-1") == body


def test_a_client_that_sends_nothing_has_no_data_event(log):
    with Live(log) as live:
        live.connect().close()
        live.wait_for("disconnect")
    assert [event["event"] for event in live.events()][1:3] == ["connect", "disconnect"]


# --- limits


def test_too_many_bytes_end_the_connection(log):
    with Live(log, Limits(received_bytes=1000)) as live, live.connect() as client:
        client.sendall(b"x" * 5000)
        assert is_closed(client)
        [disconnect] = live.wait_for("disconnect")
    assert (disconnect["reason"], disconnect["received"]) == ("size", 1000)
    assert live.events("data")[0]["data"] == "x" * 1000


def test_a_slow_client_is_never_idle_but_its_time_ends(log):
    # Slowloris: one byte again and again, to hold a place for hours.
    with Live(log, Limits(idle_seconds=0.5, total_seconds=1)) as live, live.connect() as client:
        for _ in range(100):
            try:
                client.sendall(b"x")
            except ConnectionError:
                break
            time.sleep(0.05)
        [disconnect] = live.wait_for("disconnect")
    assert disconnect["reason"] == "time"
    assert 1 <= disconnect["seconds"] < 4
    assert set(live.events("data")[0]["data"]) == {"x"}  # what it sent is kept


def test_single_bytes_do_not_make_a_long_log(log):
    with Live(log) as live:
        with live.connect() as client:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for _ in range(300):
                client.sendall(b"x")
        live.wait_for("disconnect")
    assert [event["data"] for event in live.events("data")] == ["x" * 300]


def test_one_address_cannot_take_all_places(log):
    with Live(log, Limits(connections=4, per_address=2)) as live:
        greedy = [live.connect("127.0.0.2") for _ in range(2)]
        live.wait_for("connect", 2)
        with live.connect("127.0.0.2") as third, live.connect("127.0.0.3") as other:
            assert is_closed(third)
            other.sendall(b"still welcome")
            assert live.wait_for("connect", 3)[2]["source"] == "127.0.0.3"
        for client in greedy:
            client.close()
    [stopped] = live.events("stopped")
    assert (stopped["accepted"], stopped["refused_address"], stopped["refused_full"]) == (3, 1, 0)


def test_a_closed_connection_gives_back_one_place_and_not_all(log):
    with Live(log, Limits(per_address=2)) as live:
        first, second = live.connect(), live.connect()
        live.wait_for("connect", 2)
        first.close()
        live.wait_for("disconnect")
        with live.connect() as third:
            live.wait_for("connect", 3)
            with live.connect() as fourth:
                assert is_closed(fourth)
            third.sendall(b"still here")
        second.close()
    assert live.events("stopped")[0]["refused_address"] == 1


def test_no_more_clients_than_places_and_a_place_is_used_again(log):
    with Live(log, Limits(connections=2)) as live:
        first, second = live.connect("127.0.0.2"), live.connect("127.0.0.3")
        live.wait_for("connect", 2)
        with live.connect("127.0.0.4") as refused:
            assert is_closed(refused)
        first.close()
        live.wait_for("disconnect")
        with live.connect("127.0.0.4"):
            assert live.wait_for("connect", 3)[2]["source"] == "127.0.0.4"
        second.close()
    assert live.events("stopped")[0]["refused_full"] == 1


def test_a_client_that_comes_too_often_is_refused(log):
    with Live(log, Limits(per_minute=3)) as live:
        for number in range(1, 4):
            live.connect("127.0.0.2").close()
            live.wait_for("disconnect", number)
        # The minute can change in the middle of this test. Then 3 more are allowed.
        eventually(lambda: knock(live, "127.0.0.2") > 0, "a refused client")
        live.connect("127.0.0.3").close()
        eventually(
            lambda: any(event["source"] == "127.0.0.3" for event in live.events("connect")),
            "a client from another address",
        )


def knock(live: Live, source: str) -> int:
    live.connect(source).close()
    return live.honeypot.totals.refused_rate


def test_the_count_starts_again_in_the_next_minute(log, monkeypatch):
    now = 1000.0 * 60
    monkeypatch.setattr("honeytrap.server.time.monotonic", lambda: now)
    honeypot = Honeypot(EventLog(log, 10_000), Limits(per_minute=2, per_address=99))
    assert [honeypot._admit("192.0.2.7") for _ in range(4)] == [True, True, False, False]
    now += 59
    assert not honeypot._admit("192.0.2.7")
    now += 1
    assert honeypot._admit("192.0.2.7")
    assert honeypot.totals.refused_rate == 3


def test_a_refused_client_makes_no_line_in_the_log(log):
    # If it did, the limit would not help against somebody who wants to fill the log.
    with Live(log, Limits(per_minute=1)) as live:
        for _ in range(50):
            knock(live, "127.0.0.2")
        eventually(lambda: live.honeypot.totals.refused_rate >= 48, "refused clients")
    assert len(live.events("connect")) <= 2  # 2, if the minute changed


def test_the_addresses_of_the_past_are_forgotten(log):
    with Live(log) as live:
        for number in range(20):
            live.connect(f"127.0.0.{number + 2}").close()
        live.wait_for("disconnect", 20)
    assert len(live.honeypot._open) == 0


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("192.0.2.7", "192.0.2.7", True),
        ("192.0.2.7", "192.0.2.8", False),
        ("2001:db8::1", "2001:db8::ffff:ffff:ffff:ffff", True),  # the same /64
        ("2001:db8::1", "2001:db8:0:1::1", False),
        ("fe80::1%eth0", "fe80::2%eth0", True),
    ],
)
def test_who_counts_as_one_client(one, other, same):
    assert (owner(one) == owner(other)) is same


# --- the server survives


def test_a_flood_does_not_stop_the_other_tasks(log):
    seen = []

    async def note(connection):
        seen.append(live.honeypot.totals.accepted)

    live = Live(log, Limits(per_address=100, per_minute=1000), trap=note)
    # All of them wait in the queue of the system before the honeypot starts.
    clients = [live.connect() for _ in range(50)]
    with live:
        live.wait_for("disconnect", 50)
    for client in clients:
        client.close()
    assert seen[0] < 5, "the first client had to wait until all others were accepted"


def test_an_error_in_a_trap_ends_only_this_client(log):
    async def fragile(connection):
        if await connection.read() == b"\xff":
            b"\xff".decode()
        await connection.read()

    with Live(log, trap=fragile) as live, live.connect() as good:
        good.sendall(b"a")
        with live.connect() as bad:
            bad.sendall(b"\xff")
            assert is_closed(bad)
        [error] = live.wait_for("error")
        good.sendall(b"b")  # still open, also after the error
        assert is_closed(good)

    assert (error["type"], error["function"]) == ("UnicodeDecodeError", "fragile")
    assert isinstance(error["line"], int)
    assert [event["reason"] for event in live.events("disconnect")] == ["error", "server"]
    assert live.events("stopped")[0]["trap_errors"] == 1
    assert live.failure is None


def test_what_a_client_sent_is_kept_also_if_the_trap_has_a_bug(log):
    async def broken(connection):
        await connection.read()
        raise ValueError

    with Live(log, trap=broken) as live, live.connect() as client:
        client.sendall(b"the attack")
        assert is_closed(client)
    names = [event["event"] for event in live.events()]
    assert names == ["started", "connect", "error", "data", "disconnect", "stopped"]
    assert live.events("data")[0]["data"] == "the attack"


def test_the_total_time_also_holds_for_a_trap_that_hangs(log):
    async def hanging(connection):
        await asyncio.sleep(3600)

    with Live(log, Limits(total_seconds=0.2), trap=hanging) as live, live.connect() as client:
        assert is_closed(client)
    assert live.events("disconnect")[0]["reason"] == "time"


def test_no_free_file_descriptors_is_only_a_pause(log):
    with Live(log) as live:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        client = socket.socket()
        # Python closes files that earlier tests have forgotten, but at any time. If this happens
        # after the next lines, there is a free file descriptor again, and the test fails.
        gc.collect()
        used = os.open("/dev/null", os.O_RDONLY)
        os.close(used)
        resource.setrlimit(resource.RLIMIT_NOFILE, (used, hard))  # what is open stays open
        try:
            with pytest.raises(OSError) as error:
                os.open("/dev/null", os.O_RDONLY)
            assert error.value.errno == errno.EMFILE
            client.connect(("127.0.0.1", live.listener.port))
            eventually(lambda: live.honeypot.totals.accept_errors > 0, "accept() without a file")
            time.sleep(0.2)
            # One try each second. Without the pause, there would be thousands by now.
            assert live.honeypot.totals.accept_errors <= 2
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        live.wait_for("connect")  # the same client, a second later
        client.close()
    assert live.failure is None


# --- the log


def test_a_full_log_stops_everything_and_says_why(log):
    with Live(log, max_log=RESERVED + 2000) as live, live.connect("127.0.0.2") as waiting:
        live.wait_for("connect")
        with live.connect("127.0.0.3") as flood:
            flood.sendall(b"x" * 5000)
            flood.shutdown(socket.SHUT_WR)
            live.wait_for_end()
        assert is_closed(waiting)
        with pytest.raises(ConnectionRefusedError):
            live.connect()

    assert isinstance(live.failure, LogFailed)
    last = live.events()[-1]
    assert (last["event"], last["reason"]) == ("stopped", "the log is full")
    assert log.stat().st_size <= RESERVED + 2000


def test_a_deleted_log_stops_the_honeypot(log):
    with Live(log) as live, live.connect() as client:
        live.wait_for("connect")
        log.unlink()
        client.sendall(b"nobody sees this")
        client.shutdown(socket.SHUT_WR)
        live.wait_for_end()
    assert str(live.failure) == "somebody deleted the log"


def test_a_log_that_is_full_at_the_start_stops_it_at_once(log):
    log.write_text("x" * 5000 + "\n")
    with Live(log, max_log=5000) as live:
        live.wait_for_end()
    assert isinstance(live.failure, LogFailed)
    assert log.stat().st_size == 5001


def test_a_stop_keeps_what_open_clients_have_sent(log):
    with Live(log) as live, live.connect() as client:
        client.sendall(b"not finished")
        eventually(lambda: live.honeypot._open.total() == 1, "an open client")
        time.sleep(0.2)  # there is no event when bytes arrive
        live.stop()
        assert is_closed(client)
    assert [event["event"] for event in live.events()[-3:]] == ["data", "disconnect", "stopped"]
    assert live.events("data")[0]["data"] == "not finished"
    assert live.events("disconnect")[0]["reason"] == "stopped"


def test_it_says_again_and_again_that_it_is_alive(log):
    with Live(log, status_seconds=0.05) as live, live.connect():
        live.wait_for("connect")
        seen = len(live.events("status"))
        status = live.wait_for("status", seen + 2)[-1]
    del status["time"]
    assert status == {
        "event": "status",
        "open": 1,
        "accepted": 1,
        "refused_full": 0,
        "refused_address": 0,
        "refused_rate": 0,
        "accept_errors": 0,
        "trap_errors": 0,
    }


def test_ipv6(log):
    try:
        live = Live(log, host="::1")
    except OSError:
        pytest.skip("this computer has no IPv6")
    with live:
        with live.connect("::1") as client:
            client.sendall(b"six")
        live.wait_for("disconnect")
    assert live.events("connect")[0]["source"] == "::1"
    assert json.loads(log.read_text().splitlines()[0])["listeners"][0]["address"] == "::1"
