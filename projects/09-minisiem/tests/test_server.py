import socket
import ssl
import subprocess
import threading
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection

import pytest
from serving import NDJSON, event, head, post, read_all, serving, stored, talk, until

from minisiem import server
from minisiem.server import load_certificate


@pytest.fixture
def path(tmp_path):
    return tmp_path / "siem.sqlite3"


def seconds_until_closed(client):
    begin = time.monotonic()
    read_all(client)
    return time.monotonic() - begin


# --- slow clients


def drip(client, data, stop):
    """Send one byte after the other. So the connection is never idle."""
    try:
        for byte in data * 1000:
            if stop.wait(0.05):
                return
            client.sendall(bytes([byte]))
    except OSError:
        pass  # this is what we want


@pytest.mark.parametrize("beginning", ["nothing", "half a head", "a head without its body"])
def test_a_slow_client_is_thrown_out(path, monkeypatch, beginning):
    monkeypatch.setattr(server, "REQUEST_SECONDS", 1)
    with serving(path) as run, socket.create_connection(run.at, timeout=10) as client:
        data = {
            "nothing": b"",
            "half a head": b"POST /v1/events HTTP/1.1\r\nX: ",
            "a head without its body": head(run, "Content-Length: 100000"),
        }[beginning]
        stop = threading.Event()
        client.sendall(data)
        thread = threading.Thread(target=drip, args=(client, b"x" if data else b"", stop))
        thread.start()
        assert 0.7 < seconds_until_closed(client) < 3
        stop.set()
        thread.join()
        assert stored(run) == []
        assert post(run)[0] == 200


def test_an_endless_body_after_the_answer(path, monkeypatch):
    # uvicorn reads and throws away what comes after its answer, for ever.
    monkeypatch.setattr(server, "REQUEST_SECONDS", 1)
    with serving(path) as run, socket.create_connection(run.at, timeout=10) as client:
        client.sendall(head(run, "Content-Length: 99999999999"))
        assert b" 413 " in client.recv(65536)
        begin = time.monotonic()
        with pytest.raises(OSError):
            while time.monotonic() - begin < 5:
                client.sendall(b"x" * 65536)
        assert time.monotonic() - begin < 3


def test_each_request_has_its_own_time(path, monkeypatch):
    monkeypatch.setattr(server, "REQUEST_SECONDS", 1)
    with serving(path) as run, closing(HTTPConnection(*run.at, timeout=10)) as connection:
        for _ in range(4):
            time.sleep(0.4)
            headers = {"Authorization": f"Bearer {run.key}", "Content-Type": NDJSON}
            connection.request("POST", "/v1/events", event(), headers)
            assert connection.getresponse().read() == b'{"stored":1}'


def test_an_idle_connection_is_closed(path, monkeypatch):
    monkeypatch.setattr(server, "IDLE_SECONDS", 1)
    with serving(path) as run, socket.create_connection(run.at, timeout=10) as client:
        client.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b" 404 " in client.recv(65536)
        assert 0.7 < seconds_until_closed(client) < 3


def has_ipv6():
    try:
        server.listen("::1", 0).close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not has_ipv6(), reason="this computer has no IPv6")
def test_ipv6(path):
    with serving(path, address=("::1", 0)) as run:
        assert post(run)[0] == 200
        assert stored(run)[0]["minisiem.sender"] == "::1"


def test_a_head_without_an_end(path):
    # The timer alone would allow a head of many gigabytes in the memory.
    with serving(path) as run, socket.create_connection(run.at, timeout=10) as client:
        client.sendall(b"POST /v1/events HTTP/1.1\r\nX: " + b"x" * 20_000)
        assert read_all(client).startswith(b"HTTP/1.1 400")
        assert post(run)[0] == 200


# --- many clients


def test_one_sender_cannot_take_all_places(path, monkeypatch):
    monkeypatch.setattr(server, "MOST_FROM_ONE_SENDER", 3)
    with serving(path) as run:
        mine = [socket.create_connection(run.at, timeout=10) for _ in range(3)]
        until(lambda: len(run.server.server_state.connections) == 3)
        with socket.create_connection(run.at, timeout=10) as one_more:
            assert seconds_until_closed(one_more) < 1
        assert run.said == ["[connections] too many, so one from 127.0.0.1 is closed"]
        # On Linux, all of 127.0.0.0/8 is this computer. So this is another sender.
        other = socket.create_connection(run.at, timeout=10, source_address=("127.0.0.2", 0))
        with other:
            other.sendall(head(run, f"Content-Length: {len(event())}") + event())
            assert b" 200 " in other.recv(65536)
        assert stored(run)[0]["minisiem.sender"] == "127.0.0.2"
        # The old ones still work, and a place is free again after one has gone.
        mine[0].sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b" 404 " in mine[0].recv(65536)
        for each in mine:
            each.close()
        until(lambda: not run.server.server_state.connections)
        assert post(run)[0] == 200


def test_all_places_are_taken(path, monkeypatch):
    monkeypatch.setattr(server, "MOST_CONNECTIONS", 4)
    with serving(path) as run:
        others = [
            socket.create_connection(run.at, timeout=10, source_address=(f"127.0.0.{n}", 0))
            for n in range(2, 6)
        ]
        until(lambda: len(run.server.server_state.connections) == 4)
        with socket.create_connection(run.at, timeout=10) as one_more:
            assert seconds_until_closed(one_more) < 1
        others.pop().close()
        until(lambda: len(run.server.server_state.connections) == 3)
        assert post(run)[0] == 200
        for each in others:
            each.close()


def test_answers_are_not_delayed(path):
    # Without this setting, an answer needs 44 ms and not 1. The number would depend on the
    # computer, so the test looks at the setting of a connection.
    with serving(path) as run, socket.create_connection(run.at, timeout=10):
        until(lambda: run.server.server_state.connections)
        [connection] = run.server.server_state.connections
        sock = connection.transport.get_extra_info("socket")
        assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 1


# --- the end


def test_a_request_is_finished_before_the_end(path):
    with serving(path) as run:
        client = socket.create_connection(run.at, timeout=10)
        body = event(message="last one")
        client.sendall(head(run, f"Content-Length: {len(body)}") + body[:10])
        until(lambda: run.server.server_state.tasks)
        run.server.should_exit = True
        time.sleep(0.5)
        client.sendall(body[10:])
        answer = read_all(client)
        assert b" 200 " in answer
        assert [each["message"] for each in stored(run)] == ["last one"]
        client.close()


# --- TLS


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    """A certificate for 127.0.0.1 that is only good for these tests."""
    folder = tmp_path_factory.mktemp("tls")
    files = folder / "cert.pem", folder / "key.pem"
    command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    names = ["-subj", "/CN=test", "-addext", "subjectAltName=IP:127.0.0.1"]
    output = ["-nodes", "-days", "2", "-out", str(files[0]), "-keyout", str(files[1])]
    subprocess.run([*command, *names, *output], check=True, capture_output=True)  # noqa: S603
    return files


def test_tls(path, certificate):
    with serving(path, tls=load_certificate(*certificate)) as run:
        trust = ssl.create_default_context(cafile=certificate[0])
        with closing(HTTPSConnection(*run.at, timeout=10, context=trust)) as connection:
            headers = {"Authorization": f"Bearer {run.key}", "Content-Type": NDJSON}
            connection.request("POST", "/v1/events", event(), headers)
            assert connection.sock.version() == "TLSv1.3"
            assert connection.getresponse().status == 200
        assert stored(run)[0]["minisiem.sender"] == "127.0.0.1"

        # Without TLS, there is no answer at all, and with an old version neither.
        assert b"HTTP" not in talk(run, head(run, f"Content-Length: {len(event())}") + event())
        trust.maximum_version = ssl.TLSVersion.TLSv1_2
        with pytest.raises((ssl.SSLError, ConnectionResetError)):
            HTTPSConnection(*run.at, timeout=10, context=trust).connect()
        assert len(stored(run)) == 1


def test_a_slow_client_with_tls(path, certificate, monkeypatch):
    monkeypatch.setattr(server, "REQUEST_SECONDS", 1)
    trust = ssl.create_default_context(cafile=certificate[0])
    with (
        serving(path, tls=load_certificate(*certificate)) as run,
        socket.create_connection(run.at, timeout=10) as plain,
        trust.wrap_socket(plain, server_hostname="127.0.0.1") as client,
    ):
        begin = time.monotonic()
        with pytest.raises((ssl.SSLError, OSError)):  # it is cut off, without a goodbye
            assert client.recv(1) == b""
            raise OSError
        assert 0.7 < time.monotonic() - begin < 3


def test_a_certificate_that_cannot_be_used(certificate, tmp_path):
    cert, key = certificate
    for files in [(cert, tmp_path / "missing"), (key, key), (cert, cert)]:
        with pytest.raises(OSError):
            load_certificate(*files)
