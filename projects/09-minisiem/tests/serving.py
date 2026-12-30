"""Start the real server on a free port, and talk to it."""

import json
import socket
import threading
import time
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from http.client import HTTPConnection
from types import SimpleNamespace

from minisiem import keys
from minisiem.api import Complaints, Ingest, create_app
from minisiem.server import listen, make_server
from minisiem.storage import open_database

NDJSON = "application/x-ndjson"
BIG = 1_000_000_000


def event(**fields):
    return json.dumps({"@timestamp": "2026-12-30T08:14:01Z", **fields}).encode() + b"\n"


@contextmanager
def serving(path, max_bytes=BIG, per_minute=100_000, tls=None, address=("127.0.0.1", 0)):
    """Run the server in a thread. Everything that the operator would read is in "said"."""
    said = []
    with (
        closing(open_database(path, create=True)) as writer,
        closing(open_database(path)) as reader,
        closing(open_database(path)) as db,
        listen(*address) as sock,
    ):
        key = keys.create_key(db, "web01", datetime.now(UTC))
        complaints = Complaints(said.append)
        ingest = Ingest(reader, writer, max_bytes, per_minute, lambda: datetime.now(UTC))
        server = make_server(create_app(ingest, complaints), complaints, tls)
        at = sock.getsockname()[:2]
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]})
        thread.start()
        try:
            yield SimpleNamespace(
                at=at, key=key, db=db, said=said, server=server, ingest=ingest, path=path
            )
        finally:
            server.should_exit = True
            thread.join(30)
            assert not thread.is_alive()


def post(run, body=None, key=None, path="/v1/events", method="POST", without=(), **headers):
    """Send one request. Return the status, the answer and the headers of the answer."""
    everything = {
        "Authorization": f"Bearer {key or run.key}",
        "Content-Type": NDJSON,
        **{name.replace("_", "-"): value for name, value in headers.items()},
    }
    for name in without:
        del everything[name]
    with closing(HTTPConnection(*run.at, timeout=20)) as connection:
        connection.request(method, path, event() if body is None else body, everything)
        answer = connection.getresponse()
        return answer.status, json.loads(answer.read()), answer.headers


def head(run, *lines, key=None):
    """The first part of a request, as bytes, for tests that send a strange one."""
    normal = [
        "POST /v1/events HTTP/1.1",
        "Host: x",
        f"Authorization: Bearer {key or run.key}",
        f"Content-Type: {NDJSON}",
    ]
    return "\r\n".join([*normal, *lines, "", ""]).encode()


def talk(run, data, timeout=20):
    """Send these bytes, and return everything that comes back until the server hangs up."""
    with socket.create_connection(run.at, timeout) as client:
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        return read_all(client)


def read_all(client):
    result = b""
    try:
        while data := client.recv(65536):
            result += data
    except ConnectionResetError:
        pass
    return result


def stored(run):
    rows = run.db.execute("SELECT fields FROM events ORDER BY id")
    return [json.loads(row[0]) for row in rows]


def until(condition, seconds=10):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "this did not happen in time"
        time.sleep(0.01)
