"""The dashboard as a real server on 127.0.0.1, and everybody who should not see it."""

import http.client
import re
import socket
import sqlite3
import threading
from contextlib import closing
from urllib.parse import urljoin

import pytest
from live import PATIENCE, eventually, is_closed
from test_database import FIRST, START, line

from honeytrap.dashboard import HEADERS, Dashboard
from honeytrap.database import open_database, store
from honeytrap.webpage import show

PASSWORD = "hunter2"


@pytest.fixture
def path(tmp_path):
    log, path = tmp_path / "events.jsonl", tmp_path / "test.sqlite3"
    log.write_text(START + line(trap="ssh") + line("login", username="root", password=PASSWORD))
    with closing(open_database(path, create=True)) as db:
        store(db, log)
    return path


@pytest.fixture
def messages():
    return []


@pytest.fixture
def dashboard(path, messages):
    with Dashboard(path, 0, messages.append) as dashboard:
        thread = threading.Thread(target=dashboard.serve_forever, args=(0.01,))
        thread.start()
        yield dashboard
        dashboard.shutdown()
        thread.join(PATIENCE)


def connect(dashboard):
    return socket.create_connection(dashboard.server_address, PATIENCE)


def ask(dashboard, address, method="GET", **headers):
    """Send one request, exactly as it is written here."""
    with closing(http.client.HTTPConnection(*dashboard.server_address, PATIENCE)) as client:
        client.request(method, address, headers=headers)
        answer = client.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read().decode()


def raw(dashboard, request):
    with connect(dashboard) as client:
        client.sendall(request)
        return b"".join(iter(lambda: client.recv(65536), b"")).decode()


def test_the_pages(dashboard, messages):
    for place in ("", "sessions", "sessions?page=1", f"session/{FIRST}", f"session/{FIRST}?page=1"):
        status, _, page = ask(dashboard, f"/{dashboard.key}/{place}")
        assert status == 200
        assert "192.0.2.1" in page
        assert (PASSWORD in page) == ("sessions" not in place)
    assert messages == []


def test_all_links_work(dashboard, monkeypatch):
    monkeypatch.setattr("honeytrap.questions.ROWS", 1)
    seen, waiting = set(), [dashboard.url]
    while waiting:
        url = waiting.pop()
        status, _, page = ask(dashboard, "/" + url.split("/", 3)[3])
        assert status == 200, url
        seen.add(url)
        found = {urljoin(url, link) for link in re.findall('href="([^"]*)"', page)}
        waiting += found - seen - set(waiting)
    session = f"session/{FIRST}"
    places = {"", "sessions", session, f"{session}?page=1", f"{session}?page=2"}
    assert seen == {dashboard.url + place for place in places}


# --- who may see it


def test_only_this_computer_can_reach_it(dashboard):
    assert dashboard.server_address[0] == "127.0.0.1"
    assert dashboard.url == f"http://127.0.0.1:{dashboard.server_address[1]}/{dashboard.key}/"


def test_the_secret_is_long_and_new_each_time(path):
    keys = set()
    for _ in range(20):
        with Dashboard(path, 0, print) as dashboard:
            keys.add(dashboard.key)
    assert len(keys) == 20
    assert min(map(len, keys)) >= 43  # 32 random bytes


@pytest.mark.parametrize(
    "address",
    [
        "/",
        "//",
        "/sessions",
        "/wrong/",
        "/wrong/sessions",
        f"/wrong/session/{FIRST}",
        "/KEY",
        "/KEYx/",
        "/xKEY/",
        "/%4bEY/",
        "/K\xe9Y/",
        "/x/../KEY/",
        "http://127.0.0.1/KEY/",
    ],
)
def test_without_the_secret_there_is_nothing(dashboard, messages, address):
    address = address.replace("KEY", dashboard.key).replace("K\xe9Y", dashboard.key[:-1] + "\xe9")
    answer = raw(dashboard, f"GET {address} HTTP/1.1\r\n\r\n".encode("latin-1"))
    assert answer.startswith("HTTP/1.0 404")
    assert PASSWORD not in answer
    assert "192.0.2.1" not in answer
    assert dashboard.key not in answer
    assert messages == []


def test_part_of_the_secret_is_not_enough(dashboard):
    for key in (dashboard.key[:-1], dashboard.key.swapcase(), dashboard.key + "/x", ""):
        assert ask(dashboard, f"/{key}/")[0] == 404


@pytest.mark.parametrize(
    "place",
    [
        "x",
        "sessions/",
        "session/",
        "session/" + "f" * 16,  # there is no such session
        "session/" + FIRST[:-1],
        f"session/{FIRST}/",
        "session/../sessions",
        "session/%27%20OR%201=1",
        "sessions?page=0",
        "sessions?page=-1",
        "sessions?page=1e3",
        "sessions?page=" + "9" * 30,
        "sessions?page=1&page=2",
        "sessions?x=1",
        "sessions%0a",
        "../../../etc/passwd",
    ],
)
def test_everything_else_does_not_exist(dashboard, messages, place):
    status, _, page = ask(dashboard, f"/{dashboard.key}/{place}")
    assert status == 404
    assert "404 Not Found" in page
    assert "Use the address that honeytrap printed" in page
    assert messages == []


def test_a_page_after_the_last_one_is_empty(dashboard):
    assert ask(dashboard, f"/{dashboard.key}/sessions?page=999999999")[0] == 200


# --- what every answer has


@pytest.mark.parametrize(
    ("request_line", "status"),
    [
        ("GET /KEY/ HTTP/1.1", 200),
        ("GET /wrong/ HTTP/1.1", 404),
        ("POST /KEY/ HTTP/1.1", 501),
        ("DELETE /KEY/ HTTP/1.1", 501),
        ("<script>alert(1)</script> /KEY/ HTTP/1.1", 501),
        ("GET /KEY/ x HTTP/1.1", 400),
        (f"GET /{'x' * 70_000} HTTP/1.1", 414),
    ],
)
def test_the_headers_are_on_every_answer(dashboard, request_line, status):
    request = request_line.replace("KEY", dashboard.key)
    answer = raw(dashboard, f"{request}\r\n\r\n".encode())
    head, _, page = answer.partition("\r\n\r\n")
    assert head.startswith(f"HTTP/1.0 {status} ")
    for name, value in HEADERS.items():
        assert f"\r\n{name}: {value}" in head
    assert f"\r\nContent-Length: {len(page)}" in head
    # The error pages of Python would have a part of the request in them.
    assert "script" not in answer
    assert "xxx" not in answer


def test_a_version_that_does_not_exist(dashboard):
    # Before Python 3.13, there are no headers in this answer. No browser asks like this.
    answer = raw(dashboard, f"GET /{dashboard.key}/ HTTP/3.0\r\n\r\n".encode())
    assert "505 HTTP Version Not Supported" in answer
    assert PASSWORD not in answer
    assert dashboard.key not in answer


def test_the_headers_are_strict():
    assert HEADERS["Content-Security-Policy"].startswith("default-src 'none'; style-src 'sha256-")
    assert HEADERS["Referrer-Policy"] == "no-referrer"
    assert HEADERS["Cache-Control"] == "no-store"


# --- it only reads


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "get"])
def test_there_is_no_other_method_than_get(dashboard, path, method):
    before = path.read_bytes()
    answer = raw(dashboard, f"{method} /{dashboard.key}/ HTTP/1.1\r\n\r\n".encode())
    assert answer.startswith("HTTP/1.0 501 ")
    assert PASSWORD not in answer
    assert path.read_bytes() == before


def test_reading_changes_nothing(dashboard, path):
    before = path.read_bytes()
    for place in ("", "sessions", f"session/{FIRST}"):
        ask(dashboard, f"/{dashboard.key}/{place}")
    assert path.read_bytes() == before
    assert sorted(file.name for file in path.parent.iterdir()) == ["events.jsonl", "test.sqlite3"]


# --- when something is wrong


def test_new_events_are_on_the_next_page(dashboard, path):
    log = path.parent / "events.jsonl"
    with log.open("a") as file:
        file.write(line("login", username="root", password="another one"))
    assert "another one" not in ask(dashboard, f"/{dashboard.key}/")[2]
    with closing(open_database(path, create=True)) as db:
        store(db, log)
    assert "another one" in ask(dashboard, f"/{dashboard.key}/")[2]


@pytest.mark.parametrize("password", ["пароль", "💥", "\ud800", "\0"])
def test_letters_that_are_not_ascii(dashboard, path, messages, password):
    log = path.parent / "events.jsonl"
    with log.open("a") as file:
        file.write(line("login", username="root", password=password))
    with closing(open_database(path, create=True)) as db:
        store(db, log)
    for place in ("", f"session/{FIRST}"):
        status, headers, page = ask(dashboard, f"/{dashboard.key}/{place}")
        assert (status, headers["Content-Type"]) == (200, "text/html; charset=utf-8")
        assert page.isascii()
        assert show(password, 99) in unescape_numbers(page)
    assert messages == []


def unescape_numbers(page):
    return re.sub("&#([0-9]+);", lambda match: chr(int(match[1])), page)


@pytest.mark.parametrize("place", ["", "sessions", f"session/{FIRST}"])
def test_an_error_is_never_an_empty_page(dashboard, path, messages, place):
    path.write_text("no database\x1b[2J" * 100)
    status, headers, page = ask(dashboard, f"/{dashboard.key}/{place}")
    assert status == 500
    assert "Nobody was here" not in page
    assert "The reason is in the terminal" in page
    assert headers["Content-Security-Policy"] == HEADERS["Content-Security-Policy"]
    assert messages == ["cannot show a page: DatabaseError('file is not a database')"]
    path.unlink()
    assert ask(dashboard, f"/{dashboard.key}/{place}")[0] == 500
    assert not path.exists()


def test_a_locked_database(dashboard, path, messages, monkeypatch):
    real = sqlite3.connect
    # Not 5 seconds, because then this test would need them too.
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: real(*a, **k, timeout=0.1))
    with closing(real(path, isolation_level=None)) as other:
        other.execute("BEGIN EXCLUSIVE")
        assert ask(dashboard, f"/{dashboard.key}/")[0] == 500
        assert messages == ["cannot show a page: OperationalError('database is locked')"]
    assert ask(dashboard, f"/{dashboard.key}/")[0] == 200


def test_an_error_with_terminal_codes_in_it(dashboard, messages, monkeypatch):
    def broken(_):
        raise ValueError("\x1b[2J")

    monkeypatch.setattr("honeytrap.dashboard.overview", broken)
    assert ask(dashboard, f"/{dashboard.key}/")[0] == 500
    assert messages == [r"cannot show a page: ValueError('\x1b[2J')"]


def test_somebody_who_says_nothing_stops_nobody(dashboard, messages, monkeypatch):
    monkeypatch.setattr("honeytrap.dashboard._Request.timeout", 0.5)
    with connect(dashboard) as silent:
        assert ask(dashboard, f"/{dashboard.key}/")[0] == 200
        assert is_closed(silent)
    assert messages == []


def test_somebody_who_leaves_too_early(dashboard, messages, monkeypatch):
    waits = threading.Event()

    def slow(_):
        waits.wait(PATIENCE)
        raise ValueError

    monkeypatch.setattr("honeytrap.dashboard.overview", slow)
    client = connect(dashboard)
    # With this option, close() sends a reset. The server then has an error when it answers.
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
    client.sendall(f"GET /{dashboard.key}/ HTTP/1.1\r\n\r\n".encode())
    eventually(lambda: threading.active_count() > 2, "the request arrives")
    client.close()
    waits.set()
    eventually(lambda: len(messages) == 2, "both messages")
    assert messages[1].startswith("a connection failed: ")
    assert ask(dashboard, "/")[0] == 404  # it still works


def test_the_secret_is_never_written_to_the_terminal(dashboard, messages, capfd):
    ask(dashboard, f"/{dashboard.key}/")
    ask(dashboard, f"/{dashboard.key}/x")
    raw(dashboard, f"POST /{dashboard.key}/ HTTP/1.1\r\n\r\n".encode())
    raw(dashboard, f"GET /{dashboard.key}/ x\r\n\r\n".encode())
    assert messages == []
    assert capfd.readouterr() == ("", "")
