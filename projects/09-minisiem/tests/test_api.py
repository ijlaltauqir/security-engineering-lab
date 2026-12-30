import asyncio
import contextlib
import json
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from types import SimpleNamespace

import pytest
from serving import NDJSON, event, head, post, serving, stored, talk, until

from minisiem import api, keys
from minisiem.api import MOST_BYTES, MOST_EVENTS, Bucket, Complaints
from minisiem.storage import open_database


@pytest.fixture
def path(tmp_path):
    return tmp_path / "siem.sqlite3"


@pytest.fixture
def run(path):
    with serving(path) as run:
        yield run


# --- the normal way


def test_events_are_stored(run):
    body = event(message="one") + b"\n" + event(message="two").rstrip()
    status, answer, _ = post(run, body)
    assert (status, answer) == (200, {"stored": 2})
    first, second = stored(run)
    assert (first["message"], second["message"]) == ("one", "two")
    assert first["minisiem.source"] == "api:web01"
    assert first["minisiem.sender"] == "127.0.0.1"
    [key] = keys.list_keys(run.db)
    assert key.stored == 2
    assert key.last_event >= first["event.ingested"]
    assert run.said == []


def test_many_requests_on_one_connection(run):
    with closing(HTTPConnection(*run.at, timeout=20)) as connection:
        for number in range(3):
            headers = {"Authorization": f"bearer {run.key}", "Content-Type": f"{NDJSON}; x=y"}
            connection.request("POST", "/v1/events", event(message=str(number)), headers)
            assert connection.getresponse().read() == b'{"stored":1}'
    assert [each["message"] for each in stored(run)] == ["0", "1", "2"]


def test_many_senders_at_the_same_time(run):
    names = [f"program{number}" for number in range(8)]
    by_name = {name: keys.create_key(run.db, name, run.ingest._clock()) for name in names}

    def send(name):
        for number in range(10):
            assert post(run, event(message=f"{name} {number}") * 5, by_name[name])[0] == 200

    with ThreadPoolExecutor(len(names)) as pool:
        list(pool.map(send, names))
    assert len(stored(run)) == 8 * 10 * 5
    counted = {key.name: key.stored for key in keys.list_keys(run.db)}
    assert counted == {"web01": 0, **dict.fromkeys(names, 50)}


# --- who may send


@pytest.mark.parametrize(
    "authorization",
    [
        "",
        "Bearer",
        "Bearer ",
        "Bearer {other}",
        "Basic {key}",
        "{key}",
        "Bearer  {key}",
        "Bearer {key} {key}",
        "Bearer {key},",
        'Bearer "{key}"',
    ],
)
def test_without_a_valid_key(run, authorization):
    other = "minisiem_" + "0" * 64
    value = authorization.format(key=run.key, other=other)
    status, answer, headers = post(run, Authorization=value)
    assert (status, answer) == (401, {"stored": 0, "error": "a valid key is necessary"})
    assert headers["WWW-Authenticate"] == "Bearer"
    assert stored(run) == []
    assert run.said == ["[no key] refused (401): a valid key is necessary (from 127.0.0.1)"]


def test_the_key_is_only_taken_from_the_header(run):
    # FastAPI once made a parameter "key" out of my check.
    for query in (f"?key={run.key}", "?key=x", f"?access_token={run.key}"):
        assert post(run, path="/v1/events" + query, without=["Authorization"])[0] == 401
    cookie = f"Authorization={run.key}"
    assert post(run, without=["Authorization"], Cookie=cookie)[0] == 401
    assert stored(run) == []


def test_two_keys_in_one_request(run):
    line = f"Authorization: Bearer {run.key}"
    answer = talk(run, head(run, line, f"Content-Length: {len(event())}") + event())
    assert answer.startswith(b"HTTP/1.1 401")
    assert stored(run) == []


def test_all_other_mistakes_need_a_key_first(run):
    # Who has no key learns nothing about the rest, and does not make us read his body.
    wrong = {"key": "minisiem_" + "0" * 64}
    assert post(run, b"x" * 100, Content_Type="text/plain", **wrong)[0] == 401
    answer = talk(run, head(run, "Content-Length: 999999999999", **wrong))
    assert answer.startswith(b"HTTP/1.1 401")


def test_a_revoked_key(run):
    assert post(run)[0] == 200
    keys.revoke_key(run.db, "web01")
    status, answer, _ = post(run)
    # The same words as for a key that has never been there.
    assert (status, answer["error"]) == (401, "a valid key is necessary")
    assert len(stored(run)) == 1


def test_a_key_that_is_revoked_while_the_request_comes_in(run, monkeypatch):
    # The first check was fine. Then the operator hears that the key is stolen.
    normal = run.ingest._parse

    def slow(*args):
        keys.revoke_key(run.db, "web01")
        return normal(*args)

    monkeypatch.setattr(run.ingest, "_parse", slow)
    assert post(run)[0] == 401
    assert stored(run) == []


def test_the_sender_cannot_choose_his_address(run):
    # uvicorn believes this header from 127.0.0.1, if nobody forbids it.
    names = {"X_Forwarded_For": "203.0.113.9", "Forwarded": "for=203.0.113.9"}
    assert post(run, **names)[0] == 200
    assert stored(run)[0]["minisiem.sender"] == "127.0.0.1"


def test_a_sender_without_an_address(run):
    # He was gone before uvicorn asked Linux for his address. His events would have no sender.
    request = SimpleNamespace(client=None)
    with pytest.raises(api.Refused, match="the connection broke") as refused:
        asyncio.run(run.ingest.take(request))
    assert refused.value.status == 400


@pytest.mark.parametrize("name", ["minisiem.source", "minisiem.sender", "event.ingested"])
def test_the_sender_cannot_write_our_fields(run, name):
    status, answer, _ = post(run, event(**{name: "192.0.2.1"}))
    assert status == 422
    assert answer["lines"] == [{"line": 1, "error": f"{name}: only minisiem writes this field"}]


# --- what may be sent


def test_one_bad_line_stores_nothing(run):
    body = event(message="good") + b"{}\n" + b"\n" + b"\x1b[2J\n" + event(**{"user.nam": "x"})
    status, answer, _ = post(run, body)
    assert status == 422
    assert answer == {
        "stored": 0,
        "error": "lines that are no events: 3",
        "lines": [
            {"line": 2, "error": "@timestamp is missing"},
            {"line": 4, "error": "not valid JSON"},
            {"line": 5, "error": "unknown field 'user.nam'"},
        ],
    }
    assert stored(run) == []
    assert keys.list_keys(run.db)[0].stored == 0
    assert run.said == [
        "[web01] refused (422): lines that are no events: 3 (line 2: @timestamp is missing)"
    ]


def test_only_the_first_bad_lines_are_in_the_answer(run):
    _, answer, _ = post(run, b"x\n" * 500)
    assert answer["error"] == "lines that are no events: 500"
    assert len(answer["lines"]) == 10


@pytest.mark.parametrize("body", [b"", b"\n", b" \r\n\n"])
def test_a_body_without_an_event(run, body):
    status, answer, _ = post(run, body)
    assert (status, answer) == (422, {"stored": 0, "error": "there is no event"})


@pytest.mark.parametrize(
    "body",
    [
        b"[" + event().strip() + b"]",
        b"[" * 100_000,
        b'{"@timestamp": ' + b"9" * 10_000 + b"}",
        event().replace(b"{", b'{"user.name": "a", "user.name": "b", '),
        b"@timestamp=2026-12-30T08:14:01Z&user.name=root",
        event().decode().encode("utf-16"),
    ],
)
def test_a_body_that_is_no_event(run, body):
    assert post(run, body)[0] == 422
    assert stored(run) == []


def test_a_text_is_never_a_reason_to_refuse(run):
    # The attacker writes the name of the user. If a text could be an error, he would be invisible.
    texts = ["'; DROP TABLE events --", "\x00\x1b[2J", "a\nb", "\ud800", "x" * 100_000]
    body = b"".join(event(**{"user.name": text}) for text in texts) + event().replace(
        b"}", b', "user.name": "\xff"}'
    )
    assert post(run, body)[:2] == (200, {"stored": 6})


@pytest.mark.parametrize(
    ("headers", "status", "error"),
    [
        ({"Content_Type": "application/json"}, 415, "Content-Type must be application/x-ndjson"),
        ({"Content_Type": "text/plain"}, 415, "Content-Type must be"),
        ({"Content_Type": "x-application/x-ndjson"}, 415, "Content-Type must be"),
        ({"Content_Encoding": "gzip"}, 415, "Content-Encoding is not supported"),
        ({"Transfer_Encoding": "chunked"}, 411, "Content-Length is necessary"),
    ],
)
def test_headers_that_are_refused(run, headers, status, error):
    body = b"" if "Transfer_Encoding" not in headers else b"0\r\n\r\n"
    found, answer, _ = post(run, body, **headers)
    assert found == status
    assert answer["stored"] == 0 and answer["error"].startswith(error)


def test_without_a_type(run):
    assert post(run, without=["Content-Type"])[0] == 415


def test_without_a_length(run):
    assert talk(run, head(run)).startswith(b"HTTP/1.1 411")


# --- how much may be sent


def test_the_largest_body(run):
    body = event(message="x")
    body += b" " * (MOST_BYTES - len(body))
    assert post(run, body)[0] == 200
    status, answer, _ = post(run, body + b" ")
    assert (status, answer) == (413, {"stored": 0, "error": "more than 1,048,576 bytes"})


def test_a_large_body_is_refused_before_it_is_read(run):
    # Only the head is sent. If the server waited for the body, there would be no answer.
    with closing(HTTPConnection(*run.at, timeout=5)) as connection:
        connection.putrequest("POST", "/v1/events")
        connection.putheader("Authorization", f"Bearer {run.key}")
        connection.putheader("Content-Type", NDJSON)
        connection.putheader("Content-Length", "9" * 19)
        connection.endheaders()
        assert connection.getresponse().status == 413


def test_the_most_events(run):
    assert post(run, event() * MOST_EVENTS)[:2] == (200, {"stored": MOST_EVENTS})
    assert post(run, event() * MOST_EVENTS + b"\n\n")[0] == 200
    status, answer, _ = post(run, event() * (MOST_EVENTS + 1))
    assert (status, answer) == (413, {"stored": 0, "error": "more than 1,000 lines"})
    assert len(stored(run)) == 2 * MOST_EVENTS


@pytest.mark.parametrize(
    "lines",
    [
        # Two programs that take different ones would see two different requests.
        ["Content-Length: 41", "Content-Length: 5"],
        ["Content-Length: 41", "Transfer-Encoding: chunked"],
        ["Content-Length: -1"],
        ["Content-Length: +41"],
        ["Content-Length: 4_1"],
        ["Content-Length : 41"],
        ["Transfer-Encoding: gzip, chunked"],
    ],
)
def test_request_smuggling(run, lines):
    inner = head(run, f"Content-Length: {len(event())}") + event(message="hidden")
    answer = talk(run, head(run, *lines) + event() + inner)
    assert answer.startswith((b"HTTP/1.1 400", b"HTTP/1.1 411", b"HTTP/1.1 501"))
    assert b" 200 " not in answer
    assert stored(run) == []


def test_a_small_length_with_a_large_body(run):
    # With both headers, h11 believes "chunked". So the length would be a lie, and the limit for
    # the size would be useless.
    body = event() + b" " * (2 * MOST_BYTES)
    chunks = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    with socket.create_connection(run.at, timeout=10) as client:
        client.sendall(head(run, "Content-Length: 5", "Transfer-Encoding: chunked"))
        with contextlib.suppress(OSError):  # the server may hang up in the middle
            client.sendall(chunks)
        assert client.recv(65536).startswith(b"HTTP/1.1 411")
    assert stored(run) == []


def test_a_connection_that_breaks_in_the_middle(run, caplog):
    answer = talk(run, head(run, "Content-Length: 1000") + event())
    assert b" 200 " not in answer
    until(lambda: run.said)
    assert run.said == ["[web01] refused (400): the connection broke"]
    assert stored(run) == []
    assert not [each for each in caplog.records if each.levelno >= logging.ERROR]
    assert post(run)[0] == 200


# --- how often


def test_too_many_requests(path):
    with serving(path, per_minute=3) as run:
        other = keys.create_key(run.db, "web02", run.ingest._clock())
        assert [post(run)[0] for _ in range(3)] == [200, 200, 200]
        status, answer, headers = post(run)
        assert status == 429
        assert answer == {"stored": 0, "error": "more than 3 requests in a minute"}
        assert 15 <= int(headers["Retry-After"]) <= 20
        assert len(stored(run)) == 3
        # One loud program does not stop the others.
        assert post(run, key=other)[0] == 200


def test_bad_requests_count_too(path):
    # Or the parser could be kept busy for nothing.
    with serving(path, per_minute=2) as run:
        assert post(run, b"x")[0] == 422
        assert post(run, Content_Type="x")[0] == 415
        assert post(run)[0] == 429


def test_a_wrong_key_does_not_use_up_the_limit_of_others(path):
    with serving(path, per_minute=1) as run:
        for _ in range(5):
            assert post(run, key="minisiem_" + "0" * 64)[0] == 401
        assert post(run)[0] == 200


def test_the_bucket():
    bucket = Bucket(60, now=100)
    assert [bucket.take(100) for _ in range(61)] == [0] * 60 + [1]
    # A refused request takes nothing.
    assert bucket.take(100.75) == 0.25
    assert bucket.take(101) == 0
    assert bucket.take(101) == 1
    assert [bucket.take(103) for _ in range(3)] == [0, 0, 1]
    # However long it waits, there are never more tokens than at the beginning.
    assert [bucket.take(9999) for _ in range(61)] == [0] * 60 + [1]


def test_a_slow_bucket():
    bucket = Bucket(1, now=0)
    assert bucket.take(0) == 0
    assert bucket.take(15) == 45
    assert bucket.take(59) == pytest.approx(1)
    assert bucket.take(60.001) == 0


# --- when the database cannot


def test_a_full_database(path):
    with serving(path, max_bytes=200_000) as run:
        body = event(message="x" * 30_000)
        codes = [post(run, body)[0] for _ in range(12)]
        assert codes[0] == 200 and codes[-1] == 503
        status, answer, headers = post(run, body)
        assert (status, answer) == (
            503,
            {"stored": 0, "error": "the database cannot take events now"},
        )
        assert headers["Retry-After"] == "30"
        # The operator hears the reason, and the sender does not.
        assert run.said == [
            "[database] refused (503): the database cannot take events now "
            "(database or disk is full)"
        ]
        # The answers are true.
        assert len(stored(run)) == codes.count(200)
        assert keys.list_keys(run.db)[0].stored == codes.count(200)


def test_a_database_that_is_locked(path, monkeypatch):
    monkeypatch.setattr(api, "WAIT_SECONDS", 1)
    with serving(path) as run:
        run.db.execute("BEGIN IMMEDIATE")
        with ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(lambda _: post(run)[0], range(4)))
        # All get an answer soon, also the ones who wait behind the others.
        assert answers == [503] * 4
        # While somebody writes, wrong keys are still found out.
        assert post(run, key="minisiem_" + "0" * 64)[0] == 401
        run.db.execute("ROLLBACK")
        assert run.said[0].startswith("[database] refused (503)")
        assert post(run)[0] == 200
        assert len(stored(run)) == 1


def test_a_lock_that_is_short(run):
    run.db.execute("BEGIN IMMEDIATE")
    timer = threading.Timer(0.5, run.db.execute, ["ROLLBACK"])
    timer.start()
    assert post(run)[0] == 200
    timer.join()


def test_a_bug_stores_nothing(run, monkeypatch):
    def broken(db, event):
        real(db, event)
        raise RuntimeError("a bug")

    real = api.insert
    monkeypatch.setattr(api, "insert", broken)
    with closing(HTTPConnection(*run.at, timeout=20)) as connection:
        headers = {"Authorization": f"Bearer {run.key}", "Content-Type": NDJSON}
        connection.request("POST", "/v1/events", event(), headers)
        answer = connection.getresponse()
        assert (answer.status, answer.read()) == (500, b"Internal Server Error")
    monkeypatch.undo()
    assert stored(run) == []
    assert keys.list_keys(run.db)[0].stored == 0
    assert post(run)[0] == 200


def test_the_answer_comes_after_the_commit(run):
    # Another connection sees only what is committed. So does somebody after a crash.
    for number in range(20):
        assert post(run)[0] == 200
        with closing(open_database(run.path)) as fresh:
            assert fresh.execute("SELECT count(*) FROM events").fetchone()[0] == number + 1


# --- the rest


@pytest.mark.parametrize("page", ["/docs", "/redoc", "/openapi.json", "/", "/v1/events/"])
def test_there_is_nothing_else(run, page):
    status, answer, headers = post(run, path=page, method="GET", body=b"")
    assert (status, answer) == (404, {"detail": "Not Found"})
    assert "Location" not in headers
    assert "Server" not in headers


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
def test_other_methods(run, method):
    assert post(run, method=method)[0] == 405


def test_complaints(monkeypatch):
    said = []
    complaints = Complaints(said.append)
    now = 0.0
    monkeypatch.setattr(api.time, "monotonic", lambda: now)
    for _ in range(1000):
        complaints.note("web01", "bad")
    complaints.note("web02", "bad")
    assert said == ["[web01] bad", "[web02] bad"]
    now = 60.0
    complaints.note("web01", "worse")
    complaints.note("web02", "bad")
    assert said[2:] == ["[web01] worse (and 999 times before)", "[web02] bad"]
    now = 120.0
    complaints.note("web01", "bad")
    assert said[4:] == ["[web01] bad"]


def test_a_flood_of_bad_requests_is_one_message(run):
    for _ in range(50):
        post(run, b"x")
    assert len(run.said) == 1


def test_the_answer_is_ascii(run):
    _, answer, _ = post(run, event(**{"\x1b[2J\u202e": "x"}))
    assert json.dumps(answer).isascii()
    assert "\x1b" not in answer["lines"][0]["error"]
    assert "\x1b" not in run.said[0] and run.said[0].isascii()
