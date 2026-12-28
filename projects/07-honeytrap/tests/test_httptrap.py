import base64
import random
import re
import socket
import time

import pytest
from live import Live, eventually, is_closed

from honeytrap.connection import Limits
from honeytrap.decoys import BAD_REQUEST, LOGIN_FAILED, NOT_FOUND, answer_for, classify
from honeytrap.httptrap import SHOWN, bait_for, find_login, http, parse


@pytest.fixture
def log(tmp_path):
    return tmp_path / "events.jsonl"


@pytest.fixture
def live(log):
    with Live(log, trap=http) as running:
        yield running


def read_all(client: socket.socket) -> bytes:
    answer = b""
    while part := client.recv(4096):
        answer += part
    return answer


def ask(live: Live, request: bytes, source: str = "127.0.0.1") -> tuple[int, bytes]:
    """Send a request, and return the status and the body of the answer."""
    with live.connect(source) as client:
        client.sendall(request)
        head, _, body = read_all(client).partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), body


def form(body: bytes, target: bytes = b"/login") -> bytes:
    return b"POST %b HTTP/1.1\r\nContent-Length: %d\r\n\r\n%b" % (target, len(body), body)


# --- the whole way: request, answer, log


def test_the_whole_story_of_one_request(live):
    request = b"GET /.env?x=1 HTTP/1.1\r\nHost: 192.0.2.1\r\nUser-Agent: scanner/1.0\r\n\r\n"
    status, body = ask(live, request)
    live.wait_for("disconnect")

    _, connect, event, data, disconnect = live.events()
    assert (status, connect["trap"]) == (200, "http")
    for name in ("time", "id", "source"):
        del event[name]
    assert event == {
        "event": "request",
        "status": 200,
        "kind": "env",
        "method": "GET",
        "target": "/.env?x=1",
        "agent": "scanner/1.0",
        "username": None,
        "password": None,
        "bait": bait_for("127.0.0.1"),
    }
    assert data["data"].encode("latin-1") == request
    assert (disconnect["reason"], disconnect["received"]) == ("client", len(request))
    assert f"DB_PASSWORD={event['bait']}\n".encode() in body


def test_a_login_always_fails_and_is_recorded(live):
    status, body = ask(live, form(b"username=admin&password=p%40ss+word"))
    assert (status, body) == (403, LOGIN_FAILED.body.encode())
    [event] = live.wait_for("request")
    assert (event["kind"], event["status"]) == ("login", 403)
    assert (event["username"], event["password"]) == ("admin", "p@ss word")


def test_a_password_is_recorded_also_if_the_page_does_not_exist(live):
    assert ask(live, form(b"user=root&pwd=toor", b"/x"))[0] == 404
    assert live.wait_for("request")[0]["password"] == "toor"


def test_head_has_no_body(live):
    status, body = ask(live, b"HEAD /.env HTTP/1.1\r\n\r\n")
    assert (status, body) == (200, b"")
    assert live.wait_for("request")[0]["bait"] is None  # it was not sent


MARKER = "zq9marker"


@pytest.mark.parametrize(
    "request_text",
    [
        f"GET /{MARKER} HTTP/1.1\r\n\r\n",
        f"GET /login?next={MARKER} HTTP/1.1\r\n\r\n",
        f"GET / HTTP/1.1\r\nHost: {MARKER}\r\nReferer: {MARKER}\r\nCookie: {MARKER}\r\n\r\n",
        f"{MARKER.upper()} / HTTP/1.1\r\n\r\n",
        f"GET http://{MARKER}/ HTTP/1.1\r\n\r\n",
        f"GET /%0d%0aSet-Cookie:%20{MARKER} HTTP/1.1\r\n\r\n",
        f"POST /login HTTP/1.1\r\nContent-Length: 27\r\n\r\nusername={MARKER}&password=x",
        f"GET /manager/html HTTP/1.1\r\nAuthorization: Basic {MARKER}\r\n\r\n",
        f"\x16\x03{MARKER}",
        f"GET / HTTP/{MARKER}\r\nX: {{bait}}\r\n\r\n",
    ],
)
def test_nothing_that_the_client_sends_comes_back(live, request_text):
    with live.connect() as client:
        client.sendall(request_text.encode())
        answer = read_all(client)
    assert answer.startswith(b"HTTP/1.1 ")
    assert MARKER not in answer.decode().lower()
    assert b"Set-Cookie" not in answer
    [data] = live.wait_for("data")
    assert data["data"] == request_text


# --- the bait


def test_every_address_gets_its_own_false_password(live):
    request = b"GET /.env HTTP/1.1\r\n\r\n"
    first, again = ask(live, request, "127.0.0.2")[1], ask(live, request, "127.0.0.2")[1]
    other = ask(live, request, "127.0.0.3")[1]
    assert first == again
    assert first != other
    baits = [event["bait"] for event in live.wait_for("request", 3)]
    assert baits == [bait_for("127.0.0.2"), bait_for("127.0.0.2"), bait_for("127.0.0.3")]
    assert re.fullmatch(r"[0-9a-f]{16}", baits[0])


def test_the_log_shows_who_uses_the_false_password_of_somebody_else(live):
    _, body = ask(live, b"GET /.env HTTP/1.1\r\n\r\n", "127.0.0.2")
    password = body.rpartition(b"=")[2].strip()
    ask(live, form(b"username=shop&password=" + password), "127.0.0.3")

    events = live.wait_for("request", 2)
    readers = {event["bait"]: event["source"] for event in events if event["bait"]}
    users = [(readers[e["password"]], e["source"]) for e in events if e["password"] in readers]
    assert users == [("127.0.0.2", "127.0.0.3")]


# --- requests that are not whole, or strange


@pytest.mark.parametrize("cut", range(1, 5))
def test_the_end_of_the_head_can_come_in_two_parts(live, cut):
    request = b"GET /robots.txt HTTP/1.1\r\n\r\n"
    with live.connect() as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.sendall(request[:-cut])
        time.sleep(0.05)
        assert live.events("request") == []
        client.sendall(request[-cut:])
        assert b"Disallow: /" in read_all(client)


def test_single_bytes_give_the_same_result(live):
    with live.connect() as client:
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for byte in form(b"username=admin&password=secret"):
            client.sendall(bytes([byte]))
        assert b" 403 " in read_all(client)
    [event] = live.wait_for("request")
    assert (event["username"], event["password"]) == ("admin", "secret")


def test_half_a_request_is_recorded_but_not_answered(live):
    with live.connect() as client:
        client.sendall(b"GET /.env HTTP/1.1\r\nUser-Agent: impatient\r\n")
        client.shutdown(socket.SHUT_WR)
        assert read_all(client) == b""
    [event] = live.wait_for("request")
    assert (event["kind"], event["agent"]) == ("env", "impatient")
    assert (event["status"], event["bait"]) == (None, None)


def test_a_body_that_never_comes_is_not_waited_for_for_ever(log):
    with Live(log, Limits(idle_seconds=0.2), http) as live, live.connect() as client:
        client.sendall(b"POST /login HTTP/1.1\r\nContent-Length: 999\r\n\r\nusername=admin")
        assert read_all(client) == b""
    [event], [disconnect] = live.events("request"), live.events("disconnect")
    assert (event["username"], event["status"], disconnect["reason"]) == ("admin", None, "idle")


def test_a_slow_client_is_ended_and_recorded(log):
    # Slowloris, the way it is really used: one more header, again and again.
    limits = Limits(idle_seconds=0.5, total_seconds=0.6)
    with Live(log, limits, http) as live, live.connect() as client:
        client.sendall(b"GET /admin HTTP/1.1\r\n")
        for _ in range(100):
            try:
                client.sendall(b"X-a: b\r\n")
            except ConnectionError:
                break
            time.sleep(0.05)
        [disconnect] = live.wait_for("disconnect")
    assert disconnect["reason"] == "time"
    assert live.events("request")[0]["target"] == "/admin"


def test_a_body_over_the_limit_ends_the_connection(log):
    with Live(log, Limits(received_bytes=1000), http) as live, live.connect() as client:
        client.sendall(form(b"x" * 5000))
        assert is_closed(client)
        [disconnect] = live.wait_for("disconnect")
    assert (disconnect["reason"], disconnect["received"]) == ("size", 1000)
    assert live.events("request")[0]["status"] is None


def test_a_stop_keeps_half_a_request(log):
    with Live(log, trap=http) as live, live.connect() as client:
        client.sendall(b"GET /.git/HEAD HTTP/1.1\r\n")
        eventually(lambda: live.honeypot._open.total() == 1, "an open client")
        time.sleep(0.2)
        live.stop()
    assert live.events("request")[0]["kind"] == "git"
    assert live.events("disconnect")[0]["reason"] == "stopped"


def test_a_client_that_sends_nothing_is_no_request(live):
    live.connect().close()
    live.wait_for("disconnect")
    assert live.events("request") == []


@pytest.mark.parametrize(
    "hello", [b"\x16\x03\x01\x02\x00\x01", b"\x03\x00\x00*%\xe0", b"\r\n\r\n", b"get / HTTP/1.1"]
)
def test_other_protocols_get_an_answer_at_once(live, hello):
    start = time.monotonic()
    assert ask(live, hello) == (400, BAD_REQUEST.body.encode())
    assert time.monotonic() - start < 5  # and not after the 30 seconds of silence
    [event] = live.wait_for("request")
    assert (event["kind"], event["status"], event["method"]) == ("malformed", 400, None)


def test_words_that_are_not_http(live):
    assert ask(live, b"HELLO\r\n\r\n")[0] == 400
    assert live.wait_for("request")[0]["kind"] == "malformed"


def test_what_comes_after_the_answer_is_recorded_too(live):
    # Two requests at once. The second one is not answered, but it is not lost, and the first
    # answer is not lost because of it.
    both = b"GET / HTTP/1.1\r\n\r\n" + b"GET /.env HTTP/1.1\r\n\r\n" + b"x" * 9000
    with live.connect() as client:
        client.sendall(both)
        answer = read_all(client)
        assert answer.count(b"HTTP/1.1 ") == 1
        client.sendall(b"still here")
    live.wait_for("disconnect")
    assert live.events("data")[0]["data"].encode() == both + b"still here"
    assert [event["target"] for event in live.events("request")] == ["/"]


def test_long_values_are_cut_but_not_lost(live):
    ask(live, b"GET /" + b"\x00" * 9000 + b" HTTP/1.1\r\nUser-Agent: " + b"u" * 999 + b"\r\n\r\n")
    live.wait_for("disconnect")
    [event], [data] = live.events("request"), live.events("data")
    assert (len(event["target"]), len(event["agent"])) == (SHOWN, SHOWN)
    assert data["data"].count("\x00") == 9000


# --- parse


def test_parse_a_normal_request():
    request = parse(
        b"POST /a?b=c HTTP/1.1\r\nHost:  example.com \r\ncontent-LENGTH: 4\r\n\r\nbodymore"
    )
    assert (request.method, request.target) == ("POST", "/a?b=c")
    assert request.headers == {"host": "example.com", "content-length": "4"}
    assert (request.length, request.body) == (4, "body")


def test_an_empty_line_in_the_body_is_part_of_the_body():
    assert (
        parse(b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\na\r\n\r\nb\n\n").body
        == "a\r\n\r\nb\n\n"
    )


@pytest.mark.parametrize(
    ("line", "target"),
    [
        (b"GET /", "/"),  # HTTP 0.9 has no version
        (b"GET / HTTP/1.0", "/"),
        (b"GET /shell?cd /tmp; wget x HTTP/1.1", "/shell?cd /tmp; wget x"),  # real bots do this
        (b"GET /a HTTP/1.1 HTTP/1.1", "/a HTTP/1.1"),
        (b"GET /\xff\x85", "/\xff\x85"),
        (b"GET  ", " "),
    ],
)
def test_strange_first_lines(line, target):
    for end in (b"\r\n\r\n", b"\n\n", b"\r\n", b""):
        assert parse(line + end).target == target


@pytest.mark.parametrize(
    "data", [b"", b"\n", b"GET", b"GET ", b"get / HTTP/1.1", b" GET /", b"\xff"]
)
def test_what_is_not_http(data):
    assert parse(data) is None


def test_a_strange_character_does_not_make_a_new_header():
    # str.splitlines() splits here. Then a client could hide a header from us, or add one.
    request = parse(b"GET / HTTP/1.1\r\nA: 1\x85B: 2\x0bC: 3\x1cD: 4\r\n\r\n")
    assert request.headers == {"a": "1\x85B: 2\x0bC: 3\x1cD: 4"}


def test_the_first_of_two_headers_counts():
    assert parse(b"GET / HTTP/1.1\r\nUser-Agent: a\r\nUser-Agent: b\r\n\r\n").headers == {
        "user-agent": "a"
    }


@pytest.mark.parametrize(
    "length", ["-5", "+5", "5_0", "0x5", "5 5", "5,5", "1e3", "\xb2", "", "9" * 10, "9" * 5000]
)
def test_a_length_that_makes_no_sense_is_no_body(length):
    data = f"POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\nbody".encode("latin-1")
    assert (parse(data).length, parse(data).body) == (0, "")


def test_a_body_in_chunks_is_not_mixed_with_the_login():
    # The length is in the body itself. At first, the password was "secret\r\n0\r\n\r\n" here.
    data = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nf\r\npassword=secret\r\n0\r\n\r\n"
    assert find_login(parse(data)) == (None, None)


# --- find_login


def login_in(body: bytes = b"", target: bytes = b"/", header: bytes = b"X: y"):
    head = b"POST %b HTTP/1.1\r\n%b\r\nContent-Length: %d\r\n\r\n" % (target, header, len(body))
    return find_login(parse(head + body))


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b"username=admin&password=x", ("admin", "x")),
        (b"log=admin&pwd=x&wp-submit=Log+In", ("admin", "x")),
        (b"PMA_Username=root&PMA_Password=", ("root", "")),  # an empty password is an attempt
        (b"j_username=tomcat&j_password=x", ("tomcat", "x")),
        (b"login=admin&passwd=x", ("admin", "x")),
        (b"password=a&password=b", (None, "a")),
        (b"password=%C3%BC%ff", (None, "\xc3\xbc\xff")),  # each character is one byte
        (b"password=%zz%4", (None, "%zz%4")),
        (b'{"email": "a@example.com", "password": "x&y"}', ("a@example.com", "x&y")),
        (b'{"password": ""}', (None, "")),
        (b'{"user": "root", "pass": "cut off', ("root", None)),
        (b"[" * 5000 + b'{"pass":"x"}', (None, "x")),  # json.loads fails here
        (b"compass=x&password_hint=y&usernames=z", (None, None)),
        (b"<value>admin</value>", (None, None)),
        (b"", (None, None)),
    ],
)
def test_logins_in_a_body(body, expected):
    assert login_in(body) == expected


def test_a_login_in_the_address():
    assert login_in(target=b"/cgi?user=admin&psd=x#a") == ("admin", "x#a")
    assert login_in(target=b"/cgi?user=%ff&psd=") == ("\xff", "")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"Basic " + base64.b64encode(b"tomcat:s3:cret"), ("tomcat", "s3:cret")),
        (b"bAsIc " + base64.b64encode(b"admin:"), ("admin", "")),
        (b"Basic " + base64.b64encode(b"no colon"), (None, None)),
        (b"Basic " + base64.b64encode(b"\xff:\x00"), ("\xff", "\x00")),
        (b"Basic abc", (None, None)),  # not Base64
        (b"Basic \xff\xff\xff\xff", (None, None)),
        (b"Basic", (None, None)),
        (b"Bearer YTpi", (None, None)),
    ],
)
def test_logins_in_the_header(value, expected):
    assert login_in(header=b"Authorization: " + value) == expected


def test_a_broken_header_does_not_hide_the_body():
    assert login_in(b"password=x", header=b"Authorization: Basic abc") == (None, "x")


# --- whatever the client sends


PIECES = [
    b"GET ", b"POST ", b"CONNECT ", b"/", b"/.env", b"/login", b"http://", b" HTTP/1.1", b"\r\n",
    b"\n", b"\r", b"\r\n\r\n", b"Content-Length: ", b"99", b"-1", b"Authorization: Basic ",
    b"YTpi", b"=", b"&", b"%", b"%2", b"%2e", b"..", b":", b'"', b"\\", b'"a":"', b"password",
    b"{bait}", b"\x00", b"\x85", b"\xff", b"\xc3\xbc", b" ",
]  # fmt: skip


def test_random_requests_never_raise_an_error():
    # The same every time, so that a failure can be repeated.
    chance = random.Random(7)  # noqa: S311
    for _ in range(20_000):
        data = b"".join(chance.choices(PIECES, k=chance.randint(1, 25)))
        request = parse(data)
        if request:
            find_login(request)
            classify(request.method, request.target)
            answer_for(request.method, request.target)


def test_random_requests_never_reach_the_error_event(live):
    chance = random.Random(8)  # noqa: S311
    for _ in range(50):
        with live.connect(f"127.0.0.{chance.randint(2, 250)}") as client:
            client.sendall(b"".join(chance.choices(PIECES, k=20)))
            client.shutdown(socket.SHUT_WR)
            is_closed(client)
    live.wait_for("disconnect", 50)
    assert live.honeypot.totals.trap_errors == 0
    assert len(live.events("request")) == 50


@pytest.mark.parametrize("piece", [b"a=&", b'"a":"\\"', b'"a"   ', b"\\", b"%", b"\r", b"\n:"])
def test_a_large_request_is_not_slow(piece):
    # One request must not stop the whole program. This takes 0.2 seconds, but hours if the time
    # grows with the square of the size.
    body = piece * (1_000_000 // len(piece))
    start = time.monotonic()
    assert login_in(body) is not None
    parse(b"GET /" + body)
    assert time.monotonic() - start < 5


def test_not_found_is_the_same_page_for_every_address(live):
    pages = {ask(live, b"GET /%d HTTP/1.1\r\n\r\n" % number) for number in range(5)}
    assert pages == {(404, NOT_FOUND.body.encode())}
