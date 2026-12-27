import hashlib
import http.client
import io
import urllib.error

import pytest

from passaudit import breach
from passaudit.breach import BreachStatus, check

PASSWORD = "password"
DIGEST = hashlib.sha1(PASSWORD.encode(), usedforsecurity=False).hexdigest().upper()
OTHER = "0" * 35


def test_only_the_five_character_prefix_is_sent():
    sent = []

    def fetch(prefix):
        sent.append(prefix)
        return f"{OTHER}:3"

    check(PASSWORD, fetch)
    assert sent == [DIGEST[:5]]


def test_known_password_is_found_with_its_count():
    result = check(PASSWORD, lambda _: f"{OTHER}:3\r\n{DIGEST[5:]}:42\r\n")
    assert (result.status, result.count) == (BreachStatus.FOUND, 42)


def test_unknown_password_is_not_found():
    assert check(PASSWORD, lambda _: f"{OTHER}:3").status is BreachStatus.NOT_FOUND


def test_padding_rows_do_not_count_as_a_breach():
    assert check(PASSWORD, lambda _: f"{DIGEST[5:]}:0").status is BreachStatus.NOT_FOUND


@pytest.mark.parametrize("error", [urllib.error.URLError("down"), TimeoutError(), OSError()])
def test_network_errors_are_unknown_not_safe(error):
    def fetch(_):
        raise error

    assert check(PASSWORD, fetch).status is BreachStatus.UNKNOWN


@pytest.mark.parametrize(
    "body", ["", "<html>captive portal</html>", f"{DIGEST[5:]}:many", OTHER, f"{OTHER}0:3"]
)
def test_garbage_replies_are_unknown_not_safe(body):
    assert check(PASSWORD, lambda _: body).status is BreachStatus.UNKNOWN


class FakeSocket:
    def __init__(self, reply):
        self._reply = reply

    def makefile(self, _mode):
        return io.BytesIO(self._reply)


@pytest.fixture
def server_says(monkeypatch):
    """Give raw bytes to the real HTTP code of Python, without a network."""
    sent = []

    def _server_says(reply):
        def open_url(request, **_):
            sent.append(request)
            response = http.client.HTTPResponse(FakeSocket(reply))
            response.begin()
            return response

        monkeypatch.setattr("urllib.request.urlopen", open_url)
        return sent

    return _server_says


ROWS = [f"{OTHER}:3\r\n".encode(), f"{DIGEST[5:]}:42".encode()]
OK = b"HTTP/1.1 200 OK\r\n"
SIZE = len(b"".join(ROWS))
IN_ONE_PIECE = OK + b"Content-Length: %d\r\n\r\n" % SIZE + b"".join(ROWS)
CHUNKS = [b"%x\r\n%s\r\n" % (len(row), row) for row in ROWS]
IN_CHUNKS = OK + b"Transfer-Encoding: chunked\r\n\r\n" + b"".join(CHUNKS) + b"0\r\n\r\n"


@pytest.mark.parametrize("reply", [IN_ONE_PIECE, IN_CHUNKS])
def test_complete_reply(server_says, reply):
    server_says(reply)
    assert (check(PASSWORD).status, check(PASSWORD).count) == (BreachStatus.FOUND, 42)


def test_the_request_gives_nothing_else_away(server_says):
    sent = server_says(IN_ONE_PIECE)
    check(PASSWORD)
    (request,) = sent
    assert request.full_url == f"https://api.pwnedpasswords.com/range/{DIGEST[:5]}"
    # Without padding, the size of the encrypted reply is a hint at the prefix.
    assert request.get_header("Add-padding") == "true"
    assert request.data is None


@pytest.mark.parametrize("reply", [IN_ONE_PIECE, IN_CHUNKS])
def test_reply_that_is_cut_is_never_not_found(server_says, reply):
    # Cut after the first row, the password that leaked 42 times was "not found".
    for length in range(len(reply)):
        server_says(reply[:length])
        result = check(PASSWORD)
        # In chunks, all rows are there before the last bytes. Then the answer may be right.
        everything = reply is IN_CHUNKS and length >= len(reply) - len(b"\r\n\r\n")
        assert result.status is (BreachStatus.FOUND if everything else BreachStatus.UNKNOWN)


@pytest.mark.parametrize("extra", [0, 1])
def test_reply_that_is_too_large_is_unknown(server_says, monkeypatch, extra):
    monkeypatch.setattr(breach, "MAX_RESPONSE_BYTES", SIZE - extra)
    for reply in (IN_ONE_PIECE, IN_CHUNKS):
        server_says(reply)
        assert check(PASSWORD).status is BreachStatus.UNKNOWN


@pytest.mark.parametrize(
    "reply",
    [b"hello\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n" + b"".join(ROWS)],
    ids=["no HTTP", "no length"],
)
def test_reply_that_could_be_cut_is_unknown(server_says, reply):
    server_says(reply)
    assert check(PASSWORD).status is BreachStatus.UNKNOWN
