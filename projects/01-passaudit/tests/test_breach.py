import hashlib
import urllib.error

import pytest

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


@pytest.mark.parametrize("body", ["", "<html>captive portal</html>", f"{DIGEST[5:]}:many"])
def test_garbage_replies_are_unknown_not_safe(body):
    assert check(PASSWORD, lambda _: body).status is BreachStatus.UNKNOWN
