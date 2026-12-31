import re
from base64 import b64encode
from hashlib import sha256
from html.parser import HTMLParser

import pytest

from minisiem import webpage
from minisiem.alerts import Alert
from minisiem.audit import Entry
from minisiem.keys import Key
from minisiem.users import User
from minisiem.webpage import POLICY, Reader, show, tag

EVIL = "<script>alert(1)</script>\"'&<img src=x onerror=alert(1)>"
ADMIN = Reader(User("boss", "admin", "", ""), "0" * 64)


class Tags(HTMLParser):
    """All elements that a browser would see in this page, with their attributes."""

    def __init__(self, page):
        super().__init__()
        self.found = []
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        self.found.append((tag, dict(attrs)))


def test_everything_from_outside_is_escaped():
    page = tag("p", EVIL, title=EVIL)
    assert Tags(page).found == [("p", {"title": EVIL})]
    assert tag("div", tag("b", "x")) == "<div><b>x</b></div>"


def alert(subject, title="A rule"):
    time = "2026-12-30T08:14:01.000000Z"
    return Alert(4, "id", title, "high", ["T1110"], subject, "open", time, 5, time, time)


def pages(evil):
    """Every page that shows something from outside, with this text in all possible places."""
    event = {"@timestamp": "2026-12-30T08:14:01.000000Z", "message": evil, "tags": [evil]}
    subject = {"user.name": evil, "source.ip": None}
    form = dict.fromkeys(("words", "field", "value", "since", "until"), evil)
    entry = Entry(1, "2026-12-30T08:14:01.000000Z", evil, evil, evil, evil)
    history = [("2026-12-30T08:14:01.000000Z", "open", evil, evil)]
    return {
        "login": webpage.login_page(evil),
        "message": webpage.message_page(evil, evil),
        "alerts": webpage.alerts_page(ADMIN, [alert(subject, evil)], {"open": 1}, True, [evil]),
        "alert": webpage.alert_page(ADMIN, alert(subject, evil), history, [event], 1),
        "search": webpage.search_page(ADMIN, form, [event], problem=evil),
        "health": webpage.health_page(ADMIN, {}, [Key(evil, "", "", 1, evil)]),
        "audit": webpage.audit_page(ADMIN, [entry], more=True),
        "people": webpage.people_page(ADMIN, [User(evil, "admin", evil, evil)]),
        "password": webpage.password_page(ADMIN, evil),
    }


@pytest.mark.parametrize("name", pages("x"))
def test_no_page_has_an_element_from_outside(name):
    normal, attacked = (Tags(pages(text)[name]).found for text in ("x", EVIL))
    # The same elements in the same order, and the same names of attributes.
    assert [(tag, sorted(attrs)) for tag, attrs in attacked] == [
        (tag, sorted(attrs)) for tag, attrs in normal
    ]
    kinds = {tag for tag, _ in attacked}
    assert not kinds & {"script", "img", "iframe", "object", "base"}
    assert not [key for _, attrs in attacked for key in attrs if key.startswith("on")]
    # Every address begins with "/", so it cannot be "javascript:" or another server.
    addresses = [attrs[key] for _, attrs in attacked for key in ("href", "action") if key in attrs]
    assert all(re.match(r"/(?!/)", address) for address in addresses)


def test_the_policy():
    # The browser calculates the same hash from the page. If they are different, there is no style.
    [style] = re.findall(r"<style>(.*?)</style>", pages("x")["alerts"], re.S)
    expected = b64encode(sha256(style.encode()).digest()).decode()
    assert POLICY.split("; ") == [
        "default-src 'none'",  # so also no script
        f"style-src 'sha256-{expected}'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]


def test_characters_that_nobody_can_see():
    # U+202E turns the order around: "exe.txt" can look like "txt.exe".
    page = show("a\u202eb\x00\u200b")
    assert page == ("<code>a<mark>\\u202e</mark>b<mark>\\x00\\u200b</mark></code>")
    assert show("x" * 1001).endswith("x<mark> and 1 more characters</mark></code>")
    assert show(22) == "<code>22</code>"


def test_a_name_cannot_begin_a_new_field_of_the_address():
    page = webpage.alert_page(ADMIN, alert({"user.name": "a&field=host.name#"}), [], [], 0)
    [address] = [attrs["href"] for _, attrs in Tags(page).found if "search?" in str(attrs)]
    assert address == "/search?field=user.name&value=a%26field%3Dhost.name%23"


def test_every_form_that_changes_something_has_a_token():
    for page in pages("x").values():
        for form in re.findall(r"<form.*?</form>", page):
            has_token = 'type="hidden" name="csrf" value="' + "0" * 64 in form
            is_search, is_login = 'action="/search"' in form, 'action="/login"' in form
            assert has_token != (is_search or is_login)


def test_a_viewer_has_no_form_for_the_state():
    for role, has_form in (("viewer", False), ("analyst", True), ("admin", True)):
        reader = Reader(User("x", role, "", ""), "0" * 64)
        page = webpage.alert_page(reader, alert({}), [], [], 0)
        assert ('action="/alert"' in page) == has_form
        assert ('href="/audit"' in page) == (role == "admin")


def test_only_the_other_states_can_be_chosen():
    page = webpage.alert_page(ADMIN, alert({}), [], [], 0)  # this one is open
    assert re.findall(r"<option>(.*?)</option>", page) == ["acknowledged", "closed"]


def test_what_is_not_shown_is_said():
    page = webpage.alerts_page(ADMIN, [alert({})], {"open": 3, "closed": 9}, False, [])
    assert "2 more are not shown here" in page
    page = webpage.alerts_page(ADMIN, [alert({})], {"open": 1, "closed": 9}, False, [])
    assert "not shown" not in page
    event = {"@timestamp": "2026-12-30T08:14:01.000000Z"}
    # The alert has 5 events. 3 are still there, and one of them is on the page.
    page = webpage.alert_page(ADMIN, alert({}), [], [event], 3)
    assert "The newest 1." in page and "&#x27;prune&#x27; has deleted 2." in page
    page = webpage.alert_page(ADMIN, alert({}), [], [event] * 5, 5)
    assert "The newest" not in page and "prune" not in page
