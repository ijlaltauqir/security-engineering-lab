import io
import re
import sqlite3
import ssl
import threading
import time
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode

import pytest
from browsing import OPERATOR, Browser, showing, use_fast_hashes, words
from samples import NOON, attack
from serving import read_all, talk
from test_server import certificate  # noqa: F401 - a fixture

from minisiem import alerts, audit, dashboard, health, keys, users, webpage
from minisiem.dashboard import PAGES, names_for
from minisiem.reader import Summary, read_events
from minisiem.rules import load_rules
from minisiem.server import load_certificate
from minisiem.storage import add, open_database

RULES = Path(__file__).parent.parent / "rules"
GOOD = "seven green lamps sing"
EVIL = "<script>alert(1)</script>"


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    use_fast_hashes(monkeypatch)


@pytest.fixture(scope="module")
def filled(tmp_path_factory):
    """A database with 204 events and 3 alerts."""
    path = tmp_path_factory.mktemp("filled") / "siem.sqlite3"
    with closing(open_database(path, create=True)) as db:
        file = io.BytesIO("\n".join(attack()).encode())
        add(db, read_events(file, Summary(), lambda: NOON), None)
        alerts.update(db, load_rules([RULES]), NOON)
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return path


@pytest.fixture
def path(filled, tmp_path):
    copy = tmp_path / "siem.sqlite3"
    copy.write_bytes(filled.read_bytes())
    return copy


@pytest.fixture
def run(path):
    with showing(path) as run:
        yield run


@pytest.fixture
def as_role(run):
    def log_in(role):
        browser = Browser(run)
        assert browser.log_in(role).status == 303
        return browser

    return log_in


def actions(run):
    """What is in the audit log, without the three users from the beginning."""
    entries = audit.read(run.db, 10_000, 10_000)[::-1]
    return [(entry.who, entry.action, entry.detail) for entry in entries[3:]]


# --- who may see what


def test_nothing_without_a_login(run):
    for method, path in PAGES:
        if path == "/login":
            continue
        for cookies in ({}, {"minisiem": "x" * 43}, {"minisiem": ""}, {"minisiem": "\xff"}):
            browser = Browser(run)
            browser.cookies = cookies
            answer = browser.send(method, path + "?number=1", "csrf=&state=closed&why=x")
            assert (answer.status, answer.headers["location"]) == (303, "/login"), path
            assert answer.page == ""
    assert alerts.count_alerts(run.db) == {"open": 3}


# The whole table once more, written by hand. So a change in PAGES needs a change here too.
ALLOWED = {
    ("GET", "/"): "viewer analyst admin",
    ("GET", "/alert"): "viewer analyst admin",
    ("GET", "/search"): "viewer analyst admin",
    ("GET", "/health"): "viewer analyst admin",
    ("GET", "/password"): "viewer analyst admin",
    ("POST", "/password"): "viewer analyst admin",
    ("POST", "/alert"): "analyst admin",
    ("GET", "/audit"): "admin",
    ("GET", "/people"): "admin",
    ("POST", "/logout"): "viewer analyst admin",  # the last one, because then it is over
}


def test_every_page_is_in_this_test():
    assert set(ALLOWED) == set(PAGES) - {("GET", "/login"), ("POST", "/login")}


@pytest.mark.parametrize("role", users.ROLES)
def test_what_each_role_may_do(run, as_role, role):
    browser = as_role(role)
    for (method, path), roles in ALLOWED.items():
        if method == "GET":
            answer = browser.get(path + ("?number=1" if path == "/alert" else ""))
        else:
            answer = browser.post(path, {"number": 1, "seen": 200, "state": "acknowledged"})
        refused = "You may not do this" in answer.page
        assert refused == (role not in roles.split()), path
        if refused:
            assert answer.status == 403
            assert actions(run)[-1] == (role, "refused", f"{method} {path}")
    state = alerts.find_alert(run.db, 1).state
    assert state == ("open" if role == "viewer" else "acknowledged")


def test_a_role_is_read_for_each_page(run, as_role):
    browser = as_role("admin")
    assert browser.get("/audit").status == 200
    users.set_role(run.db, "admin", "viewer", NOON, OPERATOR)
    assert browser.get("/audit").status == 403
    users.remove_user(run.db, "admin", NOON, OPERATOR)
    assert browser.get("/").headers["location"] == "/login"


@pytest.mark.parametrize(
    ("method", "address"),
    [
        ("GET", "/Login"),
        ("GET", "/login/"),
        ("GET", "//login"),
        ("GET", "/audit/"),
        ("GET", "/./audit"),
        ("GET", "/v1/events"),
        ("GET", "/openapi.json"),
        ("GET", "/logout"),  # a picture on another website must not log anybody out
        ("PUT", "/alert"),
        ("DELETE", "/alert"),
        ("OPTIONS", "/"),
        ("GET", "/../../etc/passwd"),
        ("GET", "/%2e%2e/audit"),
    ],
)
def test_there_is_nothing_else(run, as_role, method, address):
    answer = as_role("admin").send(method, address)
    assert (answer.status, "There is no such page" in answer.page) == (404, True)


# --- login


def test_login_and_logout(run):
    browser = Browser(run)
    assert "Log in" in browser.get("/login").page
    answer = browser.log_in("viewer")
    cookie = answer.headers["set-cookie"].lower()
    assert re.fullmatch(
        r"minisiem=[\w-]{43}; httponly; path=/; samesite=strict", cookie
    )  # and no age, so the browser forgets it when it is closed
    old = dict(browser.cookies)
    assert browser.get("/").status == 200
    answer = browser.post("/logout")
    assert (answer.headers["location"], browser.cookies) == ("/login", {})
    # It is over on the server too. Somebody may have a copy of the cookie.
    browser.cookies = old
    assert browser.get("/").status == 303
    assert actions(run) == [("viewer", "login", ""), ("viewer", "logout", "")]


def test_a_wrong_login(run):
    browser = Browser(run)
    answers = [
        browser.log_in("viewer", "wrong"),
        browser.log_in("nobody", "wrong"),
        browser.log_in("", " "),
        browser.post("/login", {}),
    ]
    assert {answer.status for answer in answers} == {403}
    # Not a letter is different, or it would say which names exist.
    assert len({answer.page for answer in answers}) == 1
    assert "The name or the password is wrong." in answers[0].page
    assert browser.cookies == {}


def test_a_new_login_never_uses_the_old_cookie(run):
    # Somebody has put his own cookie into the browser, and waits until it is worth something.
    browser = Browser(run)
    browser.cookies = {"minisiem": "x" * 43}
    browser.log_in("viewer")
    assert browser.cookies["minisiem"] != "x" * 43
    first = dict(browser.cookies)
    browser.log_in("analyst")
    old = Browser(run)
    old.cookies = first
    assert old.get("/").status == 303  # the session of the viewer is over
    assert "analyst (analyst)" in words(browser.get("/").page)


def test_a_session_ends(run, as_role):
    browser = as_role("viewer")
    run.clock.now = NOON + users.IDLE + timedelta(seconds=1)
    assert browser.get("/").headers["location"] == "/login"


def test_too_many_logins(run):
    browser = Browser(run)
    for _ in range(dashboard.LOGINS_PER_MINUTE):
        assert browser.log_in("viewer", "wrong").status == 403
    # Now, even the right password does not help, or the attacker would know that he has it.
    answer = browser.log_in("viewer")
    assert answer.status == 429
    assert 1 <= int(answer.headers["retry-after"]) <= 6
    assert "Try it again in" in answer.page
    assert len(actions(run)) == dashboard.LOGINS_PER_MINUTE  # a flood does not fill the log
    assert run.said == [
        "[too many attempts] refused (429): more than 10 passwords in a minute from 127.0.0.1"
    ]
    # Another computer is not locked out, and pages that need no password still work.
    assert browser.log_in("viewer", sender="127.0.0.2").status == 303
    assert browser.get("/").status == 200


def test_the_password_page_is_no_way_around_the_limit(run, as_role):
    browser = as_role("viewer")
    form = {"old": "wrong", "new": GOOD, "again": GOOD}
    statuses = [browser.post("/password", form).status for _ in range(10)]
    assert statuses == [422] * 9 + [429]


def test_the_limit_is_for_a_network(run):
    # Who has an IPv6 address has many of them.
    for number in range(dashboard.LOGINS_PER_MINUTE):
        run.app._slow_down(f"2001:db8:1:2::{number:x}")
    with pytest.raises(dashboard.Refused):
        run.app._slow_down("2001:db8:1:2:ffff::1")
    run.app._slow_down("2001:db8:1:3::1")
    for number in range(dashboard.LOGINS_PER_MINUTE):
        run.app._slow_down("192.0.2.1")
        run.app._slow_down(f"192.0.2.{number + 2}")
    with pytest.raises(dashboard.Refused):
        run.app._slow_down("192.0.2.1")


def test_many_networks_do_not_fill_the_memory(run, monkeypatch):
    monkeypatch.setattr(dashboard, "MOST_NETWORKS", 5)
    for number in range(100):
        run.app._slow_down(f"192.0.2.{number}")
        assert len(run.app._buckets) <= 5


def test_a_slow_login_does_not_stop_the_others(run, as_role, monkeypatch):
    browser = as_role("viewer")
    monkeypatch.setattr(dashboard, "MOST_LOGINS_WAITING", 3)
    go_on, running, most = threading.Event(), [], []
    normal = users._is_right

    def slow(*args):
        running.append(1)
        most.append(len(running))
        go_on.wait(10)
        running.pop()
        return normal(*args)

    monkeypatch.setattr(users, "_is_right", slow)
    statuses = []
    threads = [
        threading.Thread(target=lambda: statuses.append(Browser(run).log_in("viewer").status))
        for _ in range(3)
    ]
    for thread in threads:
        thread.start()
    end = time.monotonic() + 10
    while run.app._logins_waiting < 3 and time.monotonic() < end:
        time.sleep(0.01)
    assert browser.get("/").status == 200  # reading goes on
    assert Browser(run).log_in("viewer").status == 503  # and the queue has an end
    go_on.set()
    for thread in threads:
        thread.join()
    assert statuses == [303] * 3
    assert max(most) == 1  # each one needs 64 MB, so never two at the same time
    assert run.app._logins_waiting == 0


def test_change_password(run, as_role):
    browser, other = as_role("viewer"), as_role("viewer")
    old = run.passwords["viewer"]
    assert "At least 15 characters" in browser.get("/password").page

    def change(old, new, again=None):
        answer = browser.post("/password", {"old": old, "new": new, "again": again or new})
        return answer.status, words(answer.page)

    status, text = change("wrong", GOOD)
    assert status == 422 and "the old password is wrong" in text
    status, text = change(old, "short")
    assert status == 422 and "a password needs 15 to 256 characters" in text
    status, text = change(old, GOOD, GOOD + "x")
    assert status == 422 and "The new passwords are not the same." in text
    assert other.get("/").status == 200

    before = browser.cookies["minisiem"]
    answer = browser.post("/password", {"old": old, "new": GOOD, "again": GOOD})
    assert (answer.status, answer.headers["location"]) == (303, "/")
    assert browser.cookies["minisiem"] != before
    assert browser.get("/").status == 200
    assert other.get("/").status == 303
    assert Browser(run).log_in("viewer").status == 403
    assert Browser(run).log_in("viewer", GOOD).status == 303


# --- forms from other websites


def test_csrf(run, as_role):
    """Another website sends a form, and the browser of the analyst adds his cookie."""
    browser = as_role("analyst")
    form = {"number": 1, "seen": 200, "state": "closed", "why": "nothing to see here"}
    others = as_role("admin").csrf
    # First without the check of the origin, so that this is only about the token.
    for wrong in ("", "0" * 64, browser.csrf[:-1], browser.csrf.upper() + "x", others, "\u00e9"):
        answer = browser.post("/alert", form, csrf=wrong)
        assert (answer.status, "This form is too old" in answer.page) == (403, True)
    answer = browser.send("POST", "/alert", urlencode(form))
    assert answer.status == 403
    assert browser.post("/logout", csrf="").status == 403
    passwords = {"old": run.passwords["analyst"], "new": GOOD, "again": GOOD}
    assert browser.post("/password", passwords, csrf="").status == 403
    assert alerts.find_alert(run.db, 1).state == "open"
    assert browser.get("/").status == 200
    assert "[this form is too old] refused (403): no token (from 127.0.0.1)" in run.said
    # And with the token, it works.
    assert browser.post("/alert", form).status == 303


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example",
        "null",  # a page from a file, or a frame in a sandbox
        "",
        "http://127.0.0.1",
        "http://127.0.0.1:1",
        "https://{host}",
        "http://{host}.evil.example",
        "http://{host}/",
        "http://localhost:{port}",  # another name for us, but not the one of this request
        None,
    ],
)
def test_a_form_from_another_website(run, as_role, origin):
    browser = as_role("analyst")
    form = {"number": 1, "seen": 200, "state": "closed", "why": "x"}
    options = {"without": ["Origin"]}
    if origin is not None:
        options = {"Origin": origin.format(host=browser.host, port=run.port)}
    for path in ("/alert", "/logout"):
        answer = browser.post(path, form, **options)
        assert (answer.status, "This form is not from here" in answer.page) == (403, True)
    # The login has no token yet. Without this check, another website could log him in as somebody
    # else, and what he does then is in the audit log under the wrong name.
    login = {"name": "viewer", "password": run.passwords["viewer"]}
    answer = Browser(run).post("/login", login, **options)
    assert answer.status == 403 and answer.headers["set-cookie"] is None
    assert alerts.find_alert(run.db, 1).state == "open"


def test_the_token_does_not_say_the_session(run, as_role):
    browser = as_role("viewer")
    session = browser.cookies["minisiem"]
    for path in ("/", "/search", "/password", "/health", "/alert?number=1"):
        page = browser.get(path).page
        assert browser.csrf in page and session not in page


def test_an_address_never_changes_anything(run, as_role):
    # A link, or a picture on another website.
    browser = as_role("analyst")
    form = {"number": 1, "seen": 200, "state": "closed", "why": "x", "csrf": browser.csrf}
    assert browser.get(f"/alert?{urlencode(form)}").status == 200
    assert browser.send("POST", f"/alert?{urlencode(form)}", "").status == 403
    assert alerts.find_alert(run.db, 1).state == "open"


# --- the name of the server


@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:{port}", "127.0.0.1", "127.0.0.1:1", "", "{ok}@evil.example"],
)
def test_dns_rebinding(run, as_role, host):
    """The attacker lets his own name point to 127.0.0.1, so his scripts can read the answer."""
    browser = as_role("admin")
    host = host.format(port=run.port, ok=browser.host)
    for path in ("/", "/login", "/missing"):
        answer = browser.get(path, Host=host)
        assert (answer.status, "Wrong address" in answer.page) == (421, True)
        assert "minisiem" not in answer.headers.get("set-cookie", "")
    login = {"name": "viewer", "password": run.passwords["viewer"]}
    assert browser.post("/login", login, Host=host, Origin=f"http://{host}").status == 421
    assert run.said[0].startswith("[wrong address] refused (421): wrong name ")


def test_two_names_in_one_request(run):
    host = f"127.0.0.1:{run.port}"
    head = f"GET /login HTTP/1.1\r\nHost: {host}\r\nHost: evil.example\r\n\r\n"
    run.at = ("127.0.0.1", run.port)
    assert talk(run, head.encode()).startswith((b"HTTP/1.1 400", b"HTTP/1.1 421"))


def test_the_names_of_a_server():
    assert names_for("127.0.0.1", 8515, None, https=False) == {"127.0.0.1:8515", "localhost:8515"}
    assert names_for("::1", 8515, None, https=False) == {"[::1]:8515", "localhost:8515"}
    assert names_for("192.0.2.1", 8515, "SIEM.example.com", https=True) == {
        "192.0.2.1:8515",
        "siem.example.com:8515",
    }
    # A browser leaves out the normal port.
    assert names_for("192.0.2.1", 443, "a.example", https=True) == {
        "192.0.2.1:443",
        "192.0.2.1",
        "a.example:443",
        "a.example",
    }
    assert "192.0.2.1" not in names_for("192.0.2.1", 443, None, https=False)
    assert "localhost" in names_for("127.0.0.1", 80, None, https=False)


def test_another_name(path):
    with showing(path, name="siem.example.com") as run:
        browser = Browser(run)
        browser.host = f"SIEM.example.com:{run.port}"
        browser.origin = f"http://siem.example.com:{run.port}"
        assert browser.log_in("viewer").status == 303
        assert browser.get("/").status == 200


# --- the pages


def test_alerts(run, as_role):
    page = words(as_role("viewer").get("/").page)
    assert "3 open, 0 acknowledged, 0 closed." in page
    assert re.search(r"3 open high 197 2026-12-30 08:19:01 SSH login after many", page)
    assert page.index("high") < page.index("medium")
    assert "Nobody looks" not in page and "Not all sources" not in page


def test_closed_alerts(run, as_role):
    alerts.change_state(run.db, 1, "closed", "a test", NOON, OPERATOR)
    browser = as_role("viewer")
    assert "/alert?number=1" not in browser.get("/").page
    assert "/alert?number=1" in browser.get("/?closed=yes").page


def test_no_alert_is_not_always_good_news(run, as_role):
    browser = as_role("viewer")
    run.clock.now = NOON + timedelta(minutes=10)
    assert "Nobody looks" not in browser.get("/").page
    run.clock.now = NOON + timedelta(minutes=11)
    text = words(browser.get("/").page)
    assert "The last 'minisiem alert update' was at 2026-12-30 12:00 UTC, and 0 events are" in text

    run.db.execute(health.TABLE)
    now = "2026-12-30T12:11:00.000000Z"
    good, bad = (health.Health("tcp", now, now, 60, problem=text) for text in ("", "it is gone"))
    health.save_rows(run.db, health.to_rows({"a-good": good, "bad": bad}))
    assert "Not all sources work. Look at the page 'Sources': bad" in words(browser.get("/").page)
    text = words(browser.get("/health").page)
    assert "bad failing 0 0 0 never it is gone" in text and "a-good ok" in text


def test_nobody_has_ever_looked(tmp_path):
    with showing(tmp_path / "new.sqlite3") as run:
        browser = Browser(run)
        browser.log_in("viewer")
        text = words(browser.get("/").page)
        assert "Nobody has ever looked for alerts" in text and "None." in text
        for path in ("/search?words=x", "/health"):
            assert browser.get(path).status == 200


def test_one_alert(run, as_role):
    answer = as_role("viewer").get("/alert?number=3")
    text = words(answer.page)
    assert "Alert 3: SSH login after many failed ones" in text
    # The last event is the login that worked, so it must be there.
    assert "Accepted password for backup" in text
    assert "The newest 100. 'minisiem alert show 3' prints all." in text
    assert "/search?field=source.ip&amp;value=203.0.113.50" in answer.page


@pytest.mark.parametrize(
    ("number", "status"),
    [("9", 404), ("0", 404), ("9" * 18, 404), ("9" * 19, 400), ("", 400), ("-1", 400), ("x", 400)],
)
def test_an_alert_that_does_not_exist(run, as_role, number, status):
    assert as_role("viewer").get(f"/alert?number={number}").status == status


def test_change_an_alert(run, as_role):
    browser = as_role("analyst")
    form = {"number": 2, "seen": 200, "state": "closed", "why": f"the same as 3 {EVIL}"}
    answer = browser.post("/alert", form)
    assert (answer.status, answer.headers["location"]) == (303, "/alert?number=2")
    page = browser.get("/alert?number=2").page
    assert f"closed analyst the same as 3 {EVIL}" in words(page) and EVIL not in page
    assert actions(run)[-1] == ("analyst", "alert changed", "2: open to closed")
    assert alerts.read_history(run.db, 2)[-1][1:] == ("closed", form["why"], "analyst")

    answer = browser.post("/alert", form)
    assert (answer.status, "alert 2 is already closed" in answer.page) == (409, True)


@pytest.mark.parametrize(
    ("change", "status", "why"),
    [
        ({"why": " "}, 409, "a closed alert needs a reason"),
        ({"seen": 199}, 409, "alert 2 has new events: 1"),
        ({"number": 9}, 409, "there is no alert 9"),
        ({"number": "2 OR 1=1"}, 400, "number must be a number."),
        ({"seen": ""}, 400, "seen must be a number."),
        ({"state": "deleted"}, 400, "There is no such state."),
        ({"state": ""}, 400, "There is no such state."),
        ({"why": "x" * 1001}, 400, "with a shorter text"),
    ],
)
def test_a_change_that_is_not_possible(run, as_role, change, status, why):
    form = {"number": 2, "seen": 200, "state": "closed", "why": "x", **change}
    answer = as_role("analyst").post("/alert", form)
    assert (answer.status, why in words(answer.page)) == (status, True)
    assert alerts.count_alerts(run.db) == {"open": 3}


def test_search(run, as_role):
    browser = as_role("viewer")
    before = len(actions(run))
    page = browser.get("/search").page
    assert "events." not in page and "newest" not in page
    assert len(actions(run)) == before  # to open the empty form is no search
    query = {"words": 'accepted "for backup"', "field": "source.ip", "value": "203.0.113.50"}
    text = words(browser.get(f"/search?{urlencode(query)}").page)
    assert "1 events." in text and "Accepted password for backup" in text
    assert actions(run)[before:] == [
        (
            "viewer",
            "search",
            'words=accepted "for backup", field=source.ip, value=203.0.113.50',
        )
    ]
    assert "There are more. These are the newest." in browser.get("/search?words=failed").page
    since = {"words": "failed", "since": "2026-12-30T08:18:58Z", "until": "2026-12-30T08:18:59Z"}
    assert "1 events." in browser.get(f"/search?{urlencode(since)}").page
    assert "0 events." in browser.get("/search?words=nothing").page


@pytest.mark.parametrize(
    ("query", "why"),
    [
        ({"field": "source.adress", "value": "x"}, "unknown field 'source.adress'"),
        ({"field": "source.ip", "value": "x"}, "source.ip: not an IP address"),
        ({"field": "source.ip"}, "a field needs a value, and a value needs a field"),
        ({"value": "x"}, "a field needs a value, and a value needs a field"),
        ({"since": "yesterday"}, "not a time with a zone"),
        ({"until": "2026-12-30T08:00:00"}, "not a time with a zone"),
        ({"words": '""'}, "no letter and no number in ''"),
        ({"field": EVIL, "value": "x"}, "unknown field '<script>"),
    ],
)
def test_a_wrong_question(run, as_role, query, why):
    answer = as_role("viewer").get(f"/search?{urlencode(query)}")
    assert (answer.status, why in words(answer.page)) == (422, True)
    # Not "0 events". That would sound as if nothing had happened.
    assert "events." not in answer.page and EVIL not in answer.page


def test_a_very_long_question(run, as_role):
    many = " ".join(["failed"] * 140)
    assert as_role("viewer").get(f"/search?{urlencode({'words': many})}").status == 200


def test_the_audit_log(run, as_role):
    browser = as_role("admin")
    with closing(open_database(run.path)) as db:
        for number in range(150):
            audit.write(db, OPERATOR, "search", f"{number} {EVIL}", NOON)
    page = browser.get("/audit").page
    assert f"149 {EVIL}" in words(page) and EVIL not in page
    [older] = re.findall(r'href="(/audit\?before=\d+)"', page)
    page = browser.get(older).page
    text = words(page)
    assert f" 49 {EVIL}" in text and f" 50 {EVIL}" not in text
    assert "admin 127.0.0.1 login" in text and "user added viewer as viewer" in text
    assert "before=" not in page
    assert "None." in browser.get("/audit?before=0").page


def test_exactly_one_page_of_the_audit_log(run, as_role):
    browser = as_role("admin")  # with the three users, these are 4 entries
    for number in range(96):
        audit.write(run.db, OPERATOR, "search", f"{number}", NOON)
    assert "before=" not in browser.get("/audit").page
    audit.write(run.db, OPERATOR, "search", "one more", NOON)
    assert "/audit?before=2" in browser.get("/audit").page


def test_names_in_other_scripts(run, as_role):
    name = "\u0627\u062c\u0644\u0627\u0644"
    line = f'{{"@timestamp": "2026-12-30T08:00:00Z", "user.name": "{name}"}}'.encode()
    add(run.db, read_events(io.BytesIO(line), Summary(), lambda: NOON), None)
    page = as_role("viewer").get(f"/search?{urlencode({'words': name})}").page
    assert page.isascii() and f"user.name {name}" in words(page)


def test_people(run, as_role):
    browser = as_role("admin")
    page = browser.get("/people").page
    assert "admin admin 2026-12-30 12:00:00" in words(page)
    assert "viewer viewer never" in words(page)
    assert "argon2" not in page


def test_programs(run, as_role):
    key = keys.create_key(run.db, "web01", NOON)
    page = as_role("viewer").get("/health").page
    assert "web01 0 never" in words(page) and key not in page


# --- strange requests


def test_all_answers_have_the_headers(run, as_role):
    admin = as_role("admin")
    answers = [
        Browser(run).get("/login"),
        Browser(run).get("/"),
        admin.get("/"),
        admin.get("/missing"),
        admin.get("/alert?number=x"),
        admin.get("/", Host="evil.example"),
        admin.post("/logout", csrf=""),
        admin.post("/logout"),
    ]
    assert [answer.status for answer in answers] == [200, 303, 200, 404, 400, 421, 403, 303]
    # Written by hand, and not taken from HEADERS. Or a mistake there would be in both.
    expected = {
        "Content-Security-Policy": webpage.POLICY,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "same-origin",
    }
    for answer in answers:
        for name, value in expected.items():
            assert answer.headers.get_all(name) == [value]
        assert answer.headers["content-type"] == "text/html; charset=utf-8"
        assert "server" not in answer.headers


@pytest.mark.parametrize(
    ("body", "options", "status"),
    [
        ("x" * 16_385, {}, 413),
        ("&".join(f"a{number}=1" for number in range(11)), {}, 400),
        ("name=viewer&name=admin", {}, 400),
        (b"name=\xff", {}, 400),
        ("name=%ff%00%ed%a0%80&password=x", {}, 403),
        ("{}", {}, 403),
        ("", {}, 403),
        ("name=x", {"without": ["Origin"]}, 403),
        ([b"name=x"], {"Transfer_Encoding": "chunked"}, 411),
    ],
)
def test_a_strange_form(run, body, options, status):
    answer = Browser(run).send("POST", "/login", body, **options)
    assert answer.status == status
    assert not any("broken page" in line for line in run.said)


def test_too_long_is_refused_before_it_is_read(run):
    run.at = ("127.0.0.1", run.port)
    host = f"127.0.0.1:{run.port}"
    head = (
        f"POST /login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
        "Content-Length: 99999999999\r\n\r\n"
    )
    assert talk(run, head.encode()).startswith(b"HTTP/1.1 413")


@pytest.mark.parametrize(
    "lines",
    [[], ["Transfer-Encoding: chunked"], ["Transfer-Encoding: chunked", "Content-Length: 5"]],
)
def test_a_form_must_say_its_length(run, lines):
    run.at = ("127.0.0.1", run.port)
    host = f"127.0.0.1:{run.port}"
    head = ["POST /login HTTP/1.1", f"Host: {host}", f"Origin: http://{host}", *lines, "", ""]
    answer = talk(run, "\r\n".join(head).encode() + b"0\r\n\r\n")
    assert answer.startswith(b"HTTP/1.1 411")


def test_a_page_does_not_wait_for_ever(run):
    with closing(run.app._open()) as db:
        # The other commands wait for a minute. In a browser, nobody does.
        assert db.execute("PRAGMA busy_timeout").fetchone() == (10_000,)


def test_somebody_leaves_in_the_middle(run):
    import socket

    host = f"127.0.0.1:{run.port}"
    head = (
        f"POST /login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n"
        "Content-Length: 100\r\n\r\nname="
    )
    with socket.create_connection(("127.0.0.1", run.port), timeout=10) as client:
        client.sendall(head.encode())
        client.shutdown(socket.SHUT_WR)
        read_all(client)
    assert Browser(run).get("/login").status == 200
    assert run.said == []


def test_an_error_is_never_an_empty_page(run, as_role, monkeypatch):
    browser = as_role("viewer")

    def broken(*_):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(alerts, "list_alerts", broken)
    answer = browser.get("/")
    assert (answer.status, "This page could not be made" in answer.page) == (500, True)
    assert "locked" not in answer.page  # the reason is only for the operator
    assert run.said == ["[broken page] cannot show '/': OperationalError('database is locked')"]


def test_no_audit_log_no_search(run, as_role, monkeypatch):
    browser = as_role("viewer")

    def broken(*_):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(audit, "write", broken)
    answer = browser.get("/search?words=accepted")
    assert answer.status == 500 and "Accepted" not in answer.page


# --- HTTPS


def test_https(path, certificate):  # noqa: F811
    trust = ssl.create_default_context(cafile=certificate[0])
    with showing(path, tls=load_certificate(*certificate)) as run:
        browser = Browser(run, trust)
        cookie = browser.log_in("analyst").headers["set-cookie"].lower()
        assert cookie.startswith("__host-minisiem=") and "; secure" in cookie
        assert "path=/;" in cookie and "domain" not in cookie  # or the browser refuses "__Host-"
        assert browser.get("/").status == 200
        form = {"number": 1, "seen": 200, "state": "acknowledged"}
        assert browser.post("/alert", form, Origin=f"http://{browser.host}").status == 403
        assert browser.post("/alert", form).status == 303
        # The cookie for http://127.0.0.1 is not good enough here.
        browser.cookies = {"minisiem": browser.cookies["__Host-minisiem"]}
        assert browser.get("/").status == 303
