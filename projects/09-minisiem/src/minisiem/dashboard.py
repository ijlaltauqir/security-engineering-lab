"""Show alerts and events in a browser, to people who have a login.

Every request goes through Dashboard, and there is only one way to a page:

1. The address must be ours, or a website could use DNS to become a part of the dashboard.
2. A form must come from one of our own pages.
3. The table PAGES says which role is necessary. What is not in the table does not exist.
4. The form must have the token of this session.

Then the function for this page runs. So no page can forget one of these checks.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import re
import sqlite3
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import parse_qsl

from starlette.requests import ClientDisconnect, Request
from starlette.responses import Response
from starlette.types import Receive, Scope, Send

from minisiem import alerts, audit, users, webpage
from minisiem.api import Bucket, Complaints
from minisiem.audit import Actor
from minisiem.health import judge, load_health
from minisiem.keys import list_keys
from minisiem.schema import SchemaError, address, text
from minisiem.schema import time as read_time
from minisiem.search import Query, search
from minisiem.storage import open_database, writing

MOST_BYTES = 16 * 1024  # of a form. The longest one has two passwords and a token
LONGEST_FIELD = 1_000
SHOWN = 100  # rows of a table
WAIT_SECONDS = 10  # for another program that writes. After that, the page says "try it again"
# "alert update" should run every minute. Without it, there are no new alerts.
OLD_UPDATE = timedelta(minutes=10)

LOGINS_PER_MINUTE = 10  # from one network
MOST_LOGINS_WAITING = 20
MOST_NETWORKS = 10_000

HEADERS = {
    "Content-Security-Policy": webpage.POLICY,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",  # or the next user of this computer finds the pages on the disk
    # Not "no-referrer". Then the browser sends "Origin: null" with each form, and we could not see
    # where the form comes from.
    "Referrer-Policy": "same-origin",
}


class Refused(Exception):
    """There is no page. The texts are for the reader, and can be shown to everybody."""

    def __init__(
        self,
        status: int,
        title: str,
        why: str,
        note: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(title)
        self.status = status
        self.title = title
        self.why = why
        self.note = note  # only for the operator
        self.headers = headers


@dataclass(frozen=True)
class Visit:
    """One request that has passed all checks."""

    db: sqlite3.Connection
    user: users.User | None
    token: str  # the secret of his session, from the cookie
    sender: str
    form: dict[str, str]  # or the part of the address after "?"
    now: datetime

    @property
    def actor(self) -> Actor:
        return Actor(self.user.name if self.user else "", self.sender)

    @property
    def reader(self) -> webpage.Reader:
        return webpage.Reader(self.user, csrf_token(self.token))


@dataclass(frozen=True)
class Answer:
    page: str = ""
    status: int = 200
    go_to: str = ""  # another page. After a form, so that "reload" does not send it again
    token: str | None = None  # a new session, or "" to forget the old one


@dataclass(frozen=True)
class Page:
    role: str | None  # who may use it. None: everybody, also without a login
    make: Callable[[Visit], Answer]
    checks_password: bool = False  # this is slow, and needs 64 MB


class Dashboard:
    """The whole web application. uvicorn calls it for each request."""

    def __init__(
        self,
        database: Path,
        names: set[str],
        https: bool,
        complaints: Complaints,
        clock: Callable[[], datetime],
    ) -> None:
        self._database = database
        self._names = names  # what the browser may write into "Host"
        self._scheme = "https" if https else "http"
        # With "__Host-", the browser takes this cookie only over HTTPS, and not from a neighbour
        # such as old.example.com. He could give the reader a session of his own.
        self._cookie = "__Host-minisiem" if https else "minisiem"
        self._complaints = complaints
        self._clock = clock
        # Only one at a time, or 100 logins would need 6 GB. And they do not block the other pages.
        self._password_thread = ThreadPoolExecutor(1)
        self._logins_waiting = 0
        self._buckets: dict[str, Bucket] = {}
        with closing(self._open()) as db:
            alerts.prepare(db)
            users.prepare(db)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive)
        try:
            response = self._respond(await self._answer(request))
        except ClientDisconnect:
            return
        except Refused as refused:
            if refused.note:
                # One name for each kind, or a flood of one kind would hide the others.
                kind = refused.title.lower()
                self._complaints.note(kind, f"refused ({refused.status}): {refused.note}")
            page = webpage.message_page(refused.title, refused.why)
            response = self._respond(Answer(page, refused.status), refused.headers)
        except Exception as error:
            # Never an empty page. It would look as if there was no alert.
            self._complaints.note("broken page", f"cannot show {scope['path']!a}: {error!r}")
            why = "The reason is in the terminal of minisiem. Maybe another program is writing."
            page = webpage.message_page("This page could not be made", why)
            response = self._respond(Answer(page, 500))
        await response(scope, receive, send)

    async def _answer(self, request: Request) -> Answer:
        if request.client is None:
            raise ClientDisconnect  # he was gone before uvicorn could ask Linux who he is
        sender = address(request.client.host)
        self._check_name(request, sender)
        page = PAGES.get((request.method, request.scope["path"]))
        if page is None:
            raise Refused(404, "There is no such page", "Maybe the address is not complete.")
        if request.method == "POST":
            self._check_origin(request, sender)
            form = read_form(await _read_body(request))
        else:
            form = read_form(request.scope["query_string"])
        if page.checks_password:
            return await self._wait_for_password(page, request, form, sender)
        return await asyncio.to_thread(self._make, page, request, form, sender)

    def _check_name(self, request: Request, sender: str) -> None:
        """Only answer if the browser asks for us.

        The attacker has a website, and can change its address in the DNS to 127.0.0.1 while
        somebody reads it. For the browser, the dashboard is then a part of this website, and its
        scripts can read everything ("DNS rebinding"). But the browser still sends the old name.
        """
        names = request.headers.getlist("host")
        if len(names) != 1 or names[0].lower() not in self._names:
            raise Refused(
                421,
                "Wrong address",
                "Use the address that minisiem has printed at the start.",
                f"wrong name {', '.join(names)[:100]!a} (from {sender})",
            )

    def _check_origin(self, request: Request, sender: str) -> None:
        """Only take a form from our own pages.

        For the session, there is also a token in each form. But the login has no session yet, and
        another website could log the reader in with a name that is not his own.
        """
        origins = request.headers.getlist("origin")
        # The "host" is one of our names here, because _check_name() comes first.
        if origins != [f"{self._scheme}://{request.headers['host'].lower()}"]:
            raise Refused(
                403,
                "This form is not from here",
                "Open the dashboard and try it again there.",
                f"a form from {', '.join(origins)[:100]!a} (from {sender})",
            )

    async def _wait_for_password(
        self, page: Page, request: Request, form: dict[str, str], sender: str
    ) -> Answer:
        self._slow_down(sender)
        if self._logins_waiting >= MOST_LOGINS_WAITING:
            raise Refused(503, "Too many logins", "Try it again in a minute.", "too many logins")
        self._logins_waiting += 1
        try:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(
                self._password_thread, self._make, page, request, form, sender
            )
        finally:
            self._logins_waiting -= 1

    def _slow_down(self, sender: str) -> None:
        """Refuse somebody who tries many passwords.

        Not by the name of the user. Then everybody could lock everybody out.
        """
        # With IPv6, each customer gets a whole /64 network, with more addresses than he can use.
        is_ipv6 = ip_address(sender).version == 6
        network = str(ip_network((sender, 64), strict=False)) if is_ipv6 else sender
        if network not in self._buckets and len(self._buckets) >= MOST_NETWORKS:
            # Who has so many networks is not stopped by this limit anyway. But he must not fill
            # the memory.
            self._buckets.clear()
        now = time.monotonic()
        bucket = self._buckets.setdefault(network, Bucket(LOGINS_PER_MINUTE, now))
        if seconds := math.ceil(bucket.take(now)):
            raise Refused(
                429,
                "Too many attempts",
                f"Try it again in {seconds} seconds.",
                f"more than {LOGINS_PER_MINUTE} passwords in a minute from {network}",
                {"Retry-After": str(seconds)},
            )

    def _make(self, page: Page, request: Request, form: dict[str, str], sender: str) -> Answer:
        """Check who he is, and make the page. This runs in a thread, with its own connection."""
        now = self._clock()
        token = request.cookies.get(self._cookie, "")
        with closing(self._open()) as db:
            user = users.find_session(db, token, now)
            visit = Visit(db, user, token, sender, form, now)
            if page.role is not None:
                if user is None:
                    return Answer(go_to="/login")
                if not user.may(page.role):
                    what = f"{request.method} {request.scope['path']}"
                    with writing(db, max_bytes=None):
                        audit.write(db, visit.actor, "refused", what, now)
                    why = f"This needs the role {page.role}. Yours is {user.role}."
                    raise Refused(403, "You may not do this", why)
                if request.method == "POST":
                    # Another website can send a form in the name of the reader, but it cannot read
                    # our pages, so it does not know the token. This is called CSRF.
                    given = form.get("csrf", "").encode()
                    if not hmac.compare_digest(given, csrf_token(token).encode()):
                        why = "Go back, load the page again, and send it once more."
                        raise Refused(403, "This form is too old", why, f"no token (from {sender})")
            return page.make(visit)

    def _open(self) -> sqlite3.Connection:
        db = open_database(self._database)
        db.execute(f"PRAGMA busy_timeout = {WAIT_SECONDS * 1000}")
        return db

    def _respond(self, answer: Answer, headers: dict[str, str] | None = None) -> Response:
        # Only ASCII, so a browser cannot read it with a wrong encoding. And this never fails.
        body = answer.page.encode("ascii", "xmlcharrefreplace")
        response = Response(body, answer.status, media_type="text/html")
        response.headers.update({**HEADERS, **(headers or {})})
        if answer.go_to:
            response.status_code = 303
            response.headers["Location"] = answer.go_to
        if answer.token is not None:
            response.set_cookie(
                self._cookie,
                answer.token,
                # Without an age, the browser forgets it when it is closed.
                max_age=None if answer.token else 0,
                secure=self._scheme == "https",
                httponly=True,  # no script can read it
                samesite="strict",  # the browser does not send it if the click was somewhere else
            )
        return response


def csrf_token(session: str) -> str:
    """The token for the forms of a session.

    It is calculated from the secret in the cookie, so nobody has to store it. And it can be on
    every page, because nobody can calculate back.
    """
    return hmac.new(session.encode(), b"csrf", hashlib.sha256).hexdigest()


async def _read_body(request: Request) -> bytes:
    headers = request.headers
    # See _check_headers() in api.py for both.
    if "transfer-encoding" in headers or "content-length" not in headers:
        raise Refused(411, "This form has no length", "Use a normal browser.")
    if int(headers["content-length"]) > MOST_BYTES:
        raise Refused(413, "This form is too long", "Write less.")
    return await request.body()


def read_form(raw: bytes) -> dict[str, str]:
    """Read "number=4&why=done", from a form or from an address."""
    try:
        pairs = parse_qsl(raw.decode("ascii"), keep_blank_values=True, max_num_fields=10)
    except ValueError as error:  # also UnicodeDecodeError
        raise Refused(400, "This form is damaged", "Try it again.") from error
    form = dict(pairs)
    # With two values for one name, two programs could see two different ones.
    if len(form) != len(pairs) or any(len(value) > LONGEST_FIELD for value in form.values()):
        raise Refused(400, "This form is damaged", "Try it again, with a shorter text.")
    return {name: text(value) for name, value in form.items()}


def whole_number(form: dict[str, str], name: str) -> int:
    value = form.get(name, "")
    # Not int() alone. It also takes " 1_0 ". And SQLite has no larger numbers than this.
    if not re.fullmatch(r"[0-9]{1,18}", value):
        raise Refused(400, "This form is damaged", f"{name} must be a number.")
    return int(value)


# --- the pages


def show_login(visit: Visit) -> Answer:
    return Answer(webpage.login_page())


def log_in(visit: Visit) -> Answer:
    form = visit.form
    name, password = form.get("name", ""), form.get("password", "")
    token = users.log_in(visit.db, name, password, visit.now, visit.sender)
    if token is None:
        # Not which of the two. This would tell an attacker which names are right.
        return Answer(webpage.login_page("The name or the password is wrong."), 403)
    if visit.user:
        users.log_out(visit.db, visit.token, visit.now, visit.actor)
    # Always a new secret, and never the one that the browser already had. Maybe somebody else had
    # put it there and waits until it is worth something ("session fixation").
    return Answer(go_to="/", token=token)


def log_out(visit: Visit) -> Answer:
    users.log_out(visit.db, visit.token, visit.now, visit.actor)
    return Answer(go_to="/login", token="")


def show_password(visit: Visit) -> Answer:
    return Answer(webpage.password_page(visit.reader))


def change_password(visit: Visit) -> Answer:
    old, new = visit.form.get("old", ""), visit.form.get("new", "")
    if new != visit.form.get("again"):
        problem = "The new passwords are not the same."
        return Answer(webpage.password_page(visit.reader, problem), 422)
    try:
        token = users.change_password(visit.db, visit.user.name, old, new, visit.now, visit.sender)
    except users.UserError as error:
        return Answer(webpage.password_page(visit.reader, str(error)), 422)
    return Answer(go_to="/", token=token)


def show_alerts(visit: Visit) -> Answer:
    with_closed = visit.form.get("closed") == "yes"
    states = alerts.STATES if with_closed else alerts.STATES[:2]
    found = alerts.list_alerts(visit.db, states, SHOWN)
    counts = alerts.count_alerts(visit.db)
    warnings = _find_warnings(visit.db, visit.now)
    return Answer(webpage.alerts_page(visit.reader, found, counts, with_closed, warnings))


def _find_warnings(db: sqlite3.Connection, now: datetime) -> list[str]:
    """Say why "there is no alert" is maybe not good news."""
    warnings = []
    updated = alerts.last_update(db)
    if updated is None:
        warnings.append("Nobody has ever looked for alerts: 'minisiem alert update' never ran.")
    else:
        last, newer = updated
        # abs(), because a time in the future is wrong too, and must not look like a good sign.
        if abs(now - datetime.fromisoformat(last)) > OLD_UPDATE:
            warnings.append(
                f"Nobody looks for new alerts. The last 'minisiem alert update' was at "
                f"{last[:16].replace('T', ' ')} UTC, and {newer:,} events are newer."
            )
    bad = [name for name, health in load_health(db).items() if judge(health, now).state != "ok"]
    if bad:
        warnings.append(f"Not all sources work. Look at the page 'Sources': {', '.join(bad)}")
    return warnings


def show_alert(visit: Visit) -> Answer:
    db, number = visit.db, whole_number(visit.form, "number")
    try:
        alert = alerts.find_alert(db, number)
    except alerts.AlertError as error:
        raise Refused(404, "There is no such alert", str(error)) from error
    # The newest ones. After 200 failed logins, the last event is the one that worked.
    events = alerts.newest_events_of(db, number, SHOWN)
    history = alerts.read_history(db, number)
    count = alerts.count_events(db, number)
    return Answer(webpage.alert_page(visit.reader, alert, history, events, count))


def change_alert(visit: Visit) -> Answer:
    form = visit.form
    number, seen = whole_number(form, "number"), whole_number(form, "seen")
    state = form.get("state", "")
    if state not in alerts.STATES:
        raise Refused(400, "This form is damaged", "There is no such state.")
    try:
        why = form.get("why", "")
        alerts.change_state(visit.db, number, state, why, visit.now, visit.actor, seen)
    except alerts.AlertError as error:
        raise Refused(409, "Nothing was changed", str(error)) from error
    return Answer(go_to=f"/alert?number={number}")


def show_search(visit: Visit) -> Answer:
    form = visit.form
    if not form:
        return Answer(webpage.search_page(visit.reader, form, None))
    try:
        query = read_query(form)
        # First the entry, and then the search. The events have names and addresses of people, so
        # it must be possible to see who looked for whom.
        given = ", ".join(f"{name}={value}" for name, value in form.items() if value)
        with writing(visit.db, max_bytes=None):
            audit.write(visit.db, visit.actor, "search", given, visit.now)
        result = search(visit.db, query)
    except SchemaError as error:
        page = webpage.search_page(visit.reader, form, None, problem=str(error))
        return Answer(page, 422)
    return Answer(webpage.search_page(visit.reader, form, result.events, result.more))


def read_query(form: dict[str, str]) -> Query:
    # Words, or some words in quotation marks that must be there in this order.
    found = re.findall(r'"([^"]*)"|([^\s"]+)', form.get("words", ""))
    words = [phrase or word for phrase, word in found]
    field, value = form.get("field", "").strip(), form.get("value", "").strip()
    if bool(field) != bool(value):
        # Or he would believe that nobody has this value.
        raise SchemaError("a field needs a value, and a value needs a field")
    where = [(field, value)] if field else []
    since, until = (form.get(name, "").strip() for name in ("since", "until"))
    return Query(
        words,
        where,
        read_time(since) if since else None,
        read_time(until) if until else None,
        SHOWN,
    )


def show_health(visit: Visit) -> Answer:
    sources = {
        name: (health, judge(health, visit.now)) for name, health in load_health(visit.db).items()
    }
    return Answer(webpage.health_page(visit.reader, sources, list_keys(visit.db)))


def show_audit(visit: Visit) -> Answer:
    before = whole_number(visit.form, "before") if "before" in visit.form else 2**63 - 1
    entries = audit.read(visit.db, before, SHOWN + 1)  # one more, to know if there are more
    return Answer(webpage.audit_page(visit.reader, entries[:SHOWN], len(entries) > SHOWN))


def show_people(visit: Visit) -> Answer:
    return Answer(webpage.people_page(visit.reader, users.list_users(visit.db)))


# Everything that this server can do. The role is always written here, so nobody can forget it.
PAGES = {
    ("GET", "/login"): Page(None, show_login),
    ("POST", "/login"): Page(None, log_in, checks_password=True),
    ("POST", "/logout"): Page("viewer", log_out),
    ("GET", "/password"): Page("viewer", show_password),
    ("POST", "/password"): Page("viewer", change_password, checks_password=True),
    ("GET", "/"): Page("viewer", show_alerts),
    ("GET", "/alert"): Page("viewer", show_alert),
    ("POST", "/alert"): Page("analyst", change_alert),
    ("GET", "/search"): Page("viewer", show_search),
    ("GET", "/health"): Page("viewer", show_health),
    ("GET", "/audit"): Page("admin", show_audit),
    ("GET", "/people"): Page("admin", show_people),
}


def names_for(host: str, port: int, name: str | None, https: bool) -> set[str]:
    """Return what a browser can write into "Host" for this server."""
    hosts = {f"[{host}]" if ":" in host else host}
    if ip_address(host).is_loopback:
        hosts.add("localhost")
    if name:
        hosts.add(name.lower())
    names = {f"{each}:{port}" for each in hosts}
    if port == (443 if https else 80):
        names |= hosts  # a browser leaves out the normal port
    return names
