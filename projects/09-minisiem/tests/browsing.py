"""Start the real dashboard on a free port, and use it like a browser without scripts."""

import re
import threading
from contextlib import closing, contextmanager
from html import unescape
from http.client import HTTPConnection, HTTPSConnection
from types import SimpleNamespace
from urllib.parse import urlencode

from argon2 import PasswordHasher
from samples import NOON

from minisiem import users
from minisiem.api import Complaints
from minisiem.audit import Actor
from minisiem.dashboard import Dashboard, names_for
from minisiem.server import listen, make_server
from minisiem.storage import open_database

OPERATOR = Actor("terminal:root", "")
CSRF = re.compile(r'name="csrf" value="([0-9a-f]{64})"')


def use_fast_hashes(monkeypatch):
    """The real ones need a tenth of a second, and there are hundreds of logins in the tests."""
    monkeypatch.setattr(users, "HASHER", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
    users._nobody.cache_clear()


@contextmanager
def showing(path, tls=None, name=None):
    """Run the dashboard in a thread. There is one user for each role, with the same name."""
    said, clock = [], SimpleNamespace(now=NOON)
    with closing(open_database(path, create=True)) as db, listen("127.0.0.1", 0) as sock:
        passwords = {
            role: users.create_user(db, role, role, NOON, OPERATOR) for role in users.ROLES
        }
        port = sock.getsockname()[1]
        complaints = Complaints(said.append)
        names = names_for("127.0.0.1", port, name, https=bool(tls))
        app = Dashboard(path, names, bool(tls), complaints, lambda: clock.now)
        server = make_server(app, complaints, tls)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]})
        thread.start()
        try:
            yield SimpleNamespace(
                port=port, db=db, said=said, clock=clock, app=app, passwords=passwords, path=path
            )
        finally:
            server.should_exit = True
            thread.join(30)
            assert not thread.is_alive()


class Browser:
    def __init__(self, run, trust=None):
        self.run = run
        self.trust = trust  # the certificate, for HTTPS
        self.host = f"127.0.0.1:{run.port}"
        self.origin = f"http{'s' if trust else ''}://{self.host}"
        self.cookies = {}
        self.csrf = ""

    def send(self, method, path, body=None, without=(), sender="127.0.0.1", **headers):
        """Send one request. Return the status, the page and the headers."""
        everything = {"Host": self.host}
        if self.cookies:
            everything["Cookie"] = "; ".join(f"{key}={self.cookies[key]}" for key in self.cookies)
        if method == "POST":
            everything["Origin"] = self.origin
            everything["Content-Type"] = "application/x-www-form-urlencoded"
        everything |= {name.replace("_", "-"): value for name, value in headers.items()}
        for name in without:
            del everything[name]
        options = {"timeout": 20, "source_address": (sender, 0)}
        if self.trust:
            connection = HTTPSConnection("127.0.0.1", self.run.port, context=self.trust, **options)
        else:
            connection = HTTPConnection("127.0.0.1", self.run.port, **options)
        with closing(connection):
            connection.request(method, path, body, everything)
            answer = connection.getresponse()
            page = answer.read().decode("ascii")
        for cookie in answer.headers.get_all("set-cookie", []):
            name, value = cookie.partition(";")[0].split("=", 1)
            self.cookies[name] = value.strip('"')
            if "max-age=0" in cookie.lower():
                del self.cookies[name]
        if found := CSRF.search(page):
            self.csrf = found[1]
        return SimpleNamespace(status=answer.status, page=page, headers=answer.headers)

    def get(self, path, **options):
        return self.send("GET", path, **options)

    def post(self, path, form=None, csrf=None, **options):
        """Send a form with the token from the last page."""
        token = {"csrf": self.csrf if csrf is None else csrf}
        return self.send("POST", path, urlencode({**token, **(form or {})}), **options)

    def log_in(self, name, password=None, **options):
        password = password or self.run.passwords[name]
        answer = self.post("/login", {"name": name, "password": password}, csrf="", **options)
        if answer.status == 303:
            self.get(answer.headers["location"])  # for the token
        return answer


def words(page):
    """What the reader sees, without the tags."""
    return " ".join(unescape(re.sub(r"<[^>]*>", " ", page.partition("<body>")[2])).split())
