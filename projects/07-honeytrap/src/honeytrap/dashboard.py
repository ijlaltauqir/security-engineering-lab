"""Show the database as web pages, only on this computer and only for reading.

There are real passwords in it, and the file has the mode 0600. A web server would undo this: every
user and every program on this computer can open 127.0.0.1. So the address has a secret in it. It
is also what stops other websites, because the browser of the reader can open 127.0.0.1 for them.
"""

from __future__ import annotations

import hmac
import re
import secrets
import sys
from collections.abc import Callable
from contextlib import closing
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer

from honeytrap import webpage
from honeytrap.database import open_database
from honeytrap.questions import events_of, find_session, newest_sessions, overview

HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": webpage.POLICY,
    "Referrer-Policy": "no-referrer",  # the address has the secret in it
    "Cache-Control": "no-store",  # or the browser would save the passwords on the disk
}

# Everything that a browser can ask for. What does not fit is a 404, and nobody looks at it.
ADDRESS = re.compile(
    r"/(?P<key>[^/]*)/(?P<view>|sessions|session/(?P<session>[0-9a-f]{16}))"
    r"(\?page=(?P<page>[1-9][0-9]{0,8}))?"
)


class Dashboard(ThreadingTCPServer):
    """Threads, because browsers open a second connection and say nothing on it at first.

    This is not the HTTPServer of Python, because that one asks DNS for its own name.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, database: Path, port: int, say: Callable[[str], None]) -> None:
        super().__init__(("127.0.0.1", port), _Request)
        self.database = database
        self.key = secrets.token_urlsafe(32)
        self.say = say
        self.url = f"http://127.0.0.1:{self.server_address[1]}/{self.key}/"

    def find_page(self, address: str) -> str | None:
        """Make the page for this address. None if there is none."""
        match = ADDRESS.fullmatch(address)
        # compare_digest, because "==" is faster if the first letters are wrong already.
        if match is None or not hmac.compare_digest(match["key"].encode(), self.key.encode()):
            return None
        page = int(match["page"] or 1)
        # Opened for each page. So it also works if the database was deleted and made again.
        with closing(open_database(self.database)) as db:
            if match["view"] == "":
                return webpage.overview_page(overview(db))
            if match["view"] == "sessions":
                return webpage.sessions_page(*newest_sessions(db, page), page)
            session = find_session(db, match["session"])
            if session is None:
                return None
            return webpage.session_page(session, *events_of(db, session.id, page), page)

    def handle_error(self, *_: object) -> None:
        # For example, the browser was closed before the answer was there.
        self.say(f"a connection failed: {sys.exception()!r}")


class _Request(BaseHTTPRequestHandler):
    """There is only do_GET. The answer to every other method is an error, from send_error."""

    server: Dashboard
    timeout = 10  # seconds, for a client that says nothing

    def do_GET(self) -> None:
        try:
            page = self.server.find_page(self.path)
        except Exception as error:
            # Never an empty page. It would look as if nobody was here.
            self.server.say(f"cannot show a page: {error!r}")
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR)
            return
        if page is None:
            self.send_error(HTTPStatus.NOT_FOUND)
        else:
            self._answer(HTTPStatus.OK, page)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Python calls this too, for a request that it does not understand.

        Its own page would have a part of the request in it, and not our headers.
        """
        status = HTTPStatus(code)
        self._answer(status, webpage.message_page(f"{code} {status.phrase}", ERRORS.get(code, "")))

    def _answer(self, status: HTTPStatus, page: str) -> None:
        # Only ASCII, so a browser cannot read it with a wrong encoding. And this never fails.
        body = page.encode("ascii", "xmlcharrefreplace")
        self.send_response(status)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """Python would write each address to the terminal, with the secret in it."""


ERRORS = {
    404: "The address has a secret in it, and it is a new one after each start. Use the address "
    "that honeytrap printed.",
    500: "This page could not be made. The reason is in the terminal of honeytrap. If a big log is "
    "stored right now, try again later.",
}
