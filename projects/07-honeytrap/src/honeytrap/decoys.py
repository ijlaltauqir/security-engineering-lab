"""The answers of the HTTP trap, which request gets which one, and what it wanted.

All answers are written here, before the first attacker comes. A request can only choose one of
them. So nothing that a client sends is ever executed, opened, or sent back.
"""

from __future__ import annotations

from dataclasses import dataclass
from email.utils import formatdate
from http import HTTPStatus
from urllib.parse import unquote

BAIT = "{bait}"  # in a body, this is where the false password goes


@dataclass(frozen=True)
class Answer:
    status: int
    body: str
    content_type: str = "text/html"
    header: str = ""  # one more line, if this answer needs it

    def encode(self, bait: str, with_body: bool = True) -> bytes:
        body = self.body.replace(BAIT, bait).encode()
        head = (
            f"HTTP/1.1 {self.status} {HTTPStatus(self.status).phrase}\r\n"
            # Without a version. This is a normal setting of nginx, so nobody is surprised.
            "Server: nginx\r\n"
            f"Date: {formatdate(usegmt=True)}\r\n"
            f"Content-Type: {self.content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"{self.header}"
            "Connection: close\r\n\r\n"
        ).encode()
        return head + body if with_body else head


def _error_page(status: int, header: str = "") -> Answer:
    title = f"{status} {HTTPStatus(status).phrase}"
    page = f"""<html>
<head><title>{title}</title></head>
<body>
<center><h1>{title}</h1></center>
<hr><center>nginx</center>
</body>
</html>
"""
    return Answer(status, page, header=header)


def _login_page(status: int, message: str = "") -> Answer:
    # "noindex" keeps the page out of search engines. A real person should not find it and try
    # a real password. The form has no address, so the browser sends it to where it came from.
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex">
<title>Sign in</title>
</head>
<body>
<h1>Sign in</h1>
{message}<form method="post">
<p><label>User name <input name="username" autocomplete="off"></label></p>
<p><label>Password <input name="password" type="password" autocomplete="off"></label></p>
<p><button>Sign in</button></p>
</form>
</body>
</html>
"""
    return Answer(status, page)


BAD_REQUEST = _error_page(400)
NOT_FOUND = _error_page(404)
NOT_ALLOWED = _error_page(405)
ASK_BASIC = _error_page(401, 'WWW-Authenticate: Basic realm="Manager"\r\n')
LOGIN = _login_page(200)
LOGIN_FAILED = _login_page(403, "<p>Wrong user name or password.</p>\n")
ROBOTS = Answer(200, "User-agent: *\nDisallow: /\n", "text/plain")
GIT_HEAD = Answer(200, "ref: refs/heads/main\n", "text/plain")
GIT_CONFIG = Answer(
    200,
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n",
    "text/plain",
)
ENV = Answer(
    200,
    "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_DATABASE=shop\nDB_USERNAME=shop\n"
    f"DB_PASSWORD={BAIT}\n",
    "text/plain",
)

# What exists on this server. Everything else is a 404. A server that has every page is easy to
# recognise: at first, nmap found 323 admin pages here.
PAGES = {
    "/": LOGIN,
    "/login": LOGIN,
    "/admin": LOGIN,
    "/wp-login.php": LOGIN,
    "/phpmyadmin": LOGIN,
    "/manager/html": ASK_BASIC,
    "/robots.txt": ROBOTS,
    "/.git/HEAD": GIT_HEAD,
    "/.git/config": GIT_CONFIG,
    "/.env": ENV,
}

# What a request wants, and the words that show it. The first line that fits counts, so an attack
# is above the harmless name that it can contain.
PROBES = (
    # "%2e" is a dot. It is decoded once before, so here it was encoded twice, to hide it.
    ("traversal", ("../", "..\\", "%2e", "/etc/passwd")),
    ("exploit", ("eval-stdin.php", "/cgi-bin/", "/shell", "invokefunction", "${jndi:")),
    ("env", ("/.env",)),
    ("git", ("/.git",)),
    ("secrets", ("/.aws", "/.ssh", "/id_rsa", "/.ht", "/wp-config", "/config.php")),
    ("backup", (".sql", ".zip", ".tar", ".tgz", ".bak", ".old")),
    ("wordpress", ("/wp-", "/xmlrpc.php")),
    ("database", ("/phpmyadmin", "/pma", "/adminer", "/mysql")),
    ("tomcat", ("/manager/",)),
    ("router", ("/hnap1", "/boaform", "/gponform", "/setup.cgi", "/luci")),
    ("server", ("/server-status", "/actuator", "/solr", "/jenkins", "/console")),
    ("crawler", ("/robots.txt", "/favicon.ico", "/sitemap.xml", "/.well-known/")),
    ("login", ("/login", "/signin", "/admin")),
)


def classify(method: str, target: str) -> str:
    """Say in one word what the request wants. This is only for the log."""
    # Attackers also write /.%65nv and /.ENV. For some servers, both are the same file.
    text = unquote(target).lower()
    if method == "CONNECT" or text.startswith(("http://", "https://")):
        return "proxy"  # "please get this page of another server for me"
    if not target.startswith("/"):
        return "malformed"
    for kind, words in PROBES:
        # In the whole target and not only in the path, because /?file=../../x is an attack too.
        if any(word in text for word in words):
            return kind
    return "home" if text.partition("?")[0] == "/" else "other"


def answer_for(method: str, target: str) -> Answer:
    if not target.startswith("/"):
        return BAD_REQUEST
    if method not in ("GET", "HEAD", "POST"):
        return NOT_ALLOWED
    path = unquote(target.partition("?")[0]).rstrip("/")
    page = PAGES.get(path or "/", NOT_FOUND)
    return LOGIN_FAILED if method == "POST" and page is LOGIN else page
