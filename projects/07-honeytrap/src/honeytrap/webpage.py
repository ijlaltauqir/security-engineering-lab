"""The pages of the dashboard, as HTML without scripts.

The danger is called stored XSS. An attacker uses a password such as <script>...</script>. It is
saved in the database, and would run later, in the browser of the person who reads it. Two things
stop it here:

1. tag() escapes everything that it did not build itself. If somebody forgets a step, the page
   looks ugly, but it stays safe.
2. The Content-Security-Policy tells the browser to run no script and to load nothing. It would
   still hold if there was a mistake in 1.
"""

from __future__ import annotations

import json
from base64 import b64encode
from collections.abc import Iterable, Sequence
from datetime import datetime
from hashlib import sha256
from html import escape
from itertools import groupby

from honeytrap.questions import Count, Event, Overview, Session, in_order

# Characters of one value. The log and the database have all of them.
IN_A_LIST = 80
IN_AN_EVENT = 1000

# The picture has these units. The browser stretches it to the width of the page.
BAR = 10
GAP = 2
HEIGHT = 100

# The style of a column, found by its title.
NUMBERS = dict.fromkeys(
    ("Clients", "Times", "Seconds", "Connections", "Logins", "Commands"), "number"
)
COLUMNS = {"Time": "time", "Started": "time", **NUMBERS}

_STYLE = """
:root {
  color-scheme: light dark;
  --page: #f4f5f7; --card: #fff; --text: #1b1f24; --quiet: #57606a; --line: #d5dae0;
  --bar: #257de0; --value: #eef1f4; --code: #8a4600; --bad: #b3261e;
}
@media (prefers-color-scheme: dark) {
  :root { --page: #14171b; --card: #1d2126; --text: #e6e9ed; --quiet: #9aa4af; --line: #343a42;
    --bar: #338ced; --value: #2a3038; --code: #f0b37a; --bad: #e5534b; }
}
body { margin: 0 auto; max-width: 75rem; padding: 1.5rem 1rem; background: var(--page);
  color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
header, section { background: var(--card); border: 1px solid var(--line); border-radius: 6px;
  padding: 1rem 1.25rem; margin-bottom: 1rem; overflow-x: auto; }
.alarm { border: 3px solid var(--bad); }
h1 { font-size: 1.4rem; line-height: 1.3; margin: 0 0 .25rem; overflow-wrap: anywhere; }
h2 { font-size: 1.1rem; margin: 0 0 .5rem; }
p { margin: .1rem 0 .5rem; color: var(--quiet); }
a { color: inherit; }
.tiles { display: flex; flex-wrap: wrap; gap: .5rem 2.5rem; margin-top: .75rem; }
.tiles b { display: block; font-size: 1.6rem; line-height: 1.2; }
.lists { display: grid; grid-template-columns: repeat(auto-fit, minmax(20rem, 1fr)); gap: 1rem;
  margin-bottom: 1rem; }
.lists section { margin: 0; }
table { width: 100%; border-collapse: collapse; font-size: .875rem; }
th { color: var(--quiet); font-weight: normal; text-align: left; }
th, td { border-top: 1px solid var(--line); padding: .3rem .5rem; vertical-align: top; }
thead th { border-top: 0; }
.number { text-align: right; font-variant-numeric: tabular-nums; }
.time { white-space: nowrap; }
/* A hundred accents on one letter cannot be broken into lines. Without this, the password of one
   client would push the numbers of all others out of the picture. */
.lists table { table-layout: fixed; }
.lists .number { width: 3.25rem; }
.lists .text { overflow: hidden; }
/* A value has its own background, so a space at its end can be seen. pre-wrap: HTML joins many
   spaces to one, so two passwords could look the same. isolate: Arabic letters are written from
   the right, and must not move the text beside them. */
code { background: var(--value); border-radius: 3px; padding: .05rem .25rem;
  font: .8125rem/1.6 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere;
  unicode-bidi: isolate; }
mark { background: none; color: var(--code); }
svg { display: block; width: 100%; height: 8rem; }
.bar { fill: var(--bar); }
.space { fill: transparent; }
g:hover .space { fill: var(--line); }
.scale { display: flex; justify-content: space-between; color: var(--quiet); font-size: .8rem; }
summary { color: var(--quiet); font-size: .875rem; margin-top: .5rem; }
"""
# The browser accepts only the style with this hash, so nobody can add one either. The last part
# means that no other page can show this one inside of it.
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode()
POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

_HEAD = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>honeytrap</title>
<style>{_STYLE}</style>
</head>
"""


class Html(str):
    """HTML that was built by tag(). All other text counts as hostile."""


def tag(name: str, *content: str, **attributes: object) -> Html:
    """Build one element. Its name and the names of the attributes are never from a client."""
    inside = "".join(part if isinstance(part, Html) else escape(part) for part in content)
    # "class" is a word of Python, so it is written class_ here.
    pairs = [f' {key.rstrip("_")}="{escape(str(value))}"' for key, value in attributes.items()]
    return Html(f"<{name}{''.join(pairs)}>{inside}</{name}>")


def show(text: str, longest: int) -> Html:
    """Show what a client wrote, character for character.

    Some characters are invisible, or change the order of the others (U+202E). Such a character is
    shown as its code, in another color. So nobody can type something that looks the same.
    """
    parts = []
    for is_printable, characters in groupby(text[:longest], str.isprintable):
        run = "".join(characters)
        parts.append(run if is_printable else tag("mark", run.encode("unicode_escape").decode()))
    if len(text) > longest:
        parts.append(tag("mark", f" and {len(text) - longest:,} more characters"))
    return tag("code", *parts)


def overview_page(data: Overview) -> str:
    if data.first is None or data.last is None:
        return message_page("Nobody was here", "There is no connection in this database yet.")
    tiles = [
        tag("div", tag("b", f"{number:,}"), name.capitalize())
        for name, number in data.totals.items()
    ]
    lists = [
        _list("Passwords", "Password", data.passwords),
        _list("User names", "User name", data.usernames),
        _list("Commands", "Command", data.commands),
        _list("Web addresses", "Address", data.targets),
        _list("Tools, as they say themselves", "Tool", data.tools),
    ]
    parts = [
        tag(
            "header",
            tag("h1", "Who was here?"),
            tag("p", f"From {_time(data.first)} to {_time(data.last)}. All times are UTC."),
            tag("div", *tiles, class_="tiles"),
        ),
        _reused(data.reused),
        _activity(data.step.name, data.activity),
        tag("div", *lists, class_="lists"),
        tag(
            "section",
            tag("h2", "Newest sessions"),
            _sessions(data.sessions),
            tag("p", tag("a", "All sessions", href="sessions")),
        ),
    ]
    return _page(*parts)


def sessions_page(sessions: Sequence[Session], has_more: bool, page: int) -> str:
    return _page(
        tag("header", tag("h1", "All sessions"), tag("p", tag("a", "Overview", href="."))),
        tag("section", _sessions(sessions), _links(page, has_more)),
    )


def session_page(session: Session, events: Sequence[Event], has_more: bool, page: int) -> str:
    facts = (
        f"From {_time(session.started)} to {_time(session.ended)} UTC. "
        f"Traps: {in_order(session.traps)}. Tools, as they say themselves: "
        f"{in_order(session.tools)}. Connections: {session.connections:,}. "
        f"Logins: {session.logins:,}. Commands: {session.commands:,}."
    )
    rows = [
        (_time(event.time), event.name, _details(event.line, session.client), event.connection)
        for event in events
    ]
    return _page(
        tag(
            "header",
            tag("h1", f"What {session.client} did"),
            tag("p", facts),
            tag("p", tag("a", "Overview", href="..")),
        ),
        tag(
            "section",
            _table(("Time", "Event", "Details", "Connection"), rows),
            _links(page, has_more),
        ),
    )


def message_page(title: str, text: str) -> str:
    return _page(tag("header", tag("h1", title), tag("p", text)))


def _page(*parts: Html) -> str:
    return _HEAD + tag("body", *parts) + "\n</html>\n"


def _table(titles: Sequence[str], rows: Iterable[Sequence[object]]) -> Html:
    def line(name: str, cells: Sequence[object]) -> Html:
        parts = []
        for title, cell in zip(titles, cells, strict=True):
            text = f"{cell:,}" if isinstance(cell, int) else cell
            parts.append(tag(name, text, class_=COLUMNS.get(title, "text")))
        return tag("tr", *parts)

    body = [line("td", row) for row in rows]
    return tag("table", tag("thead", line("th", titles)), tag("tbody", *body))


def _list(title: str, what: str, counts: Sequence[Count]) -> Html:
    rows = [(show(count.value, IN_A_LIST), count.clients, count.times) for count in counts]
    content = _table((what, "Clients", "Times"), rows) if rows else tag("p", "None")
    return tag("section", tag("h2", title), content)


def _reused(reused: Sequence[tuple[str, str, str]]) -> Html:
    if not reused:
        return Html()
    return tag(
        "section",
        tag("h2", "A false password came back"),
        tag("p", "Each address gets its own one from /.env. So these clients belong together."),
        _table(
            ("Read by", "Used by", "Password"),
            [(reader, user, show(password, IN_A_LIST)) for reader, user, password in reused],
        ),
        class_="alarm",
    )


def _activity(step: str, bars: Sequence[tuple[str, int]]) -> Html:
    highest = max(clients for _, clients in bars)
    rows = [(name.replace("T", " "), clients) for name, clients in bars]
    picture = []
    for number, (name, clients) in enumerate(rows):
        # At least 1 if somebody was there. Next to a flood, one client would be invisible.
        height = max(HEIGHT * clients // max(highest, 1), 1) if clients else 0
        place = {"x": number * BAR, "width": BAR}
        thin = {"x": number * BAR + GAP / 2, "width": BAR - GAP}
        picture.append(
            tag(
                "g",
                tag("title", f"{name}: {clients:,}"),  # shown under the mouse
                tag("rect", y=0, height=HEIGHT, class_="space", **place),
                tag("rect", y=HEIGHT - height, height=height, class_="bar", **thin),
            )
        )
    box = {
        "viewBox": f"0 0 {len(rows) * BAR} {HEIGHT}",
        "preserveAspectRatio": "none",
        "role": "img",
        "aria-label": "The same numbers are in the table below",
    }
    scale = tag("div", tag("span", rows[0][0]), tag("span", rows[-1][0]), class_="scale")
    return tag(
        "section",
        tag("h2", f"The last {len(rows)} {step}s"),
        tag("p", f"How many clients came in each {step}. The highest bar is {highest:,}."),
        tag("svg", *picture, **box),
        scale,
        tag("details", tag("summary", "As a table"), _table((step.capitalize(), "Clients"), rows)),
    )


def _sessions(sessions: Sequence[Session]) -> Html:
    titles = ("Started", "Client", "Seconds", "Connections", "Logins", "Commands", "Traps", "Tools")
    rows = [
        (
            tag("a", _time(session.started), href=f"session/{session.id}"),
            session.client,
            _seconds(session),
            session.connections,
            session.logins,
            session.commands,
            in_order(session.traps),
            in_order(session.tools),
        )
        for session in sessions
    ]
    return _table(titles, rows)


def _details(line: str, client: str) -> Html:
    """All fields of an event that are not somewhere else in the row."""
    fields = json.loads(line)
    parts = []
    for name, value in fields.items():
        is_known = name in ("time", "event", "id") or (name, value) == ("source", client)
        if value is None or is_known:
            continue
        text = value if isinstance(value, str) else json.dumps(value)
        parts.append(tag("div", f"{name} ", show(text, IN_AN_EVENT)))
    return tag("div", *parts)


def _links(page: int, has_more: bool) -> Html:
    links = []
    if page > 1:
        links.append(tag("a", "Previous page", href=f"?page={page - 1}"))
    if has_more:
        links.append(tag("a", "Next page", href=f"?page={page + 1}"))
    return tag("p", f"Page {page:,}. ", *links)


def _seconds(session: Session) -> int:
    start, end = (datetime.fromisoformat(time) for time in (session.started, session.ended))
    return round((end - start).total_seconds())


def _time(time: str) -> str:
    """2026-12-29T12:00:59.123+00:00 is always in this form in the database."""
    return time[:19].replace("T", " ")
