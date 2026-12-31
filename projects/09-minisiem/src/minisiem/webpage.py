"""The pages of the dashboard, as HTML without scripts.

Almost every text here comes from an attacker: user names, commands, messages. If one of them is
<script>...</script>, it must not run in the browser of the analyst. This is called stored XSS, and
here, it could close alerts in his name. Two things stop it:

1. tag() escapes everything that it did not build itself. If somebody forgets a step, the page looks
   ugly, but it stays safe.
2. The Content-Security-Policy tells the browser to run no script at all. It would still hold if
   there was a mistake in 1.
"""

from __future__ import annotations

import json
from base64 import b64encode
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from hashlib import sha256
from html import escape
from itertools import groupby
from urllib.parse import urlencode

from minisiem.alerts import STATES, Alert
from minisiem.audit import Entry
from minisiem.health import Health, Verdict
from minisiem.keys import Key
from minisiem.schema import Event
from minisiem.users import SHORTEST_PASSWORD, User

# Characters of one value. "minisiem search" prints all of them.
LONGEST_VALUE = 1000

_STYLE = """
:root {
  color-scheme: light dark;
  --page: #f4f5f7; --card: #fff; --text: #1b1f24; --quiet: #57606a; --line: #d5dae0;
  --main: #1f6fc4; --value: #eef1f4; --code: #8a4600; --bad: #b3261e; --warn: #8a5a00;
}
@media (prefers-color-scheme: dark) {
  :root { --page: #14171b; --card: #1d2126; --text: #e6e9ed; --quiet: #9aa4af; --line: #343a42;
    --main: #6cb0f5; --value: #2a3038; --code: #f0b37a; --bad: #ff8a80; --warn: #e8b45a; }
}
body { margin: 0 auto; max-width: 75rem; padding: 1rem; background: var(--page);
  color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
nav { display: flex; flex-wrap: wrap; align-items: center; gap: .25rem 1.25rem;
  margin-bottom: 1rem; }
nav b { margin-right: .5rem; }
nav .user { margin-left: auto; color: var(--quiet); }
section { background: var(--card); border: 1px solid var(--line); border-radius: 6px;
  padding: 1rem 1.25rem; margin-bottom: 1rem; overflow-x: auto; }
.alarm { border: 2px solid var(--bad); }
.small { max-width: 24rem; margin: 10vh auto; }
h1 { font-size: 1.35rem; line-height: 1.3; margin: 0 0 .25rem; overflow-wrap: anywhere; }
h2 { font-size: 1.1rem; margin: 0 0 .5rem; }
p { margin: .1rem 0 .5rem; }
.quiet { color: var(--quiet); }
a { color: var(--main); }
table { width: 100%; border-collapse: collapse; font-size: .875rem; }
th { color: var(--quiet); font-weight: normal; text-align: left; }
th, td { border-top: 1px solid var(--line); padding: .35rem .5rem; vertical-align: top; }
thead th { border-top: 0; }
.number { text-align: right; font-variant-numeric: tabular-nums; }
.time { white-space: nowrap; font-variant-numeric: tabular-nums; }
.critical, .high, .open, .stopped, .failing { color: var(--bad); font-weight: 600; }
.medium, .silent, .trouble { color: var(--warn); font-weight: 600; }
/* A value has its own background, so a space at its end can be seen. pre-wrap: HTML joins many
   spaces to one, so two names could look the same. isolate: Arabic letters are written from the
   right, and must not move the text beside them. */
code { background: var(--value); border-radius: 3px; padding: .05rem .25rem;
  font: .8125rem/1.6 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere;
  unicode-bidi: isolate; }
mark { background: none; color: var(--code); }
form { display: flex; flex-wrap: wrap; gap: .75rem; align-items: end; }
nav form { display: inline; }
.small form { flex-direction: column; align-items: stretch; }
label { display: flex; flex-direction: column; font-size: .875rem; color: var(--quiet); }
.wide { flex: 1 1 11rem; }
input { width: 100%; box-sizing: border-box; }
input, select, button { font: inherit; color: var(--text); background: var(--card);
  border: 1px solid var(--quiet); border-radius: 4px; padding: .3rem .5rem; }
button { background: var(--main); border-color: var(--main); color: var(--card); cursor: pointer; }
nav button { background: none; border: 0; padding: 0; color: var(--main);
  text-decoration: underline; }
"""
# The browser accepts only the style with this hash, so nobody can add one either. A form can only
# be sent to this server. The last part means that no other page can show this one inside of it.
# Or it could put a button of its own exactly over ours ("clickjacking").
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode()
POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

_HEAD = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>minisiem</title>
<style>{_STYLE}</style>
</head>
"""


class Html(str):
    """HTML that was built by tag(). All other text counts as hostile."""


def tag(element: str, /, *content: str, **attributes: object) -> Html:
    """Build one element. Its name and the names of the attributes are never from outside."""
    inside = "".join(part if isinstance(part, Html) else escape(part) for part in content)
    # "class" and "for" are words of Python, so they are written class_ and for_ here.
    pairs = [f' {key.rstrip("_")}="{escape(str(value))}"' for key, value in attributes.items()]
    return Html(f"<{element}{''.join(pairs)}>{inside}</{element}>")


def show(value: object) -> Html:
    """Show a value from an event, character for character.

    Some characters are invisible, or change the order of the others (U+202E). Such a character is
    shown as its code, in another color. So nobody can type something that looks the same.
    """
    text = value if isinstance(value, str) else json.dumps(value)
    parts = []
    for is_printable, characters in groupby(text[:LONGEST_VALUE], str.isprintable):
        run = "".join(characters)
        parts.append(run if is_printable else tag("mark", run.encode("unicode_escape").decode()))
    if len(text) > LONGEST_VALUE:
        parts.append(tag("mark", f" and {len(text) - LONGEST_VALUE:,} more characters"))
    return tag("code", *parts)


@dataclass(frozen=True)
class Reader:
    """Who will read this page."""

    user: User
    csrf: str  # goes into each of his forms


# --- pages without a login


def login_page(problem: str = "") -> str:
    return _document(
        tag(
            "section",
            tag("h1", "minisiem"),
            _problem(problem),
            tag(
                "form",
                _input("Name", "name", autocomplete="username", autofocus="", required=""),
                _password("Password", "password", "current-password"),
                tag("button", "Log in"),
                method="post",
                action="/login",
            ),
            class_="small",
        )
    )


def message_page(title: str, text: str) -> str:
    link = tag("p", tag("a", "To the alerts", href="/"))
    return _document(tag("section", tag("h1", title), tag("p", text), link, class_="small"))


# --- pages with a login


def alerts_page(
    reader: Reader,
    found: Sequence[Alert],
    counts: Mapping[str, int],
    with_closed: bool,
    warnings: Sequence[str],
) -> str:
    rows = [
        (
            tag("a", f"{alert.id}", href=f"/alert?number={alert.id}"),
            tag("span", alert.state, class_=alert.state),
            tag("span", alert.level, class_=alert.level),
            alert.events,
            _time(alert.last_seen),
            tag("div", f"{alert.title} ", _fields(alert.subject)),
        )
        for alert in found
    ]
    states = STATES if with_closed else STATES[:2]
    hidden = sum(counts.get(state, 0) for state in states) - len(rows)
    other = (
        tag("a", "Without the closed ones", href="/")
        if with_closed
        else tag("a", "With the closed ones", href="/?closed=yes")
    )
    summary = ", ".join(f"{counts.get(state, 0):,} {state}" for state in STATES)
    return _page(
        reader,
        *(tag("section", tag("p", warning), class_="alarm") for warning in warnings),
        tag(
            "section",
            tag("h1", "Alerts"),
            tag("p", f"{summary}. ", other, class_="quiet"),
            _table(("Alert", "State", "Level", "Events", "Last seen (UTC)", "What"), rows),
            _problem(f"{hidden:,} more are not shown here, but in 'alert list'." if hidden else ""),
        ),
    )


def alert_page(
    reader: Reader,
    alert: Alert,
    history: Sequence[tuple[str, str, str, str]],
    events: Sequence[Event],
    still_there: int,
) -> str:
    searches = [
        tag("p", _search_link(name, value), " ", show(value))
        for name, value in alert.subject.items()
        if value is not None
    ]
    facts = (
        f"{alert.events:,} events, from {_time(alert.first_seen)} to {_time(alert.last_seen)} UTC. "
        f"{' '.join(alert.techniques)}"
    )
    notes = []
    if len(events) < still_there:
        notes.append(f"The newest {len(events):,}. 'minisiem alert show {alert.id}' prints all.")
    if still_there < alert.events:
        notes.append(f"'prune' has deleted {alert.events - still_there:,}.")
    return _page(
        reader,
        tag(
            "section",
            tag("h1", f"Alert {alert.id}: {alert.title}"),
            tag(
                "p",
                tag("span", alert.state, class_=alert.state),
                ", ",
                tag("span", alert.level, class_=alert.level),
            ),
            tag("p", facts, class_="quiet"),
            *searches,
        ),
        _state_form(reader, alert) if reader.user.may("analyst") else Html(),
        tag(
            "section",
            tag("h2", "What happened to this alert"),
            _table(
                ("Time (UTC)", "State", "Who", "Why"),
                [(_time(time), state, who, show(why)) for time, state, why, who in history],
            ),
        ),
        tag(
            "section",
            tag("h2", "Events"),
            tag("p", " ".join(notes), class_="quiet"),
            _events(events),
        ),
    )


def _state_form(reader: Reader, alert: Alert) -> Html:
    others = [tag("option", state) for state in STATES if state != alert.state]
    return tag(
        "section",
        _form(
            reader,
            "/alert",
            tag("label", "New state", tag("select", *others, name="state")),
            _input("Why? Necessary for 'closed'", "why", class_="wide", maxlength=500),
            tag("button", "Save"),
            number=alert.id,
            seen=alert.events,
        ),
    )


def search_page(
    reader: Reader,
    form: Mapping[str, str],
    events: Sequence[Event] | None,
    more: bool = False,
    problem: str = "",
) -> str:
    def field(title: str, name: str, example: str) -> Html:
        value = form.get(name, "")
        return _input(title, name, class_="wide", value=value, placeholder=example)

    result = Html()
    if events is not None:
        note = "There are more. These are the newest." if more else f"{len(events):,} events."
        result = tag("section", tag("p", note, class_="quiet"), _events(events))
    return _page(
        reader,
        tag(
            "section",
            tag("h1", "Search"),
            _problem(problem),
            tag(
                "form",
                field("Words", "words", 'curl "failed password" fail*'),
                field("Field", "field", "source.ip"),
                field("with exactly this value", "value", "192.0.2.1"),
                field("From", "since", "2026-12-30T08:00:00Z"),
                field("Until", "until", "2026-12-30T09:00:00Z"),
                tag("button", "Search"),
                action="/search",
            ),
        ),
        result,
    )


def health_page(
    reader: Reader, sources: Mapping[str, tuple[Health, Verdict]], keys: Sequence[Key]
) -> str:
    rows = [
        (
            name,
            tag("span", verdict.state, class_=verdict.state),
            health.stored,
            health.refused,
            health.lost,
            _time(health.last_event) or "never",
            verdict.why,
        )
        for name, (health, verdict) in sources.items()
    ]
    titles = ("Source", "State", "Stored", "Refused", "Lost", "Last event (UTC)", "Why")
    programs = [(key.name, key.stored, _time(key.last_event) or "never") for key in keys]
    return _page(
        reader,
        tag("section", tag("h1", "Sources of 'collect'"), _table(titles, rows)),
        tag(
            "section",
            tag("h2", "Programs that use 'serve'"),
            _table(("Key", "Stored", "Last event (UTC)"), programs),
        ),
    )


def audit_page(reader: Reader, entries: Sequence[Entry], more: bool) -> str:
    rows = [
        (
            f"{entry.id}",
            _time(entry.time),
            entry.who or "nobody",
            entry.sender or "terminal",
            entry.action,
            show(entry.detail) if entry.detail else "",
        )
        for entry in entries
    ]
    older = tag("a", "Older entries", href=f"/audit?before={entries[-1].id}") if more else Html()
    return _page(
        reader,
        tag(
            "section",
            tag("h1", "Who did what"),
            _table(("Entry", "Time (UTC)", "Who", "From", "What", "Details"), rows),
            older,
        ),
    )


def people_page(reader: Reader, users: Sequence[User]) -> str:
    rows = [
        (user.name, user.role, _time(user.last_login) or "never", _time(user.created))
        for user in users
    ]
    return _page(
        reader,
        tag(
            "section",
            tag("h1", "Who may use this dashboard"),
            tag("p", "Only 'minisiem user' in the terminal can change this.", class_="quiet"),
            _table(("Name", "Role", "Last login (UTC)", "Created (UTC)"), rows),
        ),
    )


def password_page(reader: Reader, problem: str = "") -> str:
    return _page(
        reader,
        tag(
            "section",
            tag("h1", "Change your password"),
            tag("p", f"At least {SHORTEST_PASSWORD} characters. Some random words are good."),
            _problem(problem),
            _form(
                reader,
                "/password",
                _password("Old password", "old", "current-password"),
                _password("New password", "new", "new-password"),
                _password("New password again", "again", "new-password"),
                tag("button", "Save"),
            ),
            tag("p", "This logs you out everywhere else.", class_="quiet"),
            class_="small",
        ),
    )


# --- parts


def _page(reader: Reader, *parts: Html) -> str:
    links = [("Alerts", "/"), ("Search", "/search"), ("Sources", "/health")]
    if reader.user.may("admin"):
        # Without the link, the page is not protected. The table PAGES in dashboard.py does this.
        links += [("Audit log", "/audit"), ("People", "/people")]
    navigation = tag(
        "nav",
        tag("b", "minisiem"),
        *(tag("a", title, href=address) for title, address in links),
        tag("span", f"{reader.user.name} ({reader.user.role})", class_="user"),
        tag("a", "Password", href="/password"),
        _form(reader, "/logout", tag("button", "Log out")),
    )
    return _document(navigation, *parts)


def _document(*parts: Html) -> str:
    return _HEAD + tag("body", *parts) + "\n</html>\n"


def _form(reader: Reader, address: str, *content: Html, **hidden: object) -> Html:
    """A form that changes something. Each one has the token that stops CSRF."""
    values = {"csrf": reader.csrf, **hidden}
    fields = [_void("input", type="hidden", name=name, value=values[name]) for name in values]
    return tag("form", *fields, *content, method="post", action=address)


def _input(title: str, name: str, class_: str = "", **attributes: object) -> Html:
    return tag("label", title, _void("input", name=name, **attributes), class_=class_)


def _password(title: str, name: str, autocomplete: str) -> Html:
    return _input(title, name, type="password", autocomplete=autocomplete, required="")


def _void(element: str, /, **attributes: object) -> Html:
    """An element without an end, such as <input>."""
    return Html(tag(element, **attributes).removesuffix(f"</{element}>"))


def _problem(text: str) -> Html:
    return tag("p", tag("strong", text)) if text else Html()


# The style of a column, found by its title.
_NUMBERS = dict.fromkeys(("Events", "Stored", "Refused", "Lost"), "number")


def _table(titles: Sequence[str], rows: Iterable[Sequence[object]]) -> Html:
    def line(name: str, cells: Sequence[object]) -> Html:
        parts = []
        for title, cell in zip(titles, cells, strict=True):
            text = f"{cell:,}" if isinstance(cell, int) else cell
            style = _NUMBERS.get(title, "time" if "(UTC)" in title else "text")
            parts.append(tag(name, text, class_=style))
        return tag("tr", *parts)

    body = [line("td", row) for row in rows]
    if not body:
        return tag("p", "None.")
    return tag("table", tag("thead", line("th", titles)), tag("tbody", *body))


def _events(events: Iterable[Event]) -> Html:
    rows = []
    for event in events:
        others = {name: value for name, value in event.items() if name != "@timestamp"}
        rows.append((_time(event["@timestamp"]), _fields(others)))
    return _table(("Time (UTC)", "Event"), rows)


def _fields(fields: Mapping[str, object]) -> Html:
    parts = [part for name, value in fields.items() for part in (f"{name} ", show(value), " ")]
    return tag("span", *parts)


def _search_link(name: str, value: object) -> Html:
    # urlencode, or a "&" in a user name would begin the next field of the address.
    address = "/search?" + urlencode({"field": name, "value": value})
    return tag("a", f"All events with this {name}", href=address)


def _time(time: str) -> str:
    return time[:19].replace("T", " ")
