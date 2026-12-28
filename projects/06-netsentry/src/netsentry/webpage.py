"""The report as one HTML page with a timeline, without scripts, other files or network access.

The danger is called stored XSS. An attacker asks for a DNS name such as <script>...</script>. It
is saved in the capture, and would run later, in the browser of the person who opens the report.
Two things stop it here:

1. tag() escapes everything that it did not build itself. If somebody forgets a step, the page
   looks ugly, but it stays safe.
2. The Content-Security-Policy tells the browser to run no script and to load nothing. It would
   still hold if there was a mistake in 1.
"""

from __future__ import annotations

import json
from base64 import b64encode
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from html import escape

from netsentry import __version__
from netsentry.alerts import Alert
from netsentry.report import Report, describe_packets, describe_problems, headline, notes

# An attacker can cause thousands of alerts, for example with a false MAC address in every ARP
# message. A page with all of them would stop the browser. The JSON has all of them.
MAX_ALERTS = 100  # of each kind
MAX_LINES = 10  # of one list in an alert

# The timeline is a picture with this width. The browser stretches it to the width of the page.
WIDTH = 1000
SHORTEST_BAR = 5  # an attack of one second in a day would be invisible


@dataclass(frozen=True)
class Kind:
    """How one kind of alert is explained to a person."""

    title: str
    meaning: str
    advice: str
    subject: Callable[[Alert], object]  # who or what it is about
    weight: Callable[[Alert], object]  # if there are too many, the heaviest ones are shown


KINDS = {
    "port_scan": Kind(
        "Port scan",
        "This source asked many ports if they are open, or sent packets that no normal program "
        "sends.",
        "Do you know it? A monitoring system looks the same. If not, close the open ports that "
        "nobody needs.",
        subject=lambda alert: alert["source"],
        weight=lambda alert: (alert["open_total"], sum(alert["probes"].values())),
    ),
    "arp_spoofing": Kind(
        "ARP spoofing",
        "This device says that it has the address of another one, so it can get his packets.",
        "Find the device. With the option --gateway you can be sure who is the real router.",
        subject=lambda alert: alert["suspect"],
        weight=lambda alert: (alert["gets_traffic"] is True, alert["addresses_total"]),
    ),
    "dns_tunnel": Kind(
        "DNS tunnel",
        "More data went to this domain or server than normal DNS questions need.",
        "Look which program on the sources does this. A virus scanner can look the same.",
        subject=lambda alert: alert["domain"] or f"not DNS, to {alert['servers'][0]}",
        weight=lambda alert: alert["bytes"],
    ),
    "beacon": Kind(
        "Beacon",
        "This server is called at regular times, so this is most likely a program.",
        "Look who the server is. Mail programs and monitoring are regular too.",
        subject=lambda alert: f"{alert['source']} to {alert['server']} port {alert['port']}",
        weight=lambda alert: alert["answered"],
    ),
    "cleartext_password": Kind(
        "Cleartext password",
        "Passwords went to this server without encryption. Everybody on the way can read them.",
        "Turn on HTTPS or SFTP there, and then change the passwords.",
        subject=lambda alert: f"{alert['server']} port {alert['port']}",
        weight=lambda alert: alert["logins"],
    ),
}

_STYLE = """
:root {
  color-scheme: light dark;
  --page: #f4f5f7; --card: #fff; --text: #1b1f24; --quiet: #57606a; --line: #d5dae0;
  --bar: #257de0; --bad: #b3261e;
}
@media (prefers-color-scheme: dark) {
  :root { --page: #14171b; --card: #1d2126; --text: #e6e9ed; --quiet: #9aa4af; --line: #343a42;
    --bar: #338ced; --bad: #e5534b; }
}
body { margin: 0 auto; max-width: 60rem; padding: 1.5rem 1rem; background: var(--page);
  color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
header, section, article { background: var(--card); border: 1px solid var(--line);
  border-radius: 6px; padding: 1rem 1.25rem; margin-bottom: 1rem; }
header.incomplete { border: 3px solid var(--bad); }
h1 { font-size: 1.4rem; line-height: 1.3; margin: 0 0 .75rem; }
h2 { font-size: 1.1rem; margin: 0 0 .5rem; overflow-wrap: anywhere; }
p { margin: .1rem 0 .75rem; }
a { color: inherit; }
/* pre-wrap: HTML joins many spaces to one, so two different names could look the same. */
dl { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1.25rem; margin: 0;
  font: .875rem/1.5 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
dt { grid-column: 1; color: var(--quiet); }
dd { grid-column: 2; margin: 0; min-width: 0; }
.row { display: grid; grid-template-columns: 20rem 1fr; gap: 1rem; align-items: center;
  border-top: 1px solid var(--line); padding: .3rem 0; font-size: .875rem; }
.row a { overflow-wrap: anywhere; }
/* The scale stands above the bars and not above the names, so that they fit together. */
.scale { grid-column: -2; display: flex; justify-content: space-between; color: var(--quiet); }
.scale span { flex: 1; font-size: .8rem; }
.scale span:nth-child(2) { text-align: center; }
.scale span:nth-child(3) { text-align: right; }
svg { display: block; width: 100%; height: .9rem; }
rect { fill: var(--bar); }
line { stroke: var(--line); vector-effect: non-scaling-stroke; }
@media (max-width: 40rem) { .row { grid-template-columns: 1fr; gap: .2rem; } }
"""
# The browser accepts only the style with this hash, so nobody can add one either.
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode()
_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'"
)

# Fixed text only. The policy is valid from its place on, so nothing from a capture may come before.
_HEAD = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width">
<title>netsentry report</title>
<style>{_STYLE}</style>
</head>
"""


class Html(str):
    """HTML that was built by tag(). All other text counts as hostile."""


def tag(name: str, *content: str, **attributes: object) -> Html:
    """Build one element. Its name and the names of the attributes are never from a capture."""
    inside = "".join(part if isinstance(part, Html) else escape(part) for part in content)
    # "class" is a word of Python, so it is written class_ here.
    pairs = [f' {key.rstrip("_")}="{escape(str(value))}"' for key, value in attributes.items()]
    return Html(f"<{name}{''.join(pairs)}>{inside}</{name}>\n")


def as_html(report: Report) -> str:
    # In the order of time, because one attack is often the first step of the next one.
    alerts = sorted(choose(report.alerts), key=_times)
    numbered = list(enumerate(alerts, start=1))
    parts = [_header(report, hidden=len(report.alerts) - len(alerts))]
    if numbered:
        start, end = report.summary.first, report.summary.last
        rows = [_row(number, alert, start, end) for number, alert in numbered]
        parts.append(tag("section", tag("h2", "Timeline"), _scale(start, end), *rows))
    parts += [_article(number, alert) for number, alert in numbered]
    return _HEAD + tag("body", *parts) + "</html>\n"


def choose(alerts: list[Alert]) -> list[Alert]:
    """Return at most 100 alerts of each kind, the heaviest ones.

    Not the first ones. Then an attacker could cause 100 small alerts, and hide the big one. And
    not 100 of all kinds together, because it is easy to cause many of one kind.
    """
    chosen = []
    for name, kind in KINDS.items():
        same = [alert for alert in alerts if alert["alert"] == name]
        chosen += sorted(same, key=kind.weight, reverse=True)[:MAX_ALERTS]
    return chosen


def _header(report: Report, hidden: int) -> Html:
    summary = report.summary
    # json.dumps, because the name of a file can have line breaks or broken letters in it.
    facts = {"capture": [json.dumps(report.capture)]}
    if summary.first and summary.last:
        facts["recorded"] = [f"{_utc(summary.first)} to {_utc(summary.last)}"]
    facts["read"] = [describe_packets(report)]
    facts["problems"] = describe_problems(summary)
    facts["notes"] = notes(report)
    if hidden:
        facts["not shown"] = [f"{hidden:,} smaller alerts. They are in the JSON"]
    facts["created"] = [f"{_utc(report.created)}, by netsentry {__version__}"]
    css = "complete" if summary.complete else "incomplete"
    return tag("header", tag("h1", headline(report)), _fact_list(facts), class_=css)


def _scale(start: datetime, end: datetime) -> Html:
    times = start, start + (end - start) / 2, end
    scale = tag("div", *(tag("span", _utc(time)) for time in times), class_="scale")
    return tag("div", scale, class_="row")


def _row(number: int, alert: Alert, start: datetime, end: datetime) -> Html:
    """One line of the timeline: the name of the alert, and a bar from its start to its end."""
    first, last = _times(alert)
    x, width = place(first, last, start, end)
    middle = tag("line", x1=WIDTH / 2, x2=WIDTH / 2, y1=0, y2=10)
    bar = tag("rect", x=x, y=1, width=width, height=8)
    when = tag("title", f"{_utc(first)} to {_utc(last)}")  # shown under the mouse
    box = {"viewBox": f"0 0 {WIDTH} 10", "preserveAspectRatio": "none", "role": "img"}
    return tag(
        "div",
        tag("a", f"{number}. {_name(alert)}", href=f"#alert-{number}"),
        tag("svg", when, middle, bar, **box),
        class_="row",
    )


def place(first: datetime, last: datetime, start: datetime, end: datetime) -> tuple[float, float]:
    """Return where the bar begins, and how long it is."""
    whole = (end - start).total_seconds()
    if not whole:
        return 0, WIDTH  # everything happened in the same moment
    x = WIDTH * (first - start).total_seconds() / whole
    width = max(WIDTH * (last - first).total_seconds() / whole, SHORTEST_BAR)
    # A short bar at the end would be half outside.
    return round(min(x, WIDTH - width), 1), round(width, 1)


def _article(number: int, alert: Alert) -> Html:
    kind = KINDS[alert["alert"]]
    first, last = _times(alert)
    facts = {**alert, "first": _utc(first), "last": _utc(last)}
    del facts["alert"]  # it is in the title
    return tag(
        "article",
        tag("h2", f"{number}. {_name(alert)}"),
        tag("p", f"{kind.meaning} {kind.advice}"),
        # The names are the same as in the JSON, so the README explains both.
        _fact_list({name: show(value) for name, value in facts.items()}),
        id=f"alert-{number}",
    )


def _name(alert: Alert) -> str:
    kind = KINDS[alert["alert"]]
    return f"{kind.title}: {kind.subject(alert)}"


def _fact_list(facts: dict[str, list[str]]) -> Html:
    rows = []
    for name, lines in facts.items():
        if lines:
            rows += [tag("dt", name), *(tag("dd", line) for line in lines)]
    return tag("dl", *rows)


def show(value: object) -> list[str]:
    """Write a value from an alert as lines for a person. Long lists are cut."""
    if isinstance(value, dict):
        parts = [f"{name} {' '.join(show(part)) or 'none'}" for name, part in value.items()]
        return [", ".join(parts)]
    if isinstance(value, list):
        lines = [line for item in value[:MAX_LINES] for line in show(item)]
        more = len(value) - MAX_LINES
        return [*lines, f"and {more:,} more"] if more > 0 else lines
    if isinstance(value, bool):
        return ["yes" if value else "no"]
    return ["unknown" if value is None else str(value)]


def _times(alert: Alert) -> tuple[datetime, datetime]:
    return datetime.fromisoformat(alert["first"]), datetime.fromisoformat(alert["last"])


def _utc(time: datetime) -> str:
    return f"{time:%Y-%m-%d %H:%M:%S} UTC"
