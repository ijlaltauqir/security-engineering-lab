"""The report as one HTML page, without scripts, other files or network access.

Nearly every text in it was written by an attacker: the name of the file, the names of the
functions, the addresses. A text such as <script>...</script> would run in the browser of the
analyst (stored XSS). Two things stop it here:

1. tag() makes everything harmless that it did not build itself. If somebody forgets a step, the
   page looks ugly, but it stays safe.
2. The Content-Security-Policy tells the browser to run no script and to load nothing. It would
   still hold if there was a mistake in 1.
"""

from __future__ import annotations

import re
import time
from base64 import b64encode
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from html import escape

from peek import __version__
from peek.entropy import HIGH
from peek.report import Report, describe, make_harmless, printable
from peek.score import MAXIMUM, Score

# A page with 100,000 files would stop the browser. The ones with the highest score are shown.
MOST_FILES = 500
MOST_STRINGS = 1000  # of one file, with the option --strings
LEVELS = ("high", "unknown", "medium", "low", "nothing found")  # in this order on the page

_STYLE = """
:root {
  color-scheme: light dark;
  --page: #f4f5f7; --card: #fff; --text: #1b1f24; --quiet: #57606a; --line: #d5dae0;
  --high: #b3261e; --medium: #9a5b00; --low: #57606a; --bar: #257de0;
}
@media (prefers-color-scheme: dark) {
  :root { --page: #14171b; --card: #1d2126; --text: #e6e9ed; --quiet: #9aa4af; --line: #343a42;
    --high: #ff7b72; --medium: #e3a03c; --low: #9aa4af; --bar: #338ced; }
}
body { margin: 0 auto; max-width: 64rem; padding: 1.5rem 1rem; background: var(--page);
  color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
header, section, article { background: var(--card); border: 1px solid var(--line);
  border-radius: 6px; padding: 1rem 1.25rem; margin-bottom: 1rem; overflow-x: auto; }
h1 { font-size: 1.4rem; margin: 0 0 .5rem; }
h2 { font-size: 1.1rem; margin: 0 0 .5rem; overflow-wrap: anywhere; }
p { margin: 0 0 .5rem; }
a { color: inherit; }
table { border-collapse: collapse; width: 100%; }
th, td { border-top: 1px solid var(--line); padding: .35rem .75rem .35rem 0; text-align: left;
  vertical-align: top; }
th { color: var(--quiet); font-weight: normal; font-size: .875rem; border: 0;
  white-space: nowrap; }
td.points, td.level { white-space: nowrap; width: 1%; font-variant-numeric: tabular-nums; }
td.points { text-align: right; }
/* A long name of a file must not make the page wider. */
td.long { overflow-wrap: anywhere; min-width: 9rem; }
.high, .unknown { color: var(--high); font-weight: 600; }
.medium { color: var(--medium); font-weight: 600; }
.low, .quiet { color: var(--quiet); }
/* pre-wrap: HTML joins many spaces to one, so two different names could look the same. */
dl { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1.25rem; margin: .5rem 0 0;
  font: .8125rem/1.5 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
dt { grid-column: 1; color: var(--quiet); }
dd { grid-column: 2; margin: 0; min-width: 0; }
summary { cursor: pointer; margin-top: .75rem; }
svg { display: block; width: 100%; height: 3rem; background: var(--page); }
figure { margin: 1rem 0 0; }
figcaption { color: var(--quiet); font-size: .875rem; }
rect { fill: var(--bar); }
rect.random { fill: var(--high); }
@media (max-width: 40rem) { dl { grid-template-columns: 1fr; } dd { grid-column: 1; } }
"""
# The browser accepts only the style with this hash, so nobody can add one either.
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode()
_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'"
)

# Fixed text only. The policy is valid from its place on, so nothing from a file may come before.
_HEAD = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width">
<title>peek report</title>
<style>{_STYLE}</style>
</head>
"""


class Html(str):
    """HTML that was built by tag(). All other text counts as hostile."""


@dataclass(frozen=True, slots=True)
class Card:
    """What the page needs from one report. A report itself can have a million texts."""

    file: str
    score: Score
    content: Html


def tag(name: str, *content: str, **attributes: object) -> Html:
    """Build one element. Its name and the names of the attributes are never from a file."""
    inside = "".join(part if isinstance(part, Html) else _clean(part) for part in content)
    # "class" is a word of Python, so it is written class_ here.
    pairs = [f' {key.rstrip("_")}="{_clean(str(value))}"' for key, value in attributes.items()]
    return Html(f"<{name}{''.join(pairs)}>{inside}</{name}>\n")


def _clean(text: str) -> str:
    # printable() also stops the characters that turn the text around: photo_\u202egnp.scr
    return escape(printable(text))


def make_card(report: Report) -> Card:
    rows = [
        element
        for label, value in describe(report, MOST_STRINGS)
        for element in (tag("dt", label), tag("dd", value))
    ]
    content = [
        tag("p", _describe_score(report.score), class_=_css(report.score.level)),
        *([_table_of_reasons(report)] if report.score.reasons else []),
        *(tag("p", f"Problem: {make_harmless(it)}", class_="unknown") for it in report.problems),
        *([_draw_entropy(report.parts)] if len(report.parts) > 1 else []),
        tag("details", tag("summary", "The whole report"), tag("dl", *rows)),
    ]
    return Card(report.file, report.score, Html("".join(content)))


def as_html(cards: list[Card], errors: list[tuple[str, str]]) -> str:
    """Write the page. Each error is a file and the reason why there is no report about it."""
    cards = sorted(cards, key=lambda card: (LEVELS.index(card.score.level), -card.score.points))
    shown = list(enumerate(cards[:MOST_FILES], start=1))
    parts = [_header(cards, errors)]
    if errors:
        rows = [
            tag("tr", tag("td", file, class_="long"), tag("td", why, class_="long"))
            for file, why in errors[:MOST_FILES]
        ]
        head = tag("tr", tag("th", "File"), tag("th", "Reason"))
        parts.append(tag("section", tag("h2", "Not read"), tag("table", head, *rows)))
    if shown:
        head = tag("tr", *(tag("th", name) for name in ("Score", "Level", "File", "Reasons")))
        rows = [_overview(number, card) for number, card in shown]
        parts.append(tag("section", tag("h2", "Files"), tag("table", head, *rows)))
    parts += [
        tag("article", tag("h2", f"{number}. {card.file}"), card.content, id=f"file-{number}")
        for number, card in shown
    ]
    page = _HEAD + tag("body", *parts) + "</html>\n"
    # Then it does not matter which letters the terminal or the file system knows.
    return page.encode("ascii", "xmlcharrefreplace").decode("ascii")


def _header(cards: list[Card], errors: list[tuple[str, str]]) -> Html:
    levels = Counter(card.score.level for card in cards)
    counts = [f"{levels[level]:,} {level}" for level in LEVELS if levels[level]]
    if errors:
        counts.insert(0, f"{len(errors):,} not read")
    total = len(cards) + len(errors)
    created = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    parts = [
        tag("h1", "peek report"),
        tag("p", f"{total:,} file{'s' if total > 1 else ''}: {', '.join(counts)}"),
    ]
    if hidden := max(len(cards) - MOST_FILES, 0) + max(len(errors) - MOST_FILES, 0):
        text = f"{hidden:,} files are not on this page. They are in --format json"
        parts.append(tag("p", text, class_="unknown"))
    note = "The score says which file to look at first. It cannot say that a file is harmless."
    parts.append(tag("p", f"{note} Created {created} by peek {__version__}.", class_="quiet"))
    return tag("header", *parts)


def _overview(number: int, card: Card) -> Html:
    reasons = ", ".join(reason.name for reason in card.score.reasons)
    return tag(
        "tr",
        tag("td", str(card.score.points), class_="points"),
        tag("td", card.score.level, class_=f"level {_css(card.score.level)}"),
        tag("td", tag("a", card.file, href=f"#file-{number}"), class_="long"),
        tag("td", reasons),
    )


def _describe_score(score: Score) -> str:
    least = "" if score.complete else "at least "
    return f"{least}{score.points} of {MAXIMUM}, {score.level}"


def _table_of_reasons(report: Report) -> Html:
    rows = []
    for reason in report.score.reasons:
        found = [(it.technique, it.evidence) for it in report.findings if it.rule == reason.name]
        found += [
            (it.technique, ", ".join(it.functions))
            for it in report.capabilities
            if it.action == reason.name
        ]
        evidence = [tag("p", make_harmless(text)) for _, text in found]
        rows.append(
            tag(
                "tr",
                tag("td", str(reason.points), class_="points"),
                tag("td", reason.name),
                tag("td", *evidence, class_="long"),
                tag("td", _link(found[0][0])),
            )
        )
    head = tag("tr", *(tag("th", name) for name in ("Points", "Reason", "Evidence", "ATT&CK")))
    return tag("table", head, *rows)


def _link(technique: str) -> str:
    """The only links that leave this page. The process that read the file could be hijacked."""
    if not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", technique):
        return technique
    path = technique.replace(".", "/")
    return tag("a", technique, href=f"https://attack.mitre.org/techniques/{path}/")


def _draw_entropy(parts: list[float]) -> Html:
    """One bar for each part of the file. A high one is compressed, encrypted or random."""
    bars = [
        tag(
            "rect",
            x=number,
            y=round(8 - part, 2),
            width=0.9,
            height=round(part, 2),
            class_="random" if part >= HIGH else "normal",
        )
        for number, part in enumerate(parts)
    ]
    text = (
        f"Entropy: how random each of the {len(parts)} parts of the file is, from 0 to 8. "
        "Red is compressed, encrypted or random."
    )
    box = {"viewBox": f"0 0 {len(parts)} 8", "preserveAspectRatio": "none", "aria-hidden": "true"}
    return tag("figure", tag("figcaption", text), tag("svg", *bars, **box))


def _css(level: str) -> str:
    return level.split()[0]  # "nothing found" has two words
