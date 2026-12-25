"""The report as one HTML page, without scripts, other files or network access.

The danger is called stored XSS. The attacker tries to log in as <img src=x onerror=...>, and
sshd writes this name to the log as it is. The script in it would run later, in the browser of
the admin who opens the report. Two things stop it here:

1. tag() escapes everything that it did not build itself. If somebody forgets a step, the page
   looks ugly, but it stays safe.
2. The Content-Security-Policy tells the browser to run no script and to load nothing. It would
   still hold if there was a mistake in 1.
"""

from __future__ import annotations

from base64 import b64encode
from hashlib import sha256
from html import escape

from loghunter.detect import Alert
from loghunter.report import MEANING, Fact, Report, facts_of_alert, facts_of_report, headline

_STYLE = """
:root {
  color-scheme: light dark;
  --page: #f4f5f7; --card: #fff; --text: #1b1f24; --quiet: #57606a; --line: #d5dae0;
}
@media (prefers-color-scheme: dark) {
  :root { --page: #14171b; --card: #1d2126; --text: #e6e9ed; --quiet: #9aa4af; --line: #343a42; }
}
body { margin: 0 auto; max-width: 56rem; padding: 1.5rem 1rem; background: var(--page);
  color: var(--text); font: 1rem/1.5 system-ui, sans-serif; }
header, article { background: var(--card); border: 1px solid var(--line); border-radius: 6px;
  padding: 1rem 1.25rem; margin-bottom: 1rem; }
h1 { font-size: 1.4rem; line-height: 1.3; margin: 0 0 .75rem; }
h2 { font-size: 1.1rem; margin: 0; overflow-wrap: anywhere; }
p { margin: .1rem 0 .75rem; }
/* pre-wrap: HTML joins many spaces to one, so two different names could look the same. */
dl { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1.25rem; margin: 0;
  font: .875rem/1.5 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
dt { grid-column: 1; color: var(--quiet); }
dd { grid-column: 2; margin: 0; min-width: 0; }
span { display: inline-block; margin-right: .6rem; padding: 0 .5rem; border-radius: 4px;
  color: #fff; font-size: .8rem; line-height: 1.5rem; vertical-align: .1rem; }
.critical span { background: #b3261e; }
.high span { background: #a84300; }
.medium span { background: #7a5c00; }
.low span { background: #59636e; }
header.incomplete { border: 3px solid #b3261e; }
"""
# The browser accepts only the style with this hash, so nobody can add one either.
_STYLE_HASH = b64encode(sha256(_STYLE.encode()).digest()).decode()
_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; form-action 'none'"
)

# Fixed text only. The policy is valid from its place on, so nothing from a log may come before.
_HEAD = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width">
<title>loghunter report</title>
<style>{_STYLE}</style>
</head>
"""


class Html(str):
    """HTML that was built by tag(). All other text counts as hostile."""


def tag(name: str, *content: str, css: str = "") -> Html:
    """Build one element. The name and the css class are never from a log."""
    inside = "".join(part if isinstance(part, Html) else escape(part) for part in content)
    attribute = f' class="{css}"' if css else ""
    return Html(f"<{name}{attribute}>{inside}</{name}>\n")


def as_html(report: Report) -> str:
    header = tag(
        "header",
        tag("h1", headline(report)),
        _fact_list(facts_of_report(report)),
        css="" if report.summary.complete else "incomplete",
    )
    alerts = [_article(alert) for alert in report.alerts]
    return _HEAD + tag("body", header, *alerts) + "</html>"


def _article(alert: Alert) -> Html:
    return tag(
        "article",
        tag("h2", tag("span", alert.severity.upper()), str(alert.source)),
        # Not "the attacker": it can also be a person who forgot the password.
        tag("p", f"This source {MEANING[alert.severity]}."),
        _fact_list(facts_of_alert(alert)),
        css=alert.severity,
    )


def _fact_list(facts: list[Fact]) -> Html:
    rows = []
    for label, values in facts:
        rows += [tag("dt", label), *(tag("dd", value) for value in values)]
    return tag("dl", *rows)
