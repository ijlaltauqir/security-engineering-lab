"""Turn the result into a report as text or JSON. The HTML page is built in webpage.py.

A report can be saved and read much later by somebody else. So it always says if the whole log
was understood, and with which limits. Without that, "No attack found" would mean nothing.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta

from loghunter import __version__
from loghunter.detect import TECHNIQUES, Alert, Limits, Rule, Severity
from loghunter.reader import Summary
from loghunter.sshd import Event

# An attacker can try a million names. A report shows the ones tried most, and counts all.
MAX_NAMES = 10
# Longer text from the log is cut. An attacker could fill a line of the terminal with spaces,
# so that the rest of the name stands in the next line and looks like a line of the report.
MAX_LENGTH = 40

MEANING = {
    Severity.CRITICAL: "logged in",
    Severity.HIGH: "found a right password, only the second factor was missing",
    Severity.MEDIUM: "found no right password, but tried an account that exists",
    Severity.LOW: "tried only accounts that cannot log in",
}

# A label, and one or more lines that belong to it. Text and HTML both print these.
Fact = tuple[str, list[str]]


@dataclass(frozen=True)
class Report:
    log: str  # name of the file
    created: datetime
    limits: Limits
    summary: Summary
    alerts: list[Alert]
    hidden: int  # attacks from the allowlist


def make_report(
    log: str, created: datetime, limits: Limits, summary: Summary, found: list[Alert]
) -> Report:
    """Put the worst attack first, and count the allowed ones instead of showing them.

    In the order of time, an attacker could start a thousand harmless attacks first, and the
    one that worked would be far down where nobody reads.
    """
    order = list(Severity)
    alerts = [alert for alert in found if not alert.allowed]
    alerts.sort(key=lambda alert: order.index(alert.severity))
    return Report(log, created, limits, summary, alerts, hidden=len(found) - len(alerts))


def as_text(report: Report) -> str:
    parts = [text_summary(report)]
    for alert in report.alerts:
        title = f"{alert.severity.upper()}  {alert.source}  {MEANING[alert.severity]}"
        parts.append(_text_block(title, facts_of_alert(alert)))
    return "\n\n".join(parts)


def text_summary(report: Report) -> str:
    return _text_block(headline(report), facts_of_report(report))


def _text_block(title: str, facts: list[Fact]) -> str:
    lines = [title]
    for label, values in facts:
        for value in values:
            lines.append(f"  {label:<9}  {value}")
            label = ""  # the label stands only in front of its first line
    return "\n".join(lines)


def as_json(report: Report) -> str:
    """One object and not one line per alert: if the file is cut off, it is not valid JSON."""
    summary, limits = report.summary, report.limits
    return json.dumps(
        {
            "log": report.log,
            "created": report.created.isoformat(timespec="seconds"),
            "complete": summary.complete,
            "lines": {
                "all": summary.lines,
                "login_events": summary.events,
                "other_sshd": summary.other_sshd,
                "other_programs": summary.other,
                "bad": summary.bad,
            },
            "problems": [{"line": line, "reason": reason} for line, reason in summary.problems],
            "limits": {
                "window_minutes": _minutes(limits.window),
                "failures": limits.failures,
                "accounts": limits.accounts,
                "quiet_minutes": _minutes(limits.quiet),
            },
            "hidden_by_allowlist": report.hidden,
            "alerts": [_alert_as_dict(alert) for alert in report.alerts],
        },
        indent=2,
    )


def _alert_as_dict(alert: Alert) -> dict[str, object]:
    return {
        "severity": alert.severity,
        "source": str(alert.source),
        "rules": {rule: TECHNIQUES[rule] for rule in _in_order(alert.rules)},
        "first": alert.first.time.isoformat(),
        "last": alert.last.time.isoformat(),
        "first_line": alert.first.line,  # where to find the evidence
        "last_line": alert.last.line,
        "failures": alert.failures,
        "accounts": len(alert.users),
        "users": [user for user, _ in alert.users.most_common(MAX_NAMES)],
        # Never shortened. These are the accounts that need help now.
        "logins": [
            {
                "user": login.user,
                "kind": login.kind,
                "time": login.time.isoformat(),
                "line": login.line,
            }
            for login in alert.logins.values()
        ],
        "hosts": sorted(alert.hosts),
    }


def headline(report: Report) -> str:
    """The result in one sentence. It never says "no attack" about a log it could not read."""
    counts = Counter(alert.severity for alert in report.alerts)
    levels = ", ".join(f"{level} {counts[level]:,}" for level in Severity if counts[level])
    found = f"Attacks found: {len(report.alerts):,} ({levels})"
    if report.summary.complete:
        return found if report.alerts else "No attack found"
    gap = "INCOMPLETE, a part of the log was not understood"
    return f"{gap}. {found}, maybe more" if report.alerts else f"{gap}. An attack may be missing"


def facts_of_report(report: Report) -> list[Fact]:
    limits = report.limits
    return [
        # Not cut like a user name: the person who runs loghunter typed this path.
        ("log", [json.dumps(report.log)]),
        ("read", describe(report.summary)),
        ("created", [f"{_utc(report.created)}, by loghunter {__version__}"]),
        (
            "limits",
            [
                f"failures {limits.failures:,}, accounts {limits.accounts:,}, "
                f"window {_minutes(limits.window):,} min, quiet {_minutes(limits.quiet):,} min"
            ],
        ),
        ("allowlist", [f"attacks hidden {report.hidden:,}"]),
    ]


def facts_of_alert(alert: Alert) -> list[Fact]:
    tried = [f"{count:,} x {quote(user)}" for user, count in alert.users.most_common(MAX_NAMES)]
    facts = [
        ("rules", [f"{rule} ({TECHNIQUES[rule]})" for rule in _in_order(alert.rules)]),
        ("first", [_place(alert.first)]),
        ("last", [_place(alert.last)]),
        ("servers", _shorten([quote(host) for host in sorted(alert.hosts)], len(alert.hosts))),
        ("failures", [f"{alert.failures:,}, accounts {len(alert.users):,}"]),
        ("tried", _shorten(tried, len(alert.users))),
    ]
    if alert.logins:
        # Never shortened, as in the JSON.
        logins = [
            f"{_place(login)}, {login.kind} {quote(login.user)}" for login in alert.logins.values()
        ]
        facts.append(("logins", logins))
    return facts


def describe(summary: Summary) -> list[str]:
    """Say what happened to all lines of the log."""
    lines = [
        f"lines {summary.lines:,}, login events {summary.events:,}, "
        f"other from sshd {summary.other_sshd:,}, other programs {summary.other:,}, "
        f"bad {summary.bad:,}"
    ]
    if summary.bad:
        lines.append("the result is incomplete, because of bad lines:")
        lines += [f"line {number}: {reason}" for number, reason in summary.problems]
        if summary.bad > len(summary.problems):
            lines.append(f"and {summary.bad - len(summary.problems):,} more")
    elif not summary.complete:
        lines.append("nothing from sshd. Is this the right log?")
    return lines


def quote(text: str) -> str:
    """Make text from the log safe to show. An attacker may have written it.

    JSON has only ASCII, so terminal codes, line breaks and characters that turn the text
    around become visible, such as \\u202e. The quotes show where the text begins and ends:
    without them, one account named "root, admin" would look like two.
    """
    quoted = json.dumps(text)
    return quoted if len(quoted) <= MAX_LENGTH else quoted[:MAX_LENGTH] + "..."


def _shorten(values: list[str], total: int) -> list[str]:
    shown = values[:MAX_NAMES]
    return [*shown, f"and {total - len(shown):,} more"] if total > len(shown) else shown


def _in_order(rules: Iterable[Rule]) -> list[Rule]:
    return [rule for rule in Rule if rule in rules]  # a set has no order of its own


def _place(event: Event) -> str:
    return f"{_utc(event.time)}, line {event.line:,}"


def _utc(time: datetime) -> str:
    return f"{time:%Y-%m-%d %H:%M:%S} UTC"


def _minutes(time: timedelta) -> int:
    return time // timedelta(minutes=1)
