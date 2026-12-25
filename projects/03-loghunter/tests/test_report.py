import json
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network

import pytest
from events import ATTACKER, OTHER, accepted, event, failed

from loghunter.detect import Limits, detect
from loghunter.reader import Summary
from loghunter.report import MAX_NAMES, as_json, as_text, headline, make_report, quote
from loghunter.sshd import Kind

CREATED = datetime(2026, 1, 3, 8, 0, 0, tzinfo=UTC)
COMPLETE = Summary(events=9)
WITH_GAP = Summary(events=9, bad=1, problems=[(7, "damaged line from sshd")])
WRONG_FILE = Summary(other=9)

# Names that an attacker could try to log in with.
HOSTILE = [
    "\x1b[2J\x1b[31mroot",  # clears the terminal and changes the color
    "root\nCRITICAL  198.51.100.7  logged in",  # looks like a new line of the report
    "root\r\x7f\x08\x00",
    "\u202egpj.exe",  # turns the text around
    "r\u200boot",  # looks the same as root
    "\u0440oot",  # a Cyrillic letter that looks like p
    'root", "admin',  # looks like two names
    "\\u001b",
    "\udcff",  # half of a character, cannot be printed at all
    "<script>alert(1)</script>",
    "</dd></dl></article><h1>No attack found</h1>",
    "<img src=x onerror=alert(1)>",
    "'\" onmouseover=alert(1) x='",
    "&lt;script&gt;",
    "<!--",
    "]]>",
    " " * 60 + "CRITICAL  198.51.100.7  logged in",
    "x" * 2000,
    "",
]
# One attack for each severity.
SEVERITIES = {
    "low": [failed(0, valid_user=False, count=5)],
    "medium": [failed(0, count=5)],
    "high": [failed(0, count=5), event(Kind.PARTIAL, 1)],
    "critical": [failed(0, count=5), accepted(1)],
}


def report(events=(), summary=COMPLETE, limits=None, log="auth.log", allowlist=()):
    limits = limits or Limits()
    found = detect(events, limits, allowlist)
    return make_report(log, CREATED, limits, summary, found)


def brute_force(source=ATTACKER, start=0, **more):
    return [failed(start + i / 10, source=source, **more) for i in range(5)]


def test_the_text_report():
    events = [
        failed(0, line=3),
        failed(1, "admin", line=4, count=4),
        failed(2, "admin", line=5, host="web2"),
        accepted(3, line=9),
    ]
    assert as_text(report(events)) == (
        "Attacks found: 1 (critical 1)\n"
        '  log        "auth.log"\n'
        "  read       lines 9, login events 9, other from sshd 0, other programs 0, bad 0\n"
        "  created    2026-01-03 08:00:00 UTC, by loghunter 0.1.0\n"
        "  limits     failures 5, accounts 5, window 10 min, quiet 60 min\n"
        "  allowlist  attacks hidden 0\n"
        "\n"
        "CRITICAL  203.0.113.7  logged in\n"
        "  rules      brute_force (T1110.001)\n"
        "             login_after_failures (T1078)\n"
        "  first      2026-01-02 10:00:00 UTC, line 3\n"
        "  last       2026-01-02 10:03:00 UTC, line 9\n"
        '  servers    "web1"\n'
        '             "web2"\n'
        "  failures   6, accounts 2\n"
        '  tried      5 x "admin"\n'
        '             1 x "root"\n'
        '  logins     2026-01-02 10:03:00 UTC, line 9, accepted "root"'
    )


def test_the_json_report():
    limits = Limits(timedelta(minutes=20), failures=4, accounts=3, quiet=timedelta(minutes=30))
    assert json.loads(as_json(report(brute_force(line=8), WITH_GAP, limits))) == {
        "log": "auth.log",
        "created": "2026-01-03T08:00:00+00:00",
        "complete": False,
        "lines": {"all": 10, "login_events": 9, "other_sshd": 0, "other_programs": 0, "bad": 1},
        "problems": [{"line": 7, "reason": "damaged line from sshd"}],
        "limits": {"window_minutes": 20, "failures": 4, "accounts": 3, "quiet_minutes": 30},
        "hidden_by_allowlist": 0,
        "alerts": [
            {
                "severity": "medium",
                "source": "203.0.113.7",
                "rules": {"brute_force": "T1110.001"},
                "first": "2026-01-02T10:00:00+00:00",
                "last": "2026-01-02T10:00:24+00:00",
                "first_line": 8,
                "last_line": 8,
                "failures": 5,
                "accounts": 1,
                "users": ["root"],
                "logins": [],
                "hosts": ["web1"],
            }
        ],
    }


def test_json_that_was_cut_off_is_not_valid():
    # With one alert per line, the rest would look like a complete report.
    whole = as_json(report(brute_force()))
    for end in range(len(whole)):
        with pytest.raises(ValueError):
            json.loads(whole[:end])


# What the report claims


@pytest.mark.parametrize(
    ("events", "summary", "expected"),
    [
        ([], COMPLETE, "No attack found"),
        (brute_force(), COMPLETE, "Attacks found: 1 (medium 1)"),
        (
            brute_force(),
            WITH_GAP,
            "INCOMPLETE, a part of the log was not understood. "
            "Attacks found: 1 (medium 1), maybe more",
        ),
        (
            [],
            WITH_GAP,
            "INCOMPLETE, a part of the log was not understood. An attack may be missing",
        ),
    ],
)
def test_the_first_line_says_how_much_is_known(events, summary, expected):
    assert headline(report(events, summary)) == expected
    assert as_text(report(events, summary)).splitlines()[0] == expected


@pytest.mark.parametrize("summary", [WITH_GAP, WRONG_FILE, Summary()])
def test_an_incomplete_log_never_gives_a_clean_report(summary):
    text = as_text(report(summary=summary))
    assert "No attack found" not in text
    assert "INCOMPLETE" in text
    assert json.loads(as_json(report(summary=summary)))["complete"] is False


def test_the_reasons_for_a_gap_are_in_the_report():
    assert "line 7: damaged line from sshd" in as_text(report(summary=WITH_GAP))
    assert "nothing from sshd" in as_text(report(summary=WRONG_FILE))
    many = Summary(bad=1020, problems=[(i, "broken") for i in range(20)])
    assert "and 1,000 more" in as_text(report(summary=many))


def test_limits_that_find_nothing_are_visible():
    # Somebody could set them so high that no attack is ever found.
    text = as_text(report(brute_force(), limits=Limits(failures=1_000_000)))
    assert "No attack found" in text
    assert "failures 1,000,000" in text


def test_an_allowed_attack_is_counted_but_not_shown():
    events = [*brute_force(), *brute_force(OTHER)]
    result = report(events, allowlist=[ip_network(OTHER)])
    assert "Attacks found: 1 " in as_text(result)
    assert "attacks hidden 1" in as_text(result)
    assert json.loads(as_json(result))["hidden_by_allowlist"] == 1
    assert OTHER not in as_text(result) + as_json(result)


def test_the_worst_attack_comes_first_and_then_the_oldest():
    # The attacker makes noise from many addresses, so that nobody sees the login.
    noise = [
        failed(i / 10, source=f"192.0.2.{n}", valid_user=False) for n in range(50) for i in range(5)
    ]
    partial = event(Kind.PARTIAL, 71, source="198.51.100.4")
    events = [
        *noise,
        *brute_force("198.51.100.1", start=50),
        *brute_force("198.51.100.2", start=40),
        *brute_force("198.51.100.4", start=70),
        partial,
        *brute_force("198.51.100.3", start=90),
        accepted(91, source="198.51.100.3"),
    ]
    alerts = json.loads(as_json(report(events)))["alerts"]
    assert [(alert["severity"], alert["source"]) for alert in alerts[:5]] == [
        ("critical", "198.51.100.3"),
        ("high", "198.51.100.4"),
        ("medium", "198.51.100.2"),
        ("medium", "198.51.100.1"),
        ("low", "192.0.2.0"),
    ]
    assert len(alerts) == 54


@pytest.mark.parametrize(
    ("severity", "meaning"),
    [
        ("low", "tried only accounts that cannot log in"),
        ("medium", "found no right password, but tried an account that exists"),
        ("high", "found a right password, only the second factor was missing"),
        ("critical", "logged in"),
    ],
)
def test_every_severity_is_explained(severity, meaning):
    lines = as_text(report(SEVERITIES[severity])).splitlines()
    assert f"{severity.upper()}  {ATTACKER}  {meaning}" in lines


# Text that an attacker wrote


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_name_cannot_add_or_change_a_line(name):
    normal = as_text(report([*brute_force(), accepted(1)]))
    hostile = as_text(report([*brute_force(user=name), accepted(1, name)], log=name))
    # Only the places with a name are different.
    assert hostile == normal.replace('"root"', quote(name)).replace('"auth.log"', json.dumps(name))
    assert all(" " <= character <= "~" or character == "\n" for character in hostile)


def test_a_hostile_server_name_is_escaped_too():
    text = as_text(report(brute_force(host="\x1b[2J")))
    assert "\x1b" not in text
    assert r'servers    "\u001b[2J"' in text


@pytest.mark.parametrize("name", HOSTILE)
def test_no_name_is_long_enough_to_continue_in_the_next_line_of_a_terminal(name):
    text = as_text(report([failed(0, name, count=999_999_999)]))
    [line] = [line for line in text.splitlines() if line.startswith("  tried")]
    assert len(line) < 80


def test_a_name_that_was_cut_is_marked():
    assert quote("x" * 38) == '"' + "x" * 38 + '"'
    assert quote("x" * 39) == '"' + "x" * 39 + "..."
    # A name that ends with dots still has its second quote.
    assert quote("x...") == '"x..."'


@pytest.mark.parametrize("name", HOSTILE)
def test_json_keeps_the_exact_name(name):
    text = as_json(report([*brute_force(user=name), accepted(1, name)]))
    [alert] = json.loads(text)["alerts"]
    assert (alert["users"], alert["logins"][0]["user"]) == ([name], name)
    assert text.isascii()


def test_a_long_path_is_not_cut():
    # The end is the most useful part of a path.
    path = "/srv/backup/2026/" + "a" * 100 + "/auth.log"
    assert f'log        "{path}"' in as_text(report(log=path))


def test_a_flood_of_names_is_shortened_but_counted():
    names = [f"user{i}" for i in range(1000)]
    events = [failed(0, name, host=f"{name}.example.com") for name in [*names, "root", "root"]]
    text = as_text(report(events))
    assert "failures   1,002, accounts 1,001" in text
    assert '  tried      2 x "root"\n' in text  # the one tried most
    assert text.count(" x ") == MAX_NAMES
    assert text.count("and 991 more") == 2  # names and servers
    [alert] = json.loads(as_json(report(events)))["alerts"]
    assert (len(alert["users"]), alert["accounts"]) == (MAX_NAMES, 1001)


def test_opened_accounts_are_never_shortened():
    names = [f"user{i}" for i in range(50)]
    result = report([*brute_force(), *(accepted(1, name) for name in names)])
    text = as_text(result)
    assert all(f'accepted "{name}"' in text for name in names)
    assert len(json.loads(as_json(result))["alerts"][0]["logins"]) == 50


def test_an_ipv6_source_is_shown_as_a_network():
    text = as_text(report(brute_force("2001:db8:bad:1::1a2b")))
    assert "MEDIUM  2001:db8:bad:1::/64  found no right password" in text
