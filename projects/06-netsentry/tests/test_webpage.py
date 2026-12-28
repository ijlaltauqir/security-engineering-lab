"""The most important question here: can something from a capture become a part of the page?"""

import base64
import hashlib
import io
import json
import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser

import captures
import pytest

from netsentry.detect import detect
from netsentry.reader import Summary
from netsentry.report import KINDS as ALL_KINDS
from netsentry.report import Report
from netsentry.webpage import KINDS, MAX_ALERTS, WIDTH, Html, as_html, choose, place, show, tag

START = datetime(2026, 1, 1, tzinfo=UTC)
FIXED = {"alert", "first", "last"}  # never from the network
HOSTILE = [
    "<script>alert(1)</script>",
    "</dd></dl></article><img src=x onerror=alert(1)>",
    '" onload="alert(1)',
    "' onmouseover='alert(1)",
    "</title><script>alert(1)</script>",
    "</svg><style>*{display:none}</style>",
    "<!--",
    "--><b>",
    "<![CDATA[",
    "&lt;script&gt;",
    "javascript:alert(1)",
    "{0.__class__}",
]


def report_of(data, name="my.pcap"):
    return detect(io.BytesIO(data), name)


INCIDENT = report_of(captures.pcapng(captures.incident()))


class Page(HTMLParser):
    """Splits a page the way a browser does, into its elements and its text."""

    def __init__(self, page):
        super().__init__()
        self.elements = []  # everything except text: tags, attributes, comments
        self.text = []
        self.feed(page)
        self.close()

    def handle_starttag(self, name, attributes):
        self.elements.append((name, attributes))

    def handle_endtag(self, name):
        self.elements.append(f"/{name}")

    def handle_data(self, data):
        if data.strip():
            self.text.append(data.strip())

    def handle_comment(self, data):
        self.elements.append(f"comment {data}")

    def handle_decl(self, data):
        self.elements.append(f"declaration {data}")

    unknown_decl = handle_pi = handle_comment

    def all(self, name):
        return [dict(e[1]) for e in self.elements if isinstance(e, tuple) and e[0] == name]


def poison(value, text):
    """Replace every text in an alert. The page must be safe, whatever the other modules do."""
    if isinstance(value, dict):
        return {k: v if k in FIXED else poison(v, text) for k, v in value.items()}
    if isinstance(value, list):
        return [poison(part, text) for part in value]
    return text if isinstance(value, str) else value


def page_with(text):
    alerts = [poison(alert, text) for alert in INCIDENT.alerts]
    summary = Summary(first=INCIDENT.summary.first, last=INCIDENT.summary.last, stopped=text)
    summary.packets = 1
    summary.add_problem(text)
    return as_html(Report(text, START, summary, 1, alerts))


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_stays_text(text):
    page = Page(page_with(text))
    assert page.elements == Page(page_with("x")).elements
    assert text in page.text


def test_random_text_never_changes_the_structure():
    expected = Page(page_with("x")).elements
    pieces = ["<", ">", "/", "'", '"', "&", "=", "!", "-", "--", "]", "\\", " ", "\n", "\0"]
    pieces += ["script", "style", "svg", "&lt;", "&#60;", "\u202e", "\ufeff", "+ADw-", "\u2028"]
    chance = random.Random(3)  # noqa: S311  always the same text, not a secret
    for _ in range(500):
        text = "".join(chance.choices(pieces, k=chance.randint(1, 12)))
        assert Page(page_with(text)).elements == expected, repr(text)


def test_a_hostile_dns_name_from_a_real_capture():
    evil = b"<img src=x onerror=alert(1)>"
    names = [(b"%d" % i + evil, evil, b"com") for i in range(300)]
    data = captures.pcap([frame for name in names for frame in captures.ask(name)])
    page = Page(as_html(report_of(data, name="<b>.pcap")))
    assert page.all("img") == page.all("b") == []
    assert len(page.all("article")) == 1
    assert '"<b>.pcap"' in page.text


def test_text_is_escaped_unless_tag_built_it():
    assert tag("p", "<b>") == "<p>&lt;b&gt;</p>\n"
    assert tag("p", "\"'&") == "<p>&quot;&#x27;&amp;</p>\n"
    assert tag("p", tag("b", "x")) == "<p><b>x</b>\n</p>\n"
    assert tag("p", id='"><b>', class_=1) == '<p id="&quot;&gt;&lt;b&gt;" class="1"></p>\n'
    # Adding text to HTML gives normal text again. So a mistake is ugly, but not dangerous.
    assert "<b>" not in tag("p", Html("<b>") + "<script>")
    assert "<b>" not in tag("p", "".join([Html("<b>")]))


def test_the_page_needs_nothing_else():
    page = as_html(INCIDENT)
    names = {element[0] for element in Page(page).elements if isinstance(element, tuple)}
    allowed = {"html", "head", "meta", "title", "style", "body", "header", "section", "article"}
    allowed |= {"h1", "h2", "p", "a", "div", "span", "dl", "dt", "dd", "svg", "line", "rect"}
    assert names <= allowed
    for part in ("://", "url(", "@import", "src=", " style=", "<script"):
        assert part not in page
    # Only ASCII, so a browser cannot read it with a wrong encoding.
    assert page.isascii()


def test_the_policy_allows_only_the_style_of_the_page():
    page = as_html(INCIDENT)
    style = page.split("<style>")[1].split("</style>")[0]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    [policy] = [meta["content"] for meta in Page(page).all("meta") if "http-equiv" in meta]
    assert policy.split("; ") == [
        "default-src 'none'",
        f"style-src 'sha256-{digest}'",
        "base-uri 'none'",
        "form-action 'none'",
    ]


def test_nothing_from_the_capture_comes_before_the_policy():
    # A policy counts only for what follows after it.
    before, after = page_with("find-me").split("Content-Security-Policy")
    assert "find-me" not in before
    assert '<meta charset="utf-8">' in before
    assert "find-me" in after


def test_every_field_of_an_alert_is_on_the_page():
    page = Page(as_html(INCIDENT))
    for alert in INCIDENT.alerts:
        for name, value in alert.items():
            if name not in FIXED:
                assert name in page.text
                assert set(show(value)) <= set(page.text)


def test_the_password_is_not_on_the_page():
    page = as_html(report_of(captures.pcapng(captures.passwords())))
    assert "al***" in page
    assert captures.SECRET.decode() not in page


def test_the_timeline_is_in_the_order_of_time():
    page = Page(as_html(INCIDENT))
    names = [text for text in page.text if text[0].isdigit() and ". " in text]
    timeline, titles = names[:9], names[9:]
    assert timeline == titles
    assert timeline[0] == "1. Port scan: 203.0.113.7"
    assert timeline[3:5] == [
        "4. ARP spoofing: 02:00:00:00:00:66",
        "5. Cleartext password: 192.0.2.1 port 80",
    ]
    assert timeline[7:] == [
        "8. Beacon: 192.0.2.10 to 203.0.113.7 port 443",
        "9. DNS tunnel: example.com",
    ]
    bars = [float(bar["x"]) for bar in page.all("rect")]
    assert bars == sorted(bars)
    # Every name in the timeline is a link to the details.
    links = [link["href"] for link in page.all("a")]
    assert links == [f"#{article['id']}" for article in page.all("article")]


def test_the_whole_page_of_a_small_capture():
    frames = captures.probe(captures.ATTACKER, captures.SERVER, 22, at=30, flags=0, answer="silent")
    data = captures.pcap([*captures.demo(), *frames, (100, captures.demo()[-1][1])])
    report = replace(report_of(data), created=datetime(2026, 2, 3, 4, 5, 6, tzinfo=UTC))
    text = Page(as_html(report)).text[2:]  # after the title and the style
    assert text[:31] == [
        "Alerts: 1",
        "capture",
        '"my.pcap"',
        "recorded",
        "2026-01-01 00:00:00 UTC to 2026-01-01 00:01:40 UTC",
        "read",
        "packets 14, in 4 flows 14, ARP 0, not IP 0, later fragments 0, bad 0",
        "notes",
        "no ARP in this capture, so nobody can see spoofing",
        "this capture is long enough for beacons that call every 5 to 5 seconds",
        "created",
        "2026-02-03 04:05:06 UTC, by netsentry 0.1.0",
        "Timeline",
        # The scale: the beginning, the middle and the end.
        "2026-01-01 00:00:00 UTC",
        "2026-01-01 00:00:50 UTC",
        "2026-01-01 00:01:40 UTC",
        "1. Port scan: 203.0.113.7",
        "2026-01-01 00:00:30 UTC to 2026-01-01 00:00:30 UTC",
        "1. Port scan: 203.0.113.7",
        f"{KINDS['port_scan'].meaning} {KINDS['port_scan'].advice}",
        "technique",
        "T1046",
        "rules",
        "strange_flags",
        "source",
        "203.0.113.7",
        "source_addresses",
        "1",
        "first",
        "2026-01-01 00:00:30 UTC",
        "last",
    ]
    assert "open" not in text  # an empty list is left out, and open_total says 0


def test_the_bars_fit_to_the_scale():
    page = Page(as_html(INCIDENT))
    # The first row has the scale, and the others have the bars. All have the same columns, so the
    # times are above the bars. I had this wrong once, and saw it only in the browser.
    assert [div.get("class") for div in page.all("div")] == ["row", "scale", *["row"] * 9]
    for picture in page.all("svg"):
        assert picture["viewbox"] == f"0 0 {WIDTH} 10"
        # Without this, the browser keeps the shape of the picture and moves the bar.
        assert picture["preserveaspectratio"] == "none"
    for line in page.all("line"):
        assert float(line["x1"]) == float(line["x2"]) == WIDTH / 2  # under the middle time


@pytest.mark.parametrize(
    ("first", "last", "bar"),
    [
        (0, 100, (0, WIDTH)),
        (25, 75, (250, 500)),
        (10, 10, (100, 5)),  # one packet must be visible too
        (100, 100, (WIDTH - 5, 5)),  # and it must not be outside of the page
        (99.9, 100, (WIDTH - 5, 5)),
        (33.333, 66.666, (333.3, 333.3)),
    ],
)
def test_the_place_of_a_bar(first, last, bar):
    first, last = (START + timedelta(seconds=seconds) for seconds in (first, last))
    assert place(first, last, START, START + timedelta(seconds=100)) == bar


def test_a_capture_of_one_moment():
    # Nothing may be divided by zero.
    assert place(START, START, START, START) == (0, WIDTH)
    xmas = captures.probe(captures.ATTACKER, captures.SERVER, 22, flags=41, answer="silent")
    assert len(Page(as_html(report_of(captures.pcap(xmas)))).all("rect")) == 1


def test_a_page_without_alerts_has_no_timeline():
    page = Page(as_html(report_of(captures.pcap(captures.demo()))))
    assert page.text[1:3] == [page.text[1], "No alert"]
    assert page.all("section") == page.all("article") == []
    # "No alert" alone would sound as if somebody had looked for spoofing.
    assert "no ARP in this capture, so nobody can see spoofing" in page.text


def test_an_incomplete_report_looks_different():
    complete, incomplete = (
        Page(as_html(report_of(data)))
        for data in (captures.pcap(captures.demo()), captures.hostile())
    )
    assert complete.all("header") == [{"class": "complete"}]
    assert incomplete.all("header") == [{"class": "incomplete"}]
    assert "packet 4: the length in the IP header is wrong" in incomplete.text
    assert Page(as_html(report_of(b"text"))).all("header") == [{"class": "incomplete"}]


def test_the_list_of_problems_is_never_cut():
    # The last lines are the most important ones: how many more there are, and where it stopped.
    bad = captures.ethernet(captures.ipv4(captures.CLIENT, captures.SERVER, 6, b""))
    data = captures.pcap([*captures.demo(), *[(1, bad)] * 50])
    text = Page(as_html(report_of(data[:-1]))).text
    assert "packet 22: the TCP header is not complete" in text
    assert "and 39 more bad packets" in text
    assert "stopped after packet 61: the file ends in the middle of a packet" in text


def scan(number, open_total):
    return {
        "alert": "port_scan",
        "source": f"scanner {number}",
        "first": START.isoformat(),
        "last": START.isoformat(),
        "probes": {"syn": 20},
        "open_total": open_total,
    }


def test_an_attacker_cannot_hide_behind_many_small_alerts():
    small = [scan(number, open_total=0) for number in range(5000)]
    big = scan(5000, open_total=3)
    password = INCIDENT.alerts[-1]
    alerts = [*small, big, password]
    chosen = choose(alerts)
    assert len(chosen) == MAX_ALERTS + 1
    assert big in chosen
    assert password in chosen  # another kind is never pushed out

    summary = Summary(first=START, last=START + timedelta(hours=1), in_flows=1)
    page = Page(as_html(Report("x", START, summary, 1, alerts)))
    assert "Alerts: 5,002" in page.text
    assert "4,901 smaller alerts. They are in the JSON" in page.text
    assert len(page.all("article")) == MAX_ALERTS + 1


def test_the_alerts_that_did_the_most_come_first():
    spoofing = next(alert for alert in INCIDENT.alerts if alert["alert"] == "arp_spoofing")
    alerts = [{**spoofing, "gets_traffic": answer} for answer in (None, False, True, None)]
    assert choose(alerts)[0]["gets_traffic"] is True
    for kind, field in (
        ("dns_tunnel", "bytes"),
        ("beacon", "answered"),
        ("cleartext_password", "logins"),
    ):
        alert = next(alert for alert in INCIDENT.alerts if alert["alert"] == kind)
        chosen = choose([{**alert, field: number} for number in (1, 3, 2)])
        assert [alert[field] for alert in chosen] == [3, 2, 1]


def test_every_kind_is_explained():
    # A kind without an explanation would be missing on the page.
    assert list(KINDS) == list(ALL_KINDS)
    for alert in INCIDENT.alerts:
        assert KINDS[alert["alert"]].subject(alert)


def test_data_on_the_port_of_dns_has_no_domain():
    frames = [frame for at in range(12) for frame in captures.say(b"\xff" * 1000, at=at)]
    page = Page(as_html(report_of(captures.pcap(frames))))
    assert "1. DNS tunnel: not DNS, to 192.0.2.53" in page.text


@pytest.mark.parametrize(
    ("value", "lines"),
    [
        (8443, ["8443"]),
        (True, ["yes"]),
        (False, ["no"]),
        (None, ["unknown"]),
        ([], []),
        (["a", "b"], ["a", "b"]),
        ({"syn": 25, "fin": 1}, ["syn 25, fin 1"]),
        ([{"host": "192.0.2.1", "port": 22}], ["host 192.0.2.1, port 22"]),
        ([{"rules": ["a", "b"], "told": []}], ["rules a b, told none"]),
        (list(range(12)), [*map(str, range(10)), "and 2 more"]),
        (list(range(11)), [*map(str, range(10)), "and 1 more"]),
        (list(range(10)), list(map(str, range(10)))),
    ],
)
def test_values_for_a_person(value, lines):
    assert show(value) == lines


def test_a_file_name_with_strange_characters():
    page = as_html(report_of(captures.pcap(captures.demo()), name="a\n\udcff\u202e.pcap"))
    assert page.isascii()
    assert json.dumps("a\n\udcff\u202e.pcap") in Page(page).text
