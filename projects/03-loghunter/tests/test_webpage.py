"""The most important question here: can a name from the log become a part of the page?"""

import base64
import hashlib
import random
from html.parser import HTMLParser

import pytest
from events import accepted
from test_report import COMPLETE, HOSTILE, SEVERITIES, WITH_GAP, brute_force, report

from loghunter.report import facts_of_alert, facts_of_report, headline, quote
from loghunter.webpage import Html, as_html, tag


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


def page_with(name):
    """The name stands in all places where text from outside can stand."""
    events = [*brute_force(user=name, host=name), accepted(1, name, host=name)]
    return as_html(report(events, log=name))


def test_the_page_says_the_same_as_the_text_report():
    result = report([*brute_force(), accepted(1)])
    text = Page(as_html(result)).text
    expected = [headline(result)]
    for facts in (facts_of_report(result), facts_of_alert(result.alerts[0])):
        for label, values in facts:
            expected += [label, *values]
    assert [part for part in text if part in expected] == expected
    assert "CRITICAL" in text
    assert "This source logged in." in text


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_name_stays_text(name):
    page = Page(page_with(name))
    assert page.elements == Page(page_with("root")).elements
    assert quote(name) in page.text


def test_random_names_never_change_the_structure():
    expected = Page(page_with("root")).elements
    pieces = ["<", ">", "/", "'", '"', "&", "=", "!", "-", "--", "]", "\\", " ", "\n", "\0"]
    pieces += ["script", "style", "dd", "&lt;", "&#60;", "\u202e", "\ufeff", "+ADw-", "\u2028"]
    chance = random.Random(3)  # noqa: S311  always the same names, not a secret
    for _ in range(1000):
        name = "".join(chance.choices(pieces, k=chance.randint(1, 12)))
        assert Page(page_with(name)).elements == expected, repr(name)


def test_text_is_escaped_unless_tag_built_it():
    assert tag("p", "<b>") == "<p>&lt;b&gt;</p>\n"
    assert tag("p", "\"'&") == "<p>&quot;&#x27;&amp;</p>\n"
    assert tag("p", tag("b", "x")) == "<p><b>x</b>\n</p>\n"
    # Adding text to HTML gives normal text again. So a mistake is ugly, but not dangerous.
    assert "<b>" not in tag("p", Html("<b>") + "<script>")
    assert "<b>" not in tag("p", "".join([Html("<b>")]))


def test_the_page_needs_nothing_else():
    page = page_with("root")
    names = {element[0] for element in Page(page).elements if isinstance(element, tuple)}
    allowed = {"html", "head", "meta", "title", "style", "body", "header", "article"}
    assert names <= allowed | {"h1", "h2", "p", "span", "dl", "dt", "dd"}
    for part in ("://", "url(", "@import", "src=", "href="):
        assert part not in page
    # Only ASCII, so a browser cannot read it with a wrong encoding.
    assert page.isascii()


def test_the_policy_allows_only_the_style_of_the_page():
    page = page_with("root")
    style = page.split("<style>")[1].split("</style>")[0]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    [policy] = [
        dict(element[1])["content"]
        for element in Page(page).elements
        if element[0] == "meta" and ("http-equiv", "Content-Security-Policy") in element[1]
    ]
    assert policy.split("; ") == [
        "default-src 'none'",
        f"style-src 'sha256-{digest}'",
        "base-uri 'none'",
        "form-action 'none'",
    ]


def test_nothing_from_the_log_comes_before_the_policy():
    # A policy counts only for what follows after it.
    name = "find-me"
    before, after = page_with(name).split("Content-Security-Policy")
    assert name not in before
    assert '<meta charset="utf-8">' in before
    assert name in after


def test_an_incomplete_report_looks_different():
    def header(summary):
        return next(e for e in Page(as_html(report([], summary))).elements if e[0] == "header")

    assert header(WITH_GAP) == ("header", [("class", "incomplete")])
    assert header(COMPLETE) == ("header", [])


@pytest.mark.parametrize("severity", SEVERITIES)
def test_every_severity_has_its_color(severity):
    page = as_html(report(SEVERITIES[severity]))
    assert ("article", [("class", severity)]) in Page(page).elements
    assert f".{severity} span {{ background: #" in page
