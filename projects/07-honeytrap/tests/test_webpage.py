"""The most important question here: can something from a client become a part of the page?"""

import base64
import hashlib
import json
import random
from dataclasses import replace
from html.parser import HTMLParser

import pytest

from honeytrap.questions import STEPS, Count, Event, Overview, Session
from honeytrap.webpage import (
    IN_A_LIST,
    IN_AN_EVENT,
    POLICY,
    Html,
    message_page,
    overview_page,
    session_page,
    sessions_page,
    show,
    tag,
)

HOSTILE = [
    "<script>alert(1)</script>",
    "</td></tr></table><img src=x onerror=alert(1)>",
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

SESSION = Session(
    id="0" * 16,
    client="192.0.2.1",
    started="2026-12-29T12:00:00.500+00:00",
    ended="2026-12-29T12:01:02.400+00:00",
    connections=1234,
    logins=5,
    commands=0,
    traps="ssh,http",
    tools=None,
)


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


def event(name="login", **fields):
    about = {"time": SESSION.started, "event": name, "id": SESSION.id, "source": SESSION.client}
    return Event(SESSION.started, name, SESSION.id, json.dumps(about | fields))


def data_with(text):
    counts = [Count(text, 2, 3)]
    return Overview(
        totals={"clients": 1, "sessions": 1, "connections": 1234, "logins": 5, "commands": 0},
        first=SESSION.started,
        last=SESSION.ended,
        step=STEPS[0],
        activity=[("2026-12-29T12:00", 3), ("2026-12-29T12:01", 0), ("2026-12-29T12:02", 1)],
        reused=[(text, text, text)],
        passwords=counts,
        usernames=counts,
        commands=counts,
        targets=counts,
        tools=counts,
        # These are checked before they are stored. The page must be safe if they were not.
        sessions=[replace(SESSION, client=text, traps=text, tools=text)],
    )


def pages_with(text):
    """Every page, with this text in every place that is not a number or a time."""
    session = replace(SESSION, client=text, traps=text, tools=text)
    events = [event(password=text), event(text, **{text: text}), event(data=[text, {text: 1}])]
    return [
        overview_page(data_with(text)),
        sessions_page([session], True, 2),
        session_page(session, events, True, 2),
        message_page(text, text),
    ]


EXPECTED = [Page(page).elements for page in pages_with("x")]


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_stays_text(text):
    pages = [Page(page) for page in pages_with(text)]
    assert [page.elements for page in pages] == EXPECTED
    for page in pages:
        assert any(text in part for part in page.text)


def test_random_text_never_changes_the_structure():
    pieces = ["<", ">", "/", "'", '"', "&", "=", "!", "-", "--", "]", "\\", " ", ","]
    pieces += ["script", "style", "svg", "&lt;", "&#60;", "+ADw-", "é", "א"]
    chance = random.Random(3)  # noqa: S311  always the same text, not a secret
    for _ in range(300):
        text = "".join(chance.choices(pieces, k=chance.randint(1, 12)))
        assert [Page(page).elements for page in pages_with(text)] == EXPECTED, repr(text)


def test_text_is_escaped_unless_tag_built_it():
    assert tag("p", "<b>") == "<p>&lt;b&gt;</p>"
    assert tag("p", "\"'&") == "<p>&quot;&#x27;&amp;</p>"
    assert tag("p", tag("b", "x")) == "<p><b>x</b></p>"
    assert tag("p", id='"><b>', class_=1) == '<p id="&quot;&gt;&lt;b&gt;" class="1"></p>'
    # Adding text to HTML gives normal text again. So a mistake is ugly, but not dangerous.
    assert "<b>" not in tag("p", Html("<b>") + "<script>")
    assert "<b>" not in tag("p", "".join([Html("<b>")]))


# --- characters that cannot be seen


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("\x1b", r"\x1b"),
        ("\0", r"\x00"),
        ("\r\n", r"\r\n"),
        ("\x9b", r"\x9b"),
        ("\u202e", r"\u202e"),  # from here on, everything is written from the right
        ("\u200b", r"\u200b"),  # a space without a width
        ("\xa0", r"\xa0"),  # looks like a space, but is another character
        ("\U000e0041", r"\U000e0041"),
        ("\ud800", r"\ud800"),  # half a letter. It cannot be sent as it is
    ],
)
def test_invisible_characters_are_shown_as_a_code(text, code):
    assert show(f"a{text}b", 99) == f"<code>a<mark>{code}</mark>b</code>"


def test_a_typed_code_looks_different():
    # Or an attacker could make us believe that there was such a character.
    assert show(r"a\x1bb", 99) == r"<code>a\x1bb</code>"
    assert show("<mark>x</mark>", 99) == "<code>&lt;mark&gt;x&lt;/mark&gt;</code>"


def test_letters_of_all_languages_stay():
    for text in ("пароль", "סיסמה", "密码", "clé 1 ", "💥"):
        assert show(text, 99) == f"<code>{text}</code>"


def test_long_text_is_cut_and_the_page_says_so():
    assert show("x" * 80, 80) == f"<code>{'x' * 80}</code>"
    assert show("x" * 1081, 80) == f"<code>{'x' * 80}<mark> and 1,001 more characters</mark></code>"
    text = "y" * 100_000
    page = overview_page(replace(data_with("x"), passwords=[Count(text, 1, 1)]))
    assert "y" * IN_A_LIST in page
    assert "y" * (IN_A_LIST + 1) not in page
    page = session_page(SESSION, [event(data=text)], False, 1)
    assert "y" * IN_AN_EVENT in page
    assert "y" * (IN_AN_EVENT + 1) not in page


# --- what the browser may do


@pytest.mark.parametrize("page", pages_with("x"))
def test_a_page_needs_nothing_else(page):
    elements = [element for element in Page(page).elements if isinstance(element, tuple)]
    names = {name for name, _ in elements}
    allowed = {"html", "head", "meta", "title", "style", "body", "header", "section", "div"}
    allowed |= {"h1", "h2", "p", "a", "b", "code", "mark", "span", "details", "summary"}
    allowed |= {"table", "thead", "tbody", "tr", "th", "td", "svg", "g", "rect"}
    assert names <= allowed
    # No "onclick" or "style" is among them, and "href" only leads to our own pages. See below.
    attributes = {attribute for _, pairs in elements for attribute, _ in pairs}
    assert attributes <= {"lang", "charset", "name", "content", "class", "href", "role"} | {
        *("aria-label", "x", "y", "width", "height", "viewbox", "preserveaspectratio")
    }
    for part in ("://", "url(", "@import"):
        assert part not in page


@pytest.mark.parametrize("page", pages_with("x"))
def test_the_policy_allows_only_the_style_of_the_page(page):
    style = page.split("<style>")[1].split("</style>")[0]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert POLICY.split("; ") == [
        "default-src 'none'",
        f"style-src 'sha256-{digest}'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]


def test_nothing_from_a_client_becomes_a_link():
    links = [a["href"] for page in pages_with("evil.example") for a in Page(page).all("a")]
    session = f"session/{SESSION.id}"
    assert links == [
        *(session, "sessions"),
        *(".", session, "?page=1", "?page=3"),
        *("..", "?page=1", "?page=3"),
    ]


# --- what is on the pages


def rows(page):
    """The text of each row of the tables."""
    return [Page(part).text for part in page.split("<tr>")[1:]]


def test_the_overview():
    page = overview_page(data_with("x"))
    text = Page(page).text
    assert "From 2026-12-29 12:00:00 to 2026-12-29 12:01:02. All times are UTC." in text
    assert text[text.index("Connections") - 1] == "1,234"
    assert "A false password came back" in text
    assert [row for row in rows(page) if "Clients" in row] == [
        ["Minute", "Clients"],
        ["Password", "Clients", "Times"],
        ["User name", "Clients", "Times"],
        ["Command", "Clients", "Times"],
        ["Address", "Clients", "Times"],
        ["Tool", "Clients", "Times"],
    ]
    assert ["Read by", "Used by", "Password"] in rows(page)
    titles = ["Started", "Client", "Seconds", "Connections", "Logins", "Commands", "Traps", "Tools"]
    assert titles in rows(page)
    assert ["2026-12-29 12:00:00", "x", "62", "1,234", "5", "0", "x", "x", "All sessions"] in rows(
        page
    )
    assert ["x", "2", "3"] in [row[:3] for row in rows(page)]


def test_no_alarm_without_a_reason():
    page = overview_page(replace(data_with("x"), reused=[], commands=[]))
    text = Page(page).text
    assert "A false password came back" not in text
    assert text[text.index("Commands", text.index("Passwords")) + 1] == "None"


def test_an_empty_database_says_so():
    page = overview_page(replace(data_with("x"), first=None, last=None, activity=[]))
    assert "Nobody was here" in Page(page).text


def test_the_bars():
    page = Page(overview_page(data_with("x")))
    bars = [rect for rect in page.all("rect") if rect["class"] == "bar"]
    assert [(bar["x"], bar["y"], bar["height"]) for bar in bars] == [
        ("1.0", "0", "100"),
        ("11.0", "100", "0"),
        ("21.0", "67", "33"),
    ]
    assert page.all("svg")[0]["viewbox"] == "0 0 30 100"
    # The place that shows the number under the mouse is as high as the picture, without a gap.
    places = [rect for rect in page.all("rect") if rect["class"] == "space"]
    assert [(rect["x"], rect["y"], rect["width"], rect["height"]) for rect in places] == [
        ("0", "0", "10", "100"),
        ("10", "0", "10", "100"),
        ("20", "0", "10", "100"),
    ]
    assert "2026-12-29 12:00: 3" in page.text
    assert "How many clients came in each minute. The highest bar is 3." in page.text
    assert ["2026-12-29 12:01", "0"] in rows(overview_page(data_with("x")))


def test_a_small_bar_can_still_be_seen():
    activity = [("2026-12-29T12:00", 100_000), ("2026-12-29T12:01", 1)]
    page = Page(overview_page(replace(data_with("x"), activity=activity)))
    assert [rect["height"] for rect in page.all("rect")] == ["100", "100", "100", "1"]


def test_one_client_alone_is_a_full_bar():
    page = Page(overview_page(replace(data_with("x"), activity=[("2026-12-29T12:00", 1)])))
    assert [rect["height"] for rect in page.all("rect")] == ["100", "100"]


def test_nobody_in_any_step():
    # Not possible with our own database, but a division by zero would be an error page.
    page = Page(overview_page(replace(data_with("x"), activity=[("2026-12-29T12:00", 0)])))
    assert [rect["height"] for rect in page.all("rect")] == ["100", "0"]


def test_the_details_of_an_event():
    events = [
        event(username="root", password="", key=None, accepted=False),
        event("connect", source_port=5, trap="ssh"),
        event("connect", source="2001:db8::5"),
    ]
    page = session_page(SESSION, events, False, 1)
    titles, *found = rows(page)
    assert titles == ["Time", "Event", "Details", "Connection"]
    assert found[0][:2] == ["2026-12-29 12:00:00", "login"]
    assert found[0][2:7] == ["username", "root", "password", "accepted", "false"]
    assert "key" not in found[0]
    # The source is the same for all, except in an IPv6 network.
    assert found[1][2:] == ["source_port", "5", "trap", "ssh", SESSION.id]
    assert found[2][2:4] == ["source", "2001:db8::5"]
    text = " ".join(Page(page).text)
    assert "What 192.0.2.1 did" in text
    assert "Traps: http,ssh. Tools, as they say themselves: -. Connections: 1,234." in text


@pytest.mark.parametrize(
    ("page", "has_more", "links"),
    [
        (1, False, []),
        (1, True, ["?page=2"]),
        (2, False, ["?page=1"]),
        (5, True, ["?page=4", "?page=6"]),
    ],
)
def test_links_to_other_pages(page, has_more, links):
    for html in (sessions_page([], has_more, page), session_page(SESSION, [], has_more, page)):
        found = [a["href"] for a in Page(html).all("a")]
        assert [link for link in found if link.startswith("?")] == links
