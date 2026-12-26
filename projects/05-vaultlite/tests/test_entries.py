import json
from dataclasses import FrozenInstanceError

import pytest

from vaultlite.entries import Entry, clean_name, decode, encode
from vaultlite.errors import BadVault, EntryError

FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"  # one emoji, with invisible joiners
URDU = "\u0627\u06cc\u200c\u0645\u06cc\u0644"  # has an invisible non-joiner
NOT_YET_A_CHARACTER = "\U0001fae9"  # new in Unicode 16, so Python 3.13 does not know it


def test_every_field_comes_back_exactly():
    entries = {
        "mail": Entry(" tiger\tlamp \u202e", "ij\u00e9", "https://example.com/?a=1&b=2", "a\nb\0"),
        FAMILY: Entry("x"),
    }
    assert decode(encode(entries)) == entries


def test_empty_vault_comes_back():
    assert decode(encode({})) == {}


def test_password_is_not_normalized():
    # The master password is, but here a website compares the bytes.
    assert decode(encode({"a": Entry("e\u0301")}))["a"].password == "e\u0301"


def test_debug_output_does_not_show_the_secrets():
    shown = repr({"mail": Entry("tiger-lamp", "iji", "", "pin 1234")})
    assert "iji" in shown
    assert "tiger" not in shown
    assert "1234" not in shown


def test_only_the_password_is_needed():
    assert vars(Entry("x")) == {"password": "x", "username": "", "url": "", "note": ""}


def test_an_entry_cannot_be_changed_after_the_checks():
    with pytest.raises(FrozenInstanceError):
        Entry("x").username = "a\x1b[2Jb"


# --- Names and fields


def test_the_same_name_in_two_spellings_is_one_name():
    assert clean_name(" cafe\u0301\n") == clean_name("caf\u00e9") == "caf\u00e9"


@pytest.mark.parametrize("text", ["my mail", FAMILY, URDU, NOT_YET_A_CHARACTER, "x\u00b2"])
def test_text_of_every_language_is_allowed(text):
    assert clean_name(text) == text
    entries = {text: Entry("x", username=text, url=text)}
    assert decode(encode(entries)) == entries


@pytest.mark.parametrize(
    "bad",
    [
        "a\nb",
        "a\0b",
        "a\x1b[2Jb",
        "a\x7fb",
        "a\x9bb",
        "a\u2028b",
        "a\u202eb",
        "a\u2066b",
        "a\u2069b",
    ],
    ids=ascii,
)
def test_text_that_could_fake_a_list_is_refused(bad):
    for make in (
        lambda: clean_name(bad),
        lambda: Entry("x", username=bad),
        lambda: Entry("x", url=bad),
    ):
        with pytest.raises(EntryError, match="invisible control character"):
            make()


@pytest.mark.parametrize("name", ["", "  ", "\n"], ids=ascii)
def test_empty_name_is_refused(name):
    with pytest.raises(EntryError, match="name is empty"):
        clean_name(name)


def test_empty_password_is_refused():
    with pytest.raises(EntryError, match="password is empty"):
        Entry("")


def test_what_is_not_text_is_refused_without_showing_it():
    for make in (
        lambda: clean_name("secret\udcff"),
        lambda: Entry("secret\udcff"),
        lambda: Entry("x", note="secret\udcff"),
        lambda: Entry(b"secret"),
        lambda: Entry(None),
    ):
        with pytest.raises(EntryError, match="is not text") as caught:
            make()
        assert "secret" not in str(caught.value)


# --- Content that this program did not write


def inside(entries):
    return json.dumps({"entries": entries}).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"mail: tiger-lamp",
        b"\xff\xfe",
        b"5",
        b"null",
        b"[]",
        b'["entries"]',
        b"{}",
        b'{"entries": {}, "folders": {}}',
        b'{"entries": []}',
        b'{"entries": {"tiger": "lamp"}}',
        inside({"tiger": {}}),
        inside({"tiger": {"username": "lamp"}}),
        inside({"tiger": {"password": "lamp", "otp": "x"}}),
        inside({"tiger": {"password": 5}}),
        inside({"tiger": {"password": "lamp", "note": None}}),
        inside({"tiger": {"password": "lamp", "note": "\udcff"}}),
        inside({"tiger\x1b[2J": {"password": "lamp"}}),
        inside({"": {"password": "lamp"}}),
        inside({"caf\u00e9": {"password": "tiger"}, "cafe\u0301": {"password": "lamp"}}),
        b'{"entries": {"a": {"password": "tiger"}, "a": {"password": "lamp"}}}',
        b'{"entries": {"a": {"password": "tiger", "password": "lamp"}}}',
        b'{"entries": ' + b"[" * 200_000,
        b'{"entries": ' + b"9" * 5000 + b"}",
    ],
    ids=lambda content: ascii(content[:60]),
)
def test_unknown_content_is_an_error_and_is_not_quoted(content):
    with pytest.raises(BadVault, match="does not understand the content") as caught:
        decode(content)
    assert "tiger" not in str(caught.value)
    assert "lamp" not in str(caught.value)


def test_name_in_an_old_spelling_can_still_be_found():
    # An older Python may not know how to combine two new characters. This must not
    # close the whole vault.
    assert decode(inside({"cafe\u0301": {"password": "x"}})) == {"caf\u00e9": Entry("x")}
