import re
import time
import tomllib
from pathlib import Path

import pytest

from vaultlite.entries import Entry
from vaultlite.weakness import judge, too_easy

WORDS = {"password": 1, "river": 2, "summer": 3}
MASTER = "kT9#vLq2Zx!8mWrD"
GOOD = "Wn4%hRe7Yb"  # ten characters without any pattern


def problems(password, name="shop", username="", url="", master=MASTER):
    entries = {name: Entry(password, username, url)}
    return judge(entries, master, WORDS).entries[name]


# --- Easy to guess


@pytest.mark.parametrize(
    ("password", "guesses", "reason"),
    [
        ("Password1!", 2, "common word"),
        ("p@$$w0rd", 1, "common word"),  # the fourth guess
        ("drowssap", 0, "common word"),
        ("Summer2026", 3, "a year"),
        ("qwertyuiop", 3, "keyboard walk"),
        ("abcdefghijklmnop", 3, "a sequence"),
        ("aaaaaaaaaaaaaaaaaaaa", 2, "repeated"),
        ("x7Kq" * 10, 5, "repeated"),
        ("x", 1, ""),
    ],
)
def test_easy_password(password, guesses, reason):
    first, *advice = problems(password)
    assert first == f"Too easy to guess: about 10^{guesses} guesses."
    assert reason in " ".join(advice)


@pytest.mark.parametrize("password", [GOOD, "x" + GOOD, "river" + GOOD, "\U0001f600" * 2 + GOOD])
def test_good_password(password):
    assert problems(password) == []


def test_the_limit_is_ten_characters_without_a_pattern():
    assert problems(GOOD[:9]) == ["Too easy to guess: about 10^9 guesses."]
    assert problems(GOOD) == []


def test_a_longer_word_list_finds_more():
    assert too_easy("correct-horse", {}) == []
    assert too_easy("correct-horse", {"correct": 900, "horse": 800}) != []


# --- What only the vault knows


@pytest.mark.parametrize(
    "context",
    [
        {"name": "Tiger bank"},
        {"username": "iji.TIGER@example.com"},
        {"username": "iji_tiger"},
        {"url": "https://tiger.example.com/login"},
    ],
    ids=str,
)
@pytest.mark.parametrize("password", ["tiger-7Kq!x", "T1GER-7Kq!x", "x7Kq!-regit"])
def test_password_made_from_the_entry_itself(password, context):
    expected = ["Easy to guess with the name, the username or the URL of this entry."]
    assert problems(password, **context) == expected
    # For another website, the same password has no word that an attacker would know.
    assert problems(password) == []


def test_four_letters_are_enough():
    assert problems("luna-7Kq!xWn", username="luna") != []
    assert problems("luna-7Kq!xWn") == []


def test_three_letters_can_be_chance():
    # A random password with "ali" in it must not be reported because somebody is called Ali.
    assert problems("Wn4%ali7Yb", username="ali", url="https://example.com") == []


def test_words_of_one_entry_are_not_used_for_the_next():
    entries = {"a": Entry("x7Kq!-tiger", "tiger"), "b": Entry("tiger-7Kq!x")}
    found = judge(entries, MASTER, WORDS).entries
    assert found["a"] != []
    assert found["b"] == []


# --- The same password again


def test_repeated_password_names_the_other_entries():
    entries = {
        "zoo": Entry(GOOD),
        "Bank": Entry(GOOD),
        "alone": Entry("x" + GOOD),
        "c": Entry(GOOD),
    }
    found = judge(entries, MASTER, WORDS).entries
    assert list(found) == ["alone", "Bank", "c", "zoo"]
    assert found["alone"] == []
    assert found["Bank"] == ["The same as for 'c', 'zoo'. A thief tries it there too."]
    assert found["zoo"] == ["The same as for 'Bank', 'c'. A thief tries it there too."]


def test_one_password_for_everything():
    # Without a limit, each of the 10,000 lines would have 9,999 names.
    entries = {f"site{number:05}": Entry(GOOD) for number in range(10_000)}
    found = judge(entries, MASTER, WORDS).entries
    rest = "and 9996 more. A thief tries it there too."
    assert found["site00000"] == [f"The same as for 'site00001', 'site00002', 'site00003' {rest}"]
    assert found["site09999"] == [f"The same as for 'site00000', 'site00001', 'site00002' {rest}"]


@pytest.mark.parametrize(("names", "rest"), [("abcd", ""), ("abcde", " and 1 more")])
def test_three_names_are_shown(names, rest):
    found = judge({name: Entry(GOOD) for name in names}, MASTER, WORDS).entries["d"]
    assert found == [f"The same as for 'a', 'b', 'c'{rest}. A thief tries it there too."]


def test_a_website_compares_the_exact_text():
    entries = {"a": Entry(GOOD), "b": Entry(GOOD.lower()), "c": Entry(GOOD + " ")}
    assert set(map(tuple, judge(entries, MASTER, WORDS).entries.values())) == {()}


@pytest.mark.parametrize("stored", ["caf\u00e9 Wn4%hRe7Yb", "cafe\u0301 Wn4%hRe7Yb"], ids=ascii)
def test_master_password_as_the_password_of_an_entry(stored):
    # An accent can be stored in two ways, and both open the vault.
    expected = ["The same as the master password. A thief can open the vault with it."]
    assert problems(stored, master="caf\u00e9 Wn4%hRe7Yb") == expected


def test_all_problems_of_one_entry_are_reported():
    entries = {"a": Entry("river"), "b": Entry("river")}
    found = judge(entries, "river", WORDS)
    assert [text.split(":")[0].split(".")[0] for text in found.entries["a"]] == [
        "Too easy to guess",
        "Contains a common word or password",
        "The same as for 'b'",
        "The same as the master password",
    ]
    assert found.master == found.entries["a"][:2]


# --- Safe


def test_no_password_is_in_the_result():
    entries = {"a": Entry("river-1", "iji", note="pin 1234"), "b": Entry("river-1")}
    result = repr(judge(entries, "summer-1", WORDS))
    for secret in ("river", "summer", "1234", "iji"):
        assert secret not in result


def test_empty_vault():
    found = judge({}, MASTER, WORDS)
    assert (found.master, found.entries) == ([], {})


@pytest.mark.parametrize(
    "password",
    [
        "\u0130" * 40,  # becomes two characters in lower case
        "\u00df\u1e9e\ufb03" * 20,
        "a\nb\x00\x1b[2J" * 100,
        "ab" * 100_000,
        "".join(map(chr, range(0x4E00, 0x4E00 + 5000))),
    ],
    ids=["dotted I", "sharp s", "control", "long", "sequence"],
)
def test_strange_password_is_no_crash_and_not_slow(password):
    entries = {"a": Entry(password, password[:1].strip() and "u"), "b": Entry(password)}
    start = time.monotonic()
    found = judge(entries, password, WORDS)
    assert time.monotonic() - start < 5
    assert found.entries["a"][-1].startswith("The same as the master")


def test_passaudit_comes_from_one_commit_and_never_from_pypi():
    # The name "passaudit" is free there. Whoever takes it would get every password.
    text = Path(__file__).parents[1].joinpath("pyproject.toml").read_text(encoding="utf-8")
    needed = tomllib.loads(text)["project"]["dependencies"]
    (passaudit,) = [line for line in needed if line.startswith("passaudit")]
    assert re.fullmatch(
        r"passaudit @ git\+https://github\.com/ijlaltauqir/security-engineering-lab"
        r"@[0-9a-f]{40}#subdirectory=projects/01-passaudit",
        passaudit,
    )
