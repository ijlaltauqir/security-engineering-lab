import itertools
import re
import time

import pytest

from rolecall.policy import LONGEST_TEXT
from rolecall.wildcards import Wildcard, fits, read_wildcards


def match(pattern, text):
    return fits(read_wildcards(pattern), text)


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("s3:GetObject", "s3:GetObject", True),
        ("s3:GetObject", "s3:GetObjectAcl", False),  # the whole text, not only the start
        ("s3:GetObject", "xs3:GetObject", False),
        ("s3:Get*", "s3:GetObject", True),
        ("s3:Get*", "s3:Get", True),  # a star can be nothing
        ("s3:*Object", "s3:GetObject", True),
        ("s3:*Object", "s3:GetObjectAcl", False),
        ("s3:Ge?Object", "s3:GetObject", True),
        ("s3:Ge?Object", "s3:GeObject", False),  # a question mark cannot be nothing
        ("*", "s3:GetObject", True),
        ("*", "", True),
        ("", "", True),
        ("", "a", False),
        ("?", "", False),
    ],
)
def test_star_and_question_mark(pattern, text, expected):
    assert match(pattern, text) is expected


@pytest.mark.parametrize("text", ["shop/1/2/test/3/object.jpg", "shop/1/test/2/object.jpg"])
def test_a_star_goes_over_a_slash(text):
    # These and the next ones are the examples in the documentation of AWS.
    assert match("arn:aws:s3:::shop/*/test/*", f"arn:aws:s3:::{text}")


@pytest.mark.parametrize(
    "text", ["shop/1-test/object.jpg", "shop/test/object.jpg", "shop/1/2/test.jpg"]
)
def test_but_both_slashes_must_be_there(text):
    assert not match("arn:aws:s3:::shop/*/test/*", f"arn:aws:s3:::{text}")


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("arn:aws:sqs:*", True),  # the last star of a field goes over the colon
        ("arn:aws:sqs:*:orders", True),
        ("arn:aws:sqs:eu*:orders", True),
        ("arn:aws:sqs:*1:orders", False),  # in the middle of a field it stays there
        ("arn:aws:sqs:*rs", False),
        ("arn:aws:sqs:eu-west-1?123456789012:orders", False),
        ("arn:aws:sqs:eu-west-?:123456789012:orders", True),
    ],
)
def test_which_wildcard_goes_over_a_colon(pattern, expected):
    assert match(pattern, "arn:aws:sqs:eu-west-1:123456789012:orders") is expected


def test_it_is_not_enough_to_go_back_to_the_last_star():
    # Programs that match * often remember only the last star. Here, the second star takes "c" and
    # then stops at the colon. The answer is only right if the first star can also take more.
    assert match("*:a*b", "x:ac:ab")


def test_what_has_a_meaning_in_other_languages_has_none_here():
    # For fnmatch(), [x] is the letter x. For a regular expression, a point is any letter.
    assert match("a[x]b", "a[x]b")
    assert not match("a[x]b", "axb")
    assert not match("a.b", "axb")
    assert match("a\nb*", "a\nb\nc")
    assert not match("a", "a\n")  # re.match("a$", "a\n") says yes


def test_a_value_that_is_not_known_can_be_everything():
    unknown = Wildcard.ANYTHING
    assert fits(["a", unknown, "c"], "abbc")
    assert fits(["a", unknown, "c"], "ab:bc")  # also over a colon
    assert not fits(["a", unknown, "c"], "abbd")
    for stars in itertools.product([unknown, Wildcard.MANY], repeat=3):
        assert fits(["a", *stars, "c"], "a:c") is (unknown in stars)


def slow_match(pattern, text):
    """The rules, as simple as possible. It tries everything, so it is only for short texts."""
    if not pattern:
        return not text
    sign, rest = pattern[0], pattern[1:]
    if sign == "*":
        over_a_colon = rest.lstrip("*")[:1] in ("", ":")
        takes_one = text and (over_a_colon or text[0] != ":") and slow_match(pattern, text[1:])
        return bool(takes_one) or slow_match(rest, text)
    takes_one = text and (text[0] == sign or (sign == "?" and text[0] != ":"))
    return bool(takes_one) and slow_match(rest, text[1:])


def test_all_short_patterns_with_all_short_texts():
    def words(letters, longest):
        for length in range(longest + 1):
            yield from map("".join, itertools.product(letters, repeat=length))

    texts = list(words("ab:", 5))
    checked = 0
    for pattern in words("ab:*?", 4):
        for text in texts:
            assert match(pattern, text) is slow_match(pattern, text), (pattern, text)
            checked += 1
    assert checked == 781 * 364


@pytest.mark.parametrize("piece", ["a*", "*a", "?*", "*?", "*", "a*:", "${a}*"])
def test_a_hostile_pattern_does_not_stop_the_tool(piece):
    # The same with re and ".*" did not end in 100 seconds, with only 8 stars.
    pattern = (piece * LONGEST_TEXT)[: LONGEST_TEXT - 1] + "!"
    start = time.process_time()
    assert not match(pattern, "a" * 2048)
    assert time.process_time() - start < 1  # really about 0.005


def test_many_different_letters_do_not_stop_it_either():
    # Each letter has its own set of places.
    pattern = "".join(chr(0x4E00 + number) for number in range(LONGEST_TEXT))
    start = time.process_time()
    assert match(pattern, pattern)
    assert time.process_time() - start < 2


def test_it_says_the_same_as_a_regular_expression_without_colons():
    for pattern in ("a*b?c*", "*a*a*", "?*?", "**a", "a**"):
        regex = re.compile(pattern.replace("?", ".").replace("*", ".*"))
        for letters in itertools.product("abc", repeat=5):
            text = "".join(letters)
            assert match(pattern, text) is bool(regex.fullmatch(text)), (pattern, text)
