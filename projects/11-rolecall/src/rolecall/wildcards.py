"""Does s3:Get* fit to s3:GetObject?

The usual way is a regular expression with ".*" for each star. But it tries one way after the other,
and a pattern with many stars has more ways than anybody can wait for. Here, all ways are walked at
the same time. So the work is never more than (letters in the text) x (letters in the pattern).
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum


class Wildcard(Enum):
    ONE = "?"
    MANY = "*"
    ANYTHING = "a value that is not known"  # like a star, and it can always go over a colon


Token = str | Wildcard  # a str is always one letter, and it only fits to itself
STARS = (Wildcard.MANY, Wildcard.ANYTHING)


def read_wildcards(text: str) -> list[Token]:
    signs: dict[str, Token] = {"*": Wildcard.MANY, "?": Wildcard.ONE}
    return [signs.get(letter, letter) for letter in text]


def fits(pattern: Sequence[Token], text: str) -> bool:
    """Say if the pattern fits to the whole text.

    An ARN has fields with colons between them. For AWS, a star stays in its field, but the last
    star of a field can go over the colon: arn:aws:s3:::shop* and arn:aws:sqs:*:orders.
    https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html
    """
    pattern = _join_stars(pattern)
    # Each int here is a set of places in the pattern. Bit 3 is set if place 3 is in the set.
    letters: dict[str, int] = {}
    ones = stars = free_stars = 0
    for place, token in enumerate(pattern):
        bit = 1 << place
        if token in STARS:
            stars |= bit
            last_in_field = place + 1 == len(pattern) or pattern[place + 1] == ":"
            if last_in_field or token is Wildcard.ANYTHING:
                free_stars |= bit
        elif token is Wildcard.ONE:
            ones |= bit
        else:
            letters[token] = letters.get(token, 0) | bit

    # In "here" are all places where we can be after the letters so far. At the start: place 0.
    here = 1
    here |= (here & stars) << 1  # a star can also stand for nothing, so we can be behind it too
    for letter in text:
        in_star = here & (free_stars if letter == ":" else stars)
        moves_on = here & (letters.get(letter, 0) | (0 if letter == ":" else ones))
        here = in_star | moves_on << 1
        here |= (here & stars) << 1
    at_the_end = 1 << len(pattern)
    return here & at_the_end != 0


def _join_stars(pattern: Sequence[Token]) -> list[Token]:
    """Make one star out of two. ** is the same as *, and fits() only steps over one of them."""
    joined: list[Token] = []
    for token in pattern:
        if token in STARS and joined and joined[-1] in STARS:
            if token is Wildcard.ANYTHING:
                joined[-1] = token
        else:
            joined.append(token)
    return joined
