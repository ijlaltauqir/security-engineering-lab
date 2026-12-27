import random
from collections import Counter
from itertools import product
from math import factorial, prod

import pytest

from vaultlite.generator import DIGITS, LOWER, SYMBOLS, UPPER, generate

GROUPS = [LOWER, UPPER, DIGITS, SYMBOLS]


def test_default():
    password = generate()
    assert len(password) == 20
    assert set(password) <= set("".join(GROUPS))


@pytest.mark.parametrize("length", [12, 13, 128])
@pytest.mark.parametrize("symbols", [True, False])
def test_every_password_has_every_group(length, symbols):
    wanted = GROUPS if symbols else GROUPS[:3]
    for _ in range(200):
        password = generate(length, symbols)
        assert len(password) == length
        assert set(password) <= set("".join(wanted))
        assert all(set(password) & set(group) for group in wanted)


@pytest.mark.parametrize("length", [-1, 0, 3, 11, 129])
def test_other_lengths_are_refused(length):
    # With 3 characters, there is no place for 4 groups, and the loop would never end.
    with pytest.raises(ValueError, match="from 12 to 128"):
        generate(length)


def test_groups_have_no_character_twice_and_none_that_looks_like_another():
    alphabet = "".join(GROUPS)
    assert len(set(alphabet)) == len(alphabet) == 67
    assert not set(alphabet) & set("lIO01|")


def test_the_module_random_is_not_used():
    random.seed(1)
    first = generate()
    random.seed(1)
    assert generate() != first


def test_no_character_is_more_likely_than_another():
    # The mistake "random byte % 67" makes the first 55 characters a third more likely.
    count = Counter("".join(generate(20) for _ in range(4000)))
    for group in GROUPS:
        average = sum(count[c] for c in group) / len(group)
        # About 1200 of each. A wrong alarm would need a distance of 7 standard deviations.
        assert all(0.8 * average < count[c] < 1.2 * average for c in group)


def test_no_allowed_password_is_more_likely_than_another():
    # "One of each group, then shuffle" also gives one of each, but then 36 of 100 passwords
    # have exactly one digit. If all passwords are equally likely, it is 47 of 100.
    def passwords_with(counts):
        arrangements = factorial(12) // prod(factorial(n) for n in counts)
        return arrangements * prod(len(g) ** n for g, n in zip(GROUPS, counts, strict=True))

    allowed = [counts for counts in product(range(1, 13), repeat=4) if sum(counts) == 12]
    one_digit = [counts for counts in allowed if counts[2] == 1]
    expected = sum(map(passwords_with, one_digit)) / sum(map(passwords_with, allowed))
    assert 0.46 < expected < 0.47

    tries = 6000
    found = sum(len(digits_in(generate(12))) == 1 for _ in range(tries)) / tries
    assert abs(found - expected) < 0.045  # 7 standard deviations


def digits_in(password):
    return [c for c in password if c in DIGITS]
