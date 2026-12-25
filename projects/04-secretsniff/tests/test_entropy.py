import math

import pytest
from fakes import ALNUM, HEX, pick, seeded

from secretsniff.entropy import entropy


@pytest.mark.parametrize(
    ("text", "bits"),
    [
        ("", 0),
        ("a", 0),
        ("aaaaaaaa", 0),
        ("ab", 1),
        ("aabb", 1),
        ("abcd", 2),
        ("0123456789abcdef", 4),
    ],
)
def test_known_values(text, bits):
    assert entropy(text) == bits


def test_a_known_word():
    # 7 different letters, and only the s is there twice: 6 * 1/8 * 3 bits + 2/8 * 2 bits.
    assert entropy("password") == pytest.approx(2.75)


def test_the_order_does_not_matter():
    # This is why entropy alone cannot tell a random key from the alphabet.
    text = "abcdefghijklmnop"
    shuffled = "".join(seeded(1).sample(text, k=len(text)))
    assert entropy(shuffled) == entropy(text) == 4


@pytest.mark.parametrize("length", [1, 8, 16, 100, 1000])
def test_the_upper_limits(length):
    rng = seeded(length)
    assert entropy(pick(rng, ALNUM, length)) <= math.log2(length) + 1e-9
    assert entropy(pick(rng, HEX, length)) <= 4
