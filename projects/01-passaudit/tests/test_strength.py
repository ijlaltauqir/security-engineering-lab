import math
import time

import pytest

from passaudit.strength import ONLINE_RATE, estimate, load_words


@pytest.mark.parametrize(
    "password",
    ["password", "Password1!", "P@ssw0rd", "qwertyuiop", "abcdefgh", "11111111", "Karachi2024"],
)
def test_predictable_passwords_score_low(password):
    assert estimate(password).score <= 1


@pytest.mark.parametrize("password", ["kT9#vLq2Zx!8mWrD", "umber-tacit-plinth-gazebo-fjord"])
def test_unpredictable_passwords_score_high(password):
    assert estimate(password).score == 4


@pytest.mark.parametrize(
    ("password", "kind"),
    [
        ("dragonXkv", "word"),
        ("Dr@g0nXkv", "word"),
        ("nogardXkv", "word"),
        ("asdfghXkv", "keyboard"),
        ("1qaz2wsxT", "keyboard"),
        ("cdefghXkv", "sequence"),
        ("98765Xkvq", "sequence"),
        ("zzzzzzXkv", "repeat"),
        ("xk7xk7xk7", "repeat"),
        ("Xkvq1998", "year"),
    ],
)
def test_names_the_pattern(password, kind):
    assert kind in estimate(password).patterns


def test_leet_swaps_add_almost_nothing():
    plain, leet = estimate("password"), estimate("p@$$w0rd")
    assert leet.log10_guesses - plain.log10_guesses < 1


def test_longer_random_text_is_never_weaker():
    text = "kT9#vLq2Zx!8mWrD"
    costs = [estimate(text[:n]).log10_guesses for n in range(1, len(text) + 1)]
    assert costs == sorted(costs)


def test_empty_password_is_trivial():
    assert estimate("").score == 0


def test_unicode_that_changes_length_when_lowercased():
    # "İ".lower() is two characters long, which would shift every position.
    result = estimate("İpassword")
    assert result.length == 9
    assert "word" in result.patterns


def test_very_long_input_stays_fast():
    started = time.perf_counter()
    result = estimate("aB3$" * 50_000)
    assert time.perf_counter() - started < 2
    assert result.length == 200_000


def test_extra_wordlist_is_used(tmp_path):
    assert "word" not in estimate("zyxgloop").patterns
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("123456\nzyxgloop\n", encoding="utf-8")
    words = load_words(wordlist)
    assert "word" in estimate("zyxgloop", words).patterns
    assert "word" in estimate("password", words).patterns  # bundled list still applies


def test_crack_time_uses_half_the_search_space():
    result = estimate("kT9#vLq2")
    expected = 10**result.log10_guesses / (2 * ONLINE_RATE)
    assert math.isclose(result.seconds_to_crack(ONLINE_RATE), expected)
