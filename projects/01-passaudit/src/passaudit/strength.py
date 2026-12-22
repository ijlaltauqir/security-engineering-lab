"""Estimate how many guesses an attacker needs to find a password.

Counting character classes ("one capital, one digit, one symbol") rewards
passwords like ``Password1!`` that crack in seconds. Real cracking tools try
words, keyboard walks, sequences and years first, so this module does too: it
finds those patterns, then picks the cheapest way to cover the whole password.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

# Guesses per second for two situations. Both are round, order-of-magnitude figures.
ONLINE_RATE = 10  # login form with weak rate limiting
OFFLINE_FAST_RATE = 1e11  # stolen unsalted fast hashes (NTLM, MD5) on a GPU rig

# Guesses (as log10) needed to reach scores 1, 2, 3 and 4.
SCORE_THRESHOLDS = (3, 6, 8, 10)

# Cost of one character that belongs to no pattern: 10 guesses. The true figure
# for a random character is higher, so the estimate errs on the strict side.
UNKNOWN_CHAR_LOG10 = 1.0

MAX_LENGTH = 256  # keeps the quadratic search fast on hostile input
MAX_WORD = 32

LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s"})
KEYBOARD_ROWS = (
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm",
)

ADVICE = {
    "word": "Contains a common word or password. Swapping letters for symbols does not help.",
    "keyboard": "Contains a keyboard walk such as neighbouring keys in a row.",
    "sequence": "Contains a sequence such as consecutive letters or digits.",
    "repeat": "Contains repeated characters or a repeated block.",
    "year": "Contains a year, which attackers append first.",
}


@dataclass(frozen=True)
class Match:
    """A guessable pattern covering ``password[start:end]``."""

    kind: str
    start: int
    end: int
    log10_guesses: float


@dataclass(frozen=True)
class Strength:
    length: int
    log10_guesses: float
    score: int  # 0 (trivial) to 4 (strong)
    patterns: tuple[str, ...]

    @property
    def advice(self) -> list[str]:
        return [ADVICE[kind] for kind in self.patterns]

    def seconds_to_crack(self, guesses_per_second: float) -> float:
        # An attacker finds the password halfway through on average.
        exponent = self.log10_guesses - math.log10(2 * guesses_per_second)
        return 10**exponent if exponent < 300 else math.inf


@lru_cache(maxsize=1)
def bundled_words() -> dict[str, int]:
    text = resources.files("passaudit").joinpath("data/common.txt").read_text("utf-8")
    return _rank(text.splitlines())


def load_words(path: Path, limit: int = 200_000) -> dict[str, int]:
    """Read a ranked wordlist (most common first), such as rockyou.txt."""
    with path.open(encoding="utf-8", errors="ignore") as handle:
        extra = [line.strip() for _, line in zip(range(limit), handle, strict=False)]
    # Keep the better (lower) rank when a word is in both lists.
    ranks = _rank(extra)
    for word, rank in bundled_words().items():
        ranks[word] = min(rank, ranks.get(word, rank))
    return ranks


def _rank(words: Iterable[str]) -> dict[str, int]:
    ranks: dict[str, int] = {}
    for word in words:
        key = word.lower()
        if len(key) >= 3:
            ranks.setdefault(key, len(ranks) + 1)
    return ranks


def estimate(password: str, words: dict[str, int] | None = None) -> Strength:
    """Return the cheapest pattern-based guess count for ``password``."""
    if not password:
        return Strength(length=0, log10_guesses=0.0, score=0, patterns=())

    text = password[:MAX_LENGTH]
    matches = _find_matches(text, words if words is not None else bundled_words())
    log10_guesses, used = _cheapest_cover(text, matches)
    # Characters past the limit are ignored, which can only lower the estimate.
    score = sum(log10_guesses >= threshold for threshold in SCORE_THRESHOLDS)
    kinds = tuple(dict.fromkeys(match.kind for match in used))
    return Strength(len(password), log10_guesses, score, kinds)


def _cheapest_cover(text: str, matches: list[Match]) -> tuple[float, list[Match]]:
    """Dynamic programming: ``best[i]`` is the lowest cost of the first i characters."""
    ending_at: dict[int, list[Match]] = {}
    for match in matches:
        ending_at.setdefault(match.end, []).append(match)

    best = [0.0] * (len(text) + 1)
    via: list[Match | None] = [None] * (len(text) + 1)
    for end in range(1, len(text) + 1):
        best[end] = best[end - 1] + UNKNOWN_CHAR_LOG10
        for match in ending_at.get(end, []):
            cost = best[match.start] + match.log10_guesses
            if cost < best[end]:
                best[end], via[end] = cost, match

    used: list[Match] = []
    position = len(text)
    while position > 0:
        match = via[position]
        if match is None:
            position -= 1
        else:
            used.append(match)
            position = match.start
    return best[-1], used[::-1]


def _find_matches(text: str, words: dict[str, int]) -> list[Match]:
    return [
        *_word_matches(text, words),
        *_keyboard_matches(text),
        *_sequence_matches(text),
        *_repeat_matches(text),
        *_year_matches(text),
    ]


def _word_matches(text: str, words: dict[str, int]) -> Iterable[Match]:
    lowered = text.lower()
    # Lowercasing can change the length of a few Unicode strings; positions must line up.
    if len(lowered) != len(text):
        lowered = "".join(c.lower() if len(c.lower()) == 1 else c for c in text)
    plain = lowered.translate(LEET)

    for start in range(len(text)):
        for end in range(start + 3, min(len(text), start + MAX_WORD) + 1):
            original = text[start:end]
            candidates = (
                (lowered[start:end], 1),
                (plain[start:end], 4),  # cracking rules try leet swaps early
                (lowered[start:end][::-1], 2),
            )
            costs = [words[word] * factor for word, factor in candidates if word in words]
            if costs:
                guesses = min(costs) * _case_factor(original)
                yield Match("word", start, end, math.log10(guesses + 1))


def _case_factor(word: str) -> int:
    uppers = sum(c.isupper() for c in word)
    if uppers == 0:
        return 1
    if word.isupper() or (uppers == 1 and word[0].isupper()):
        return 2
    return 2 ** min(uppers + 1, 10)


def _keyboard_matches(text: str) -> Iterable[Match]:
    lowered = text.lower()
    walks = [walk for row in KEYBOARD_ROWS for walk in (row, row[::-1])]
    for start in range(len(text)):
        for end in range(start + 4, min(len(text), start + 28) + 1):
            if not any(lowered[start:end] in walk for walk in walks):
                break
            # Starting key, length and direction: few choices for an attacker.
            yield Match("keyboard", start, end, math.log10(40 * (end - start)))


def _sequence_matches(text: str) -> Iterable[Match]:
    start = 0
    while start < len(text) - 2:
        step = ord(text[start + 1]) - ord(text[start])
        end = start + 2
        while end < len(text) and ord(text[end]) - ord(text[end - 1]) == step:
            end += 1
        if abs(step) == 1 and end - start >= 3 and text[start:end].isalnum():
            yield Match("sequence", start, end, math.log10(20 * (end - start)))
        start = max(end - 1, start + 1)


def _repeat_matches(text: str) -> Iterable[Match]:
    for found in re.finditer(r"(.{1,16}?)\1+", text, flags=re.DOTALL):
        block, whole = found.group(1), found.group(0)
        if len(whole) < 3:
            continue
        # The attacker guesses the block once, then how often it repeats.
        block_cost = len(block) * UNKNOWN_CHAR_LOG10
        yield Match(
            "repeat",
            found.start(),
            found.end(),
            block_cost + math.log10(len(whole) // len(block)),
        )


def _year_matches(text: str) -> Iterable[Match]:
    for found in re.finditer(r"(?=(19[5-9]\d|20[0-4]\d))", text):
        yield Match("year", found.start(), found.start() + 4, math.log10(100))
