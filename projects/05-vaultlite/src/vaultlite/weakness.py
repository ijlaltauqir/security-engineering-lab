"""Find passwords that are easy to guess, or that are used more than once.

passaudit judges each password alone. This module adds what only the vault knows: the other
entries, the username and the website. No result ever contains a password.
"""

from __future__ import annotations

import re
from collections import ChainMap, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from passaudit.strength import estimate

from vaultlite.entries import Entry
from vaultlite.kdf import same_password

# passaudit is happy with 3, but it also wants 15 characters. Many websites do not allow so
# many, so here the guesses alone must be enough. 4 is 10,000,000,000 guesses or more.
MIN_SCORE = 4

# A random password often has three letters like "ali" or "com" somewhere, but almost never
# four that fit. With 3, random passwords of 12 characters were reported by mistake.
MIN_OWN_WORD = 4

# If one password is everywhere, a full list for each entry would be endless.
SHOWN_NAMES = 3


@dataclass(frozen=True)
class Audit:
    """What is wrong with each password. An empty list means that nothing was found."""

    master: list[str]
    entries: dict[str, list[str]]


def too_easy(password: str, words: Mapping[str, int]) -> list[str]:
    """Say why this password is easy to guess. ``words`` are common ones with their rank."""
    strength = estimate(password, words)
    if strength.score >= MIN_SCORE:
        return []
    return [f"Too easy to guess: about 10^{strength.log10_guesses:.0f} guesses.", *strength.advice]


def judge(entries: dict[str, Entry], master: str, words: Mapping[str, int]) -> Audit:
    names_with = defaultdict(list)
    for name in sorted(entries, key=str.casefold):
        names_with[entries[name].password].append(name)

    found = {}
    for name in sorted(entries, key=str.casefold):
        entry = entries[name]
        problems = too_easy(entry.password, words)
        if not problems and too_easy(entry.password, ChainMap(_own_words(name, entry), words)):
            problems.append("Easy to guess with the name, the username or the URL of this entry.")
        same = names_with[entry.password]
        if len(same) > 1:
            # One name more than needed, because the entry itself can be one of them.
            others = [repr(other) for other in same[: SHOWN_NAMES + 1] if other != name]
            shown = ", ".join(others[:SHOWN_NAMES])
            more = len(same) - 1 - SHOWN_NAMES
            end = f" and {more} more" if more > 0 else ""
            problems.append(f"The same as for {shown}{end}. A thief tries it there too.")
        if same_password(entry.password, master):
            problems.append("The same as the master password. A thief can open the vault with it.")
        found[name] = problems
    return Audit(too_easy(master, words), found)


def _own_words(name: str, entry: Entry) -> dict[str, int]:
    """Return the words that somebody who attacks this one account tries first."""
    text = f"{name} {entry.username} {entry.url}".lower()
    # Rank 1, like the most common password of the world.
    return {word: 1 for word in re.split(r"[\W_]+", text) if len(word) >= MIN_OWN_WORD}
