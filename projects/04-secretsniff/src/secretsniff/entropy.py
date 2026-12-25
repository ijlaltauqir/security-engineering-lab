"""Shannon entropy: how evenly a text uses its characters."""

from __future__ import annotations

from collections import Counter
from math import log2


def entropy(text: str) -> float:
    """Return the entropy in bits per character.

    "aaaa" has 0 bits. A text with n different characters, each used equally often, has
    log2(n) bits. So hex can never have more than 4, base64 never more than 6, and a text
    of 8 characters never more than 3, however random it is.
    """
    length = len(text)
    return sum(count / length * log2(length / count) for count in Counter(text).values())
