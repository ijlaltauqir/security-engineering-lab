"""Find readable text in any file, like the program strings. But this also finds UTF-16.

Windows keeps most of its text in UTF-16, with a zero byte after each letter: h.t.t.p. The program
strings does not show it if nobody asks for it, so it is a good place to hide an address.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from heapq import merge
from itertools import islice

SHORTEST = 4  # letters. In random bytes, shorter ones are everywhere
MOST = 1_000_000

# The + after {4,} means: never give a letter back and try again. This keeps hostile files fast.
ASCII = re.compile(rb"[\t -~]{4,}+")
UTF16 = re.compile(rb"(?:[\t -~]\0){4,}+")
LETTER = re.compile(rb"[\t -~]")


@dataclass(frozen=True, slots=True)
class Text:
    offset: int
    encoding: str  # "ascii" or "utf-16"
    text: str


def find_strings(data: bytes, shortest: int) -> tuple[list[Text], list[str]]:
    """Return the texts in the order of the file, and what is missing in the list."""
    ascii_texts = ((found.start(), "ascii", found[0]) for found in ASCII.finditer(data))
    wide_texts = ((offset, "utf-16", text) for offset, text in find_utf16(data))
    texts = (
        Text(offset, encoding, text.decode("ascii"))
        for offset, encoding, text in merge(ascii_texts, wide_texts)
        if len(text) >= shortest
    )
    strings = list(islice(texts, MOST))
    if next(texts, None):
        return strings, [f"there are more than {MOST:,} strings, and the others are missing"]
    return strings, []


def find_utf16(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Return where each UTF-16 text begins, and the text without the zeros."""
    for found in UTF16.finditer(data):
        yield found.start(), found[0][::2]
