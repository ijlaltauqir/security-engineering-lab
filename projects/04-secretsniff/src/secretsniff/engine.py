"""Find secrets in a text.

Three steps for each rule, from cheap to strict: is one of the keywords in the text, does
the regex match, and does the secret look random enough.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from secretsniff.entropy import entropy
from secretsniff.rules import Rule

# A plain hash of a weak password is not safe, because anybody can hash a list of passwords and
# compare. This key is new in every run and is never stored, so nobody else can do that.
_KEY = secrets.token_bytes(32)


@dataclass(frozen=True)
class Finding:
    """Where a secret is. It holds no part of the secret, so nobody can print it by mistake."""

    rule: Rule
    line: int  # both count from 1, as in an editor
    column: int
    entropy: float
    fingerprint: bytes  # the same for the same secret, but only in this run


def find_secrets(text: str, rules: Iterable[Rule]) -> list[Finding]:
    """Return one finding for each secret, in the order of the text.

    If two rules find the same secret, the earlier rule wins. So precise rules come first.
    """
    lowered = text.lower()
    taken = bytearray(len(text))  # 1 for every character that is part of a found secret
    found: list[tuple[int, int, int, Rule]] = []
    for rule in rules:
        if not any(keyword in lowered for keyword in rule.keywords):
            continue
        for start, end, match_end in _matches(text, rule):
            if not any(taken[start:end]):
                taken[start:end] = b"\x01" * (end - start)
                found.append((start, end, match_end, rule))
    found.sort(key=lambda secret: secret[0])
    return list(_locate(text, found))


def _matches(text: str, rule: Rule) -> Iterator[tuple[int, int, int]]:
    """Yield the start and end of every secret that this rule accepts, and the end of the match."""
    position = 0
    while position < len(text) and (match := rule.regex.search(text, position)):
        # A group in an unused branch of the regex is empty. Then the whole match counts.
        start, end = match.span("secret" if match["secret"] else 0)
        position = end
        if entropy(text[start:end]) >= rule.min_entropy:
            yield start, end, match.end()
        elif start > match.start():
            # Not random, but it can be the name of the next secret, as in
            # password: secret_key = "...". So go on at the value, not behind it.
            position = start
        # Some regexes can match without any character. Without this line, they never end.
        position = max(position, match.start() + 1)


def _locate(text: str, found: list[tuple[int, int, int, Rule]]) -> Iterator[Finding]:
    """Turn positions into lines and columns, in one pass over the text."""
    line, line_start, counted = 1, 0, 0
    for start, end, match_end, rule in found:
        line += text.count("\n", counted, start)
        line_start = max(line_start, text.rfind("\n", counted, start) + 1)
        counted = start
        # Up to the end of the match, not only of the secret. Two different SSH keys can have the
        # same first line, and then the rest of the match is the only difference.
        whole = text[start:match_end].encode(errors="backslashreplace")
        yield Finding(
            rule,
            line,
            start - line_start + 1,
            entropy(text[start:end]),
            hmac.digest(_KEY, whole, "sha256"),
        )
