"""Search a file with the YARA rules in rules.yar.

YARA is the usual language for such rules, so analysts can read and share them. YARA-X is its new
version, written in Rust. The old one is written in C, and there, one bug can be enough for a
hostile file to take over the program that reads it.
"""

from __future__ import annotations

from functools import cache
from importlib import resources

import yara_x

from peek.disguise import Finding

TIMEOUT = 60  # seconds. The slowest file with 100 MB in the README needs 3
LONGEST = 60  # letters of a text in the report


@cache
def load_rules() -> yara_x.Rules:
    # An error in the rules ends the program. A report without them would look harmless.
    return yara_x.compile(resources.files("peek").joinpath("rules.yar").read_text("utf-8"))


def find_rules(data: bytes) -> tuple[list[Finding], list[str]]:
    """Return a finding for each rule that fits, and why the search is perhaps not complete."""
    scanner = yara_x.Scanner(load_rules())
    scanner.set_timeout(TIMEOUT)
    # The report has only the first place of each text. A hostile file can have a million.
    scanner.max_matches_per_pattern(1)
    try:
        rules = scanner.scan(data).matching_rules
    except (yara_x.TimeoutError, yara_x.ScanError) as error:
        return [], [f"the search with the YARA rules did not finish: {error}"]
    return [_describe(rule, data) for rule in rules], []


def _describe(rule: yara_x.Rule, data: bytes) -> Finding:
    about = dict(rule.metadata)
    places = [_quote(match, data) for pattern in rule.patterns for match in pattern.matches]
    return Finding(
        rule=rule.identifier,
        technique=about["technique"],
        evidence=f"{about['description']}: {', '.join(places)}",
    )


def _quote(match: yara_x.Match, data: bytes) -> str:
    text = data[match.offset : match.offset + match.length]
    key = match.xor_key or 0  # None if the rule does not look for XOR
    text = bytes(byte ^ key for byte in text)
    if not any(text[1::2]):  # UTF-16
        text = text[::2]
    quoted = text[:LONGEST].decode("ascii", "backslashreplace")
    return f'"{quoted}" at 0x{match.offset:x}' + (f" with the XOR key 0x{key:02x}" if key else "")
