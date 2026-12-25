"""Read detection rules from TOML.

Strict on purpose. A rule with a mistake finds nothing, and a scan that finds nothing looks
like good news. So everything that is not understood is an error.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

_FIELDS = ("id", "description", "keywords", "regex", "min_entropy")
# Tokens are written with at most 64 different characters, and log2(64) is 6. A rule that
# wants more would never find one.
_MOST_ENTROPY = 6


class RuleError(Exception):
    """The rules cannot be used. The text says why."""


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    keywords: tuple[str, ...]  # in lower case
    regex: re.Pattern[str]  # the group "secret" is the secret, the rest is context
    min_entropy: float


def builtin_rules() -> list[Rule]:
    return parse_rules(resources.files("secretsniff").joinpath("rules.toml").read_bytes())


def load_rules(path: str) -> list[Rule]:
    try:
        content = Path(path).read_bytes()
    except OSError as error:
        raise RuleError(f"cannot read {path!r}: {error.strerror}") from error
    return parse_rules(content)


def parse_rules(content: bytes) -> list[Rule]:
    try:
        document = tomllib.loads(content.decode())
    except (ValueError, RecursionError) as error:  # ValueError: no TOML, or no UTF-8
        raise RuleError(f"not valid TOML: {error}") from error

    _check_names(document, ("rules",), "the file")
    tables = document["rules"]
    if not isinstance(tables, list) or not tables:
        # A scan without rules would pass every time.
        raise RuleError("the file needs at least one rule, written as [[rules]]")
    rules = [_read_rule(table, f"rule {number}") for number, table in enumerate(tables, start=1)]

    ids = [rule.id for rule in rules]
    for rule_id in ids:
        if ids.count(rule_id) > 1:
            raise RuleError(f"two rules have the id {rule_id!r}")
    return rules


def _read_rule(table: object, place: str) -> Rule:
    if not isinstance(table, dict):
        raise RuleError(f"{place} must be a table, written as [[rules]]")
    _check_names(table, _FIELDS, place)

    rule_id, description, keywords = table["id"], table["description"], table["keywords"]
    if not isinstance(rule_id, str) or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", rule_id):
        raise RuleError(f"{place}: id must be lower case words such as 'github-token'")
    place = f"rule {rule_id!r}"
    if not isinstance(description, str) or not description or not description.isprintable():
        raise RuleError(f"{place}: description must be one line of text")
    if not isinstance(keywords, list) or not keywords:
        raise RuleError(f"{place}: keywords must be a list with at least one text")
    if not all(isinstance(keyword, str) and keyword for keyword in keywords):
        raise RuleError(f"{place}: every keyword must be a text, and not an empty one")
    return Rule(
        rule_id,
        description,
        tuple(keyword.lower() for keyword in keywords),
        _read_regex(table["regex"], place),
        _read_entropy(table["min_entropy"], place),
    )


def _check_names(table: dict[str, object], wanted: tuple[str, ...], place: str) -> None:
    for name in table:
        if name not in wanted:
            raise RuleError(f"{place}: unknown name {name!r}. Known here: {', '.join(wanted)}")
    for name in wanted:
        if name not in table:
            raise RuleError(f"{place}: {name} is missing")


def _read_regex(text: object, place: str) -> re.Pattern[str]:
    if not isinstance(text, str):
        raise RuleError(f"{place}: regex must be a text")
    try:
        # ASCII: without it, (?i)s also matches the long s of old German books. The keyword
        # check does not know that, so the two would disagree.
        regex = re.compile(text, re.ASCII)
    except (re.error, ValueError, OverflowError, RecursionError) as error:
        raise RuleError(f"{place}: regex is not valid: {error}") from error
    if "secret" not in regex.groupindex:
        raise RuleError(f"{place}: regex needs a group (?P<secret>...) around the secret")
    if regex.search(""):
        raise RuleError(f"{place}: regex also matches an empty text")
    return regex


def _read_entropy(value: object, place: str) -> float:
    # type() and not isinstance(): for Python, true is also the number 1.
    if type(value) not in (int, float) or not 0 <= value <= _MOST_ENTROPY:
        raise RuleError(f"{place}: min_entropy must be a number from 0 to {_MOST_ENTROPY}")
    return float(value)
