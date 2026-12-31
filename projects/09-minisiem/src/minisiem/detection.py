r"""Turn a part of a Sigma rule into a test for events.

    selection:
        process.name: curl
        process.command_line|contains: ["/tmp/", "/dev/shm/"]

Each of these lines becomes a small function. It takes an event and says True or False. Larger
tests are made of smaller ones.

Everything that is not understood is an error. If it was skipped, the rule would still be in the
list, and everybody would believe that it works.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from ipaddress import ip_address, ip_network

import re2

from minisiem.schema import (
    OURS,
    Event,
    Field,
    Number,
    SchemaError,
    Value,
    address,
    domain,
    find_field,
    text,
)

Test = Callable[[Event], bool]
Fits = Callable[[Value], bool]

COMPARE = {"lt": operator.lt, "lte": operator.le, "gt": operator.gt, "gte": operator.ge}
FLAGS = ("i", "m", "s")
# How to compare. Only one of them is possible, and "is" is the normal one, without a modifier.
IN_TEXTS = ("contains", "startswith", "endswith", "re")
OPERATORS = (*IN_TEXTS, "cidr", *COMPARE, "exists")
MODIFIERS = (*OPERATORS, "all", "cased", *FLAGS)

# "\*", or "*", or normal text, or a "\" in front of anything else.
PIECE = re.compile(r"\\[\\*?]|[*?]|[^\\*?]+|\\")
WILDCARDS = {"*": ".*", "?": "."}


class RuleError(Exception):
    """The rule cannot be used. The text says why, and is safe to print."""


def all_of(tests: Sequence[Test]) -> Test:
    if len(tests) == 1:
        return tests[0]
    return lambda event: all(test(event) for test in tests)


def any_of(tests: Sequence[Test]) -> Test:
    if len(tests) == 1:
        return tests[0]
    return lambda event: any(test(event) for test in tests)


def negate(test: Test) -> Test:
    return lambda event: not test(event)


def read_search(raw: object, names: Mapping[str, str]) -> Test:
    """Read one search. `names` are the names that Sigma has for some of our fields."""
    if isinstance(raw, dict) and raw:
        # Fields with values. All of them must fit.
        return all_of([_read_line(key, value, names) for key, value in raw.items()])
    if isinstance(raw, list) and raw and not any(isinstance(each, list) for each in raw):
        # Several searches. One of them must fit.
        return any_of([read_search(each, names) for each in raw])
    if isinstance(raw, str):
        # A word without a field. It can be anywhere in the event.
        return _read_line("", raw, names)
    raise RuleError("needs fields with values, or words")


def _read_line(key: str, raw: object, names: Mapping[str, str]) -> Test:
    name, *modifiers = key.split("|")
    try:
        how = _find_operator(modifiers)
        values = raw if isinstance(raw, list) else [raw]
        if not values:
            raise RuleError("an empty list never fits")
        if not name:
            tests = [_word_test(how, modifiers, value) for value in values]
        else:
            name = names.get(name, name)
            field = find_field(name)
            if "all" in modifiers and how == "is" and not field.many:
                raise RuleError("has only one value, so it can never be all of these")
            tests = [_field_test(name, field, how, modifiers, value) for value in values]
    except (RuleError, SchemaError) as error:
        raise RuleError(f"{key!a}: {error}" if key else str(error)) from error
    return all_of(tests) if "all" in modifiers else any_of(tests)


def _find_operator(modifiers: list[str]) -> str:
    for modifier in modifiers:
        if modifier not in MODIFIERS:
            raise RuleError(
                f"the modifier {modifier!a} is not supported. Supported: {', '.join(MODIFIERS)}"
            )
    found = [modifier for modifier in modifiers if modifier in OPERATORS] or ["is"]
    if len(found) > 1 or len(set(modifiers)) < len(modifiers):
        raise RuleError("these modifiers are not possible together")
    [how] = found
    if how != "re" and any(flag in modifiers for flag in FLAGS):
        raise RuleError(f"{', '.join(FLAGS)} are only possible after re")
    if "cased" in modifiers and how not in ("is", "contains", "startswith", "endswith"):
        raise RuleError(f"cased is not possible with {how}")
    return how


def _word_test(how: str, modifiers: list[str], value: object) -> Test:
    if how not in ("is", "contains", "re"):
        raise RuleError(f"{how} needs a field")
    fits = _text_fits("contains" if how == "is" else how, modifiers, value)
    return lambda event: any(fits(each) for each in _all_texts(event))


def _all_texts(event: Event) -> Iterator[str]:
    for name, value in event.items():
        # The time, and what minisiem itself has written, are not a part of the log.
        if name != "@timestamp" and name not in OURS:
            yield from map(str, value if isinstance(value, list) else [value])


def _field_test(name: str, field: Field, how: str, modifiers: list[str], value: object) -> Test:
    if how == "exists":
        if value not in ("true", "false"):
            raise RuleError("exists needs true or false")
        return lambda event: (name in event) is (value == "true")
    if value is None:
        if how != "is":
            raise RuleError(f"null is not possible with {how}")
        return lambda event: name not in event
    fits = _find_fits(field, how, modifiers, value)
    if field.many:
        return lambda event: any(fits(each) for each in event.get(name, ()))
    # A field that is not there never fits. The event does not say that it has this value.
    return lambda event: name in event and fits(event[name])


def _find_fits(field: Field, how: str, modifiers: list[str], value: object) -> Fits:
    """Return a function that looks at one value of the event."""
    if field.check is domain:
        if "cased" in modifiers:
            raise RuleError("is always stored in small letters, so cased is not possible")
        if how in ("is", "endswith"):
            value = domain(value)  # "example.com." is stored as "example.com"
    if field.check in (text, domain) and how in ("is", *IN_TEXTS):
        return _text_fits(how, modifiers, value)
    if field.check is address and how == "cidr":
        network = _read_network(value)
        return lambda found: ip_address(str(found)) in network
    if isinstance(field.check, Number) and how in COMPARE:
        compare, limit = COMPARE[how], field.check(value)
        return lambda found: compare(found, limit)
    if how != "is" or "cased" in modifiers:
        help_ = ". For addresses, use cidr" if field.check is address else ""
        raise RuleError(f"{how if how != 'is' else 'cased'} is not possible with this field{help_}")
    # The same check as for an event. So 2001:DB8::1 is 2001:db8::1, and a word that no event can
    # have is an error.
    wanted = field.check(value)
    return lambda found: found == wanted


def _read_network(value: object) -> object:
    try:
        # Not without text(): for Python, the number 7 is the address 0.0.0.7.
        network = ip_network(text(value))
    except ValueError as error:
        raise RuleError(f"{value!a} is no network, such as 192.0.2.0/24") from error
    if network.version == 6 and network.network_address.ipv4_mapped:
        # The schema stores these addresses as IPv4, so this would never fit.
        raise RuleError(f"write {value!a} as an IPv4 network")
    return network


def _text_fits(how: str, modifiers: list[str], value: object) -> Fits:
    value = text(value)  # with the same replacements as in an event
    if not value and how != "is":
        raise RuleError("an empty text fits everything")
    if how == "re":
        flags = "".join(flag for flag in FLAGS if flag in modifiers)
        pattern = f"(?{flags}){value}" if flags else value
    else:
        # "s": a wildcard also fits a line break. Without it, a line break would hide a command.
        flags = "s" if "cased" in modifiers else "is"
        start = r"\A" if how in ("is", "startswith") else ""
        end = r"\z" if how in ("is", "endswith") else ""
        pattern = f"(?{flags}){start}{as_regex(value)}{end}"
    options = re2.Options()
    options.log_errors = False  # or RE2 itself writes to standard error
    try:
        find = re2.compile(pattern, options).search
    except re2.error as error:
        reason = error.args[0].decode("utf-8", "replace")
        raise RuleError(f"RE2 cannot read this regular expression: {reason!a}") from error
    return lambda found: find(found) is not None


def as_regex(value: str) -> str:
    r"""Return the regular expression for a text of Sigma.

    "*" is any text, and "?" is one character. "\*", "\?" and "\\" are the characters themselves.
    In front of anything else, "\" is normal, because Windows has it in every path.
    """
    return "".join(
        WILDCARDS.get(piece) or re2.escape(piece.removeprefix("\\") or piece)
        for piece in PIECE.findall(value)
    )
