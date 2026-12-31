"""Sigma correlations: rules that count what other rules find.

    correlation:
      type: event_count
      rules: ssh_failed_login
      group-by: source.ip
      timespan: 10m
      condition:
        gte: 5

One wrong password is normal. Five from the same address in ten minutes are not. No single event
shows this, so a rule for single events can never find it.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from math import inf
from typing import NamedTuple

from minisiem.detection import RuleError
from minisiem.schema import Number, SchemaError, find_field

NEEDED = ("type", "rules", "timespan")
KNOWN = (*NEEDED, "group-by", "condition", "generate")
COUNTING = ("event_count", "value_count")
IN_TIME = ("temporal", "temporal_ordered")
KINDS = (*COUNTING, *IN_TIME)

TIMESPAN = re.compile(r"([0-9]{1,9})([smhd])")
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86_400}
# Each new event needs a look at everything in the window around it.
LONGEST_DAYS = 30
MICROSECONDS = 1_000_000
MOST = 1_000_000


@dataclass(frozen=True)
class Correlation:
    id: str
    name: str
    title: str
    level: str
    techniques: tuple[str, ...]
    kind: str
    rules: tuple[str, ...]  # names or ids, as in the file. load_rules() makes ids of them
    group_by: tuple[str, ...]
    timespan: int  # in microseconds, as all times here
    at_least: int  # how many different events, values or rules must be in the window
    field: str = ""  # only for value_count: which values
    generate: bool = False  # do its rules also give alerts of their own?


class Hit(NamedTuple):
    """An event that one of the rules of a correlation has found."""

    time: int  # @timestamp in microseconds since 1970
    event: int  # its number in the database
    rule: int  # which rule: its place in Correlation.rules
    value: object = None  # what the event has in Correlation.field


def read_parts(raw: object) -> dict[str, object]:
    """Read the part "correlation" of a rule. Return the fields of Correlation that are in it."""
    if not isinstance(raw, dict):
        raise RuleError("needs a type, rules and a timespan")
    for name in raw:
        if name not in KNOWN:
            raise RuleError(f"{name!a} is not supported. Supported: {', '.join(KNOWN)}")
    for name in NEEDED:
        if raw.get(name) is None:
            raise RuleError(f"{name} is missing")
    kind = raw["type"]
    if kind not in KINDS:
        raise RuleError(f"type: {str(kind)!a} is not supported. Supported: {', '.join(KINDS)}")
    rules = _read_names("rules", raw["rules"])
    if kind in IN_TIME and len(rules) < 2:
        raise RuleError(f"rules: {kind} needs at least two")
    generate = raw.get("generate", "false")
    if generate not in ("true", "false"):
        raise RuleError("generate: must be true or false")
    group_by = _read_names("group-by", raw["group-by"]) if "group-by" in raw else ()
    for name in group_by:
        _check_field("group-by", name)
    at_least, field = _read_condition(kind, raw.get("condition"), len(rules))
    return {
        "kind": kind,
        "rules": rules,
        "group_by": group_by,
        "timespan": _read_timespan(raw["timespan"]),
        "at_least": at_least,
        "field": field,
        "generate": generate == "true",
    }


def _read_names(part: str, raw: object) -> tuple[str, ...]:
    names = raw if isinstance(raw, list) else [raw]
    if not names or not all(isinstance(name, str) and name for name in names):
        raise RuleError(f"{part}: must be a name or a list of names")
    if len(set(names)) < len(names):
        raise RuleError(f"{part}: a name is there twice")
    return tuple(names)


def _check_field(part: str, name: object) -> None:
    try:
        if find_field(str(name)).many:
            raise RuleError(f"{part}: {name!a} can have more than one value in an event")
    except SchemaError as error:
        raise RuleError(f"{part}: {error}") from error


def _read_timespan(raw: object) -> int:
    found = TIMESPAN.fullmatch(str(raw))
    seconds = int(found[1]) * SECONDS[found[2]] if found else 0
    if not 0 < seconds <= LONGEST_DAYS * SECONDS["d"]:
        raise RuleError(
            f"timespan: {str(raw)!a} is not possible. It is a number with s, m, h or d, such as "
            f"10m, and at most {LONGEST_DAYS}d"
        )
    return seconds * MICROSECONDS


def _read_condition(kind: str, raw: object, rules: int) -> tuple[int, str]:
    if kind in IN_TIME:
        if raw is not None:
            raise RuleError(f"condition: not possible for {kind}. All of its rules must fit")
        return rules, ""
    if not isinstance(raw, dict):
        raise RuleError(f"condition: {kind} needs one, such as 'gte: 5'")
    limits = {name: value for name, value in raw.items() if name != "field"}
    if len(limits) != 1 or not limits.keys() <= {"gte", "gt"}:
        # "Fewer than 5" is true in every quiet minute. Nothing arrives that could start a check.
        raise RuleError("condition: needs gte or gt, and nothing else is supported")
    [(name, value)] = limits.items()
    try:
        at_least = Number(1, MOST)(value) if name == "gte" else Number(0, MOST)(value) + 1
    except SchemaError as error:
        raise RuleError(f"condition: {name}: {error}") from error
    if (kind == "value_count") != ("field" in raw):
        raise RuleError("condition: value_count needs a field, and event_count cannot have one")
    if kind == "value_count":
        _check_field("condition", raw["field"])
    return at_least, str(raw.get("field", ""))


def find_complete(
    correlation: Correlation, hits: Iterable[Hit], is_new: Callable[[Hit], bool]
) -> Iterator[list[Hit]]:
    """Give the hits of each window that completes the correlation. The last hit completes it.

    The hits must be from one group and sorted by time. The window slides over them. It ends at the
    newest hit and is as long as the timespan. `is_new` gets this hit, and says if the window is
    already known. Then it is not given again.

    The windows of an attack are almost the same: 1 to 5, 2 to 6, 3 to 7. So a hit that was in the
    last one is not given a second time. Without this, 10,000 attempts would give 50 million hits.
    """
    window: deque[Hit] = deque()
    not_given: deque[Hit] = deque()  # the end of the window
    # How often is each event, value or rule in the window? The three types of correlation only
    # differ in what they count.
    counts: Counter[object] = Counter()
    # Only for temporal_ordered. For each rule: when did the newest chain begin that goes from the
    # first rule to this one, in the right order?
    chains = [-inf] * len(correlation.rules)
    for hit in hits:
        what = _what_counts(correlation, hit)
        if what is None:
            continue  # An event without the field has no value that could be counted.
        begin = hit.time - correlation.timespan
        window.append(hit)
        not_given.append(hit)
        counts[what] += 1
        while window[0].time < begin:
            old = _what_counts(correlation, window.popleft())
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
        while not_given[0].time < begin:
            not_given.popleft()
        if correlation.kind == "temporal_ordered":
            chains[hit.rule] = hit.time if hit.rule == 0 else chains[hit.rule - 1]
            complete = hit.rule == len(chains) - 1 and chains[-1] >= begin
        else:
            complete = len(counts) >= correlation.at_least
        if complete and is_new(hit):
            yield list(not_given)
            not_given.clear()


def _what_counts(correlation: Correlation, hit: Hit) -> object:
    if correlation.kind == "event_count":
        return hit.event
    return hit.value if correlation.kind == "value_count" else hit.rule
