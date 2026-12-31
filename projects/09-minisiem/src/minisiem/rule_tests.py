"""Test the rules with events. Each rule has a file with test events in the same folder:

    rules/ssh_failed_login.yml
    rules/ssh_failed_login.tests.jsonl

Each line is one test case. It has an event, and says if the rule must find it, and why:

    {"match": true, "why": "a line from syslog", "event": {"@timestamp": "...", "message": "..."}}

For a correlation, one event is not enough. There, it is "events", with a list.

An event goes through the same code as an event from outside. So what "minisiem add" would refuse or
change is also refused or changed here.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from minisiem.alerts import rules_with_matches, update
from minisiem.correlation import COUNTING, Correlation
from minisiem.detection import RuleError
from minisiem.reader import parse_json
from minisiem.rules import Loaded, Rule, read_file
from minisiem.schema import Event, SchemaError, parse_event
from minisiem.storage import add, open_in_memory

ENDING = ".tests.jsonl"


@dataclass(frozen=True)
class Case:
    line: int
    match: bool  # must the rule find something?
    why: str
    events: list[Event]  # only one, if it is not for a correlation


@dataclass
class Result:
    rule: Rule | Correlation
    path: Path  # the file with the cases
    cases: list[Case] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def count(self, match: bool) -> int:
        return sum(case.match is match for case in self.cases)


def file_for(rule_file: Path) -> Path:
    """Return the name of the file with the test cases for this rule."""
    # Not with_suffix(), because it raises an error for a path such as ".".
    return Path(os.path.splitext(rule_file)[0] + ENDING)


def try_rule(rule: Rule, rule_file: Path, now: datetime) -> Result:
    """Compare the rule with its test cases. It passes if there is no problem."""
    result = _read_cases(rule, rule_file, "event", now)
    # If a line cannot be read, the other checks would only complain that it is missing.
    if not result.problems:
        answers = [rule.matches(case.events[0]) for case in result.cases]
        result.problems += _find_wrong_answers(result.cases, answers)
        result.problems += _find_gaps(rule, result.cases)
    return result


def try_correlation(correlation: Correlation, loaded: Loaded, now: datetime) -> Result:
    """The same for a correlation. The events also go through the rules that it needs."""
    result = _read_cases(correlation, loaded.files[correlation.id], "events", now)
    if not result.problems:
        found = [_find_rules(case, loaded, now) for case in result.cases]
        answers = [correlation.id in rules for rules in found]
        result.problems += _find_wrong_answers(result.cases, answers)
        result.problems += _find_gaps_in_time(correlation, loaded, result.cases, found, now)
    return result


def _read_cases(rule: Rule | Correlation, rule_file: Path, what: str, now: datetime) -> Result:
    result = Result(rule, file_for(rule_file))
    try:
        data = read_file(result.path)
    except RuleError as error:
        # Also if there is no file. A rule without a test does not pass.
        result.problems.append(str(error))
        return result
    for number, line in enumerate(data.split(b"\n"), start=1):
        if not line.strip():
            continue
        try:
            result.cases.append(_read_case(number, line, what, now))
        except SchemaError as error:
            result.problems.append(f"line {number}: {error}")
    return result


def _read_case(number: int, line: bytes, what: str, now: datetime) -> Case:
    raw = parse_json(line)
    names = ("match", "why", what)
    if not isinstance(raw, dict) or set(raw) != set(names):
        raise SchemaError(f"needs exactly these names: {', '.join(names)}")
    # For Python, the text "false" is true.
    if not isinstance(raw["match"], bool):
        raise SchemaError("match: must be true or false")
    if not isinstance(raw["why"], str) or not raw["why"].strip():
        raise SchemaError("why: must be a text")
    events = raw[what] if what == "events" else [raw[what]]
    if not isinstance(events, list):
        raise SchemaError("events: must be a list")
    return Case(number, raw["match"], raw["why"], [parse_event(event, now) for event in events])


def _find_wrong_answers(cases: Sequence[Case], answers: Sequence[bool]) -> list[str]:
    return [
        f"line {case.line}: the rule {'does not find' if case.match else 'finds'} this: "
        f"{case.why!a}"
        for case, answer in zip(cases, answers, strict=True)
        if answer != case.match
    ]


def _find_gaps(rule: Rule, cases: Sequence[Case]) -> list[str]:
    """Say what the cases do not test."""
    # The rule never finds an event of another program, even if its searches are wrong. So such a
    # case is allowed, but it proves nothing about the searches.
    seen = [case for case in cases if rule.looks_at(case.events[0])]
    gaps = []
    if not any(case.match for case in cases):
        gaps.append("there is no event that the rule must find")
    if all(case.match for case in seen):
        gaps.append("there is no event of the right logsource that the rule must not find")
    if gaps:
        return gaps
    # With "a or b", an event that fits a is enough for a match. Then nobody sees a mistake in b.
    for name, fits in rule.searches.items():
        answers = {fits(case.events[0]) for case in seen}
        if len(answers) == 1:
            gaps.append(f"the search {name!a} fits {'every' if answers.pop() else 'no'} event")
    return gaps


def _find_rules(case: Case, loaded: Loaded, now: datetime) -> set[str]:
    """Return the ids of the rules that find something in these events."""
    # This is the same code as for "minisiem alert update", with a database only for this case.
    with closing(open_in_memory()) as db:
        add(db, case.events, max_bytes=None)
        update(db, loaded, now)
        return rules_with_matches(db)


def _find_gaps_in_time(
    correlation: Correlation,
    loaded: Loaded,
    cases: Sequence[Case],
    found: Sequence[set[str]],
    now: datetime,
) -> list[str]:
    """Say what the cases of a correlation do not test."""
    if not any(case.match for case in cases):
        return ["there are no events that the rule must find"]
    if correlation.kind in COUNTING and correlation.at_least == 1:
        # It finds everything that its rules find. It only says what belongs to the same alert.
        return []
    # If its rules find nothing, then the correlation finds nothing either, even if it is wrong.
    if not any(
        not case.match and rules.issuperset(correlation.rules)
        for case, rules in zip(cases, found, strict=True)
    ):
        return ["there are no events that only its rules must find, but not the correlation"]
    gaps = []
    for mistake, wrong in _small_mistakes(correlation):
        others = [wrong if each.id == wrong.id else each for each in loaded.correlations]
        changed = replace(loaded, correlations=others)
        if all((wrong.id in _find_rules(case, changed, now)) == case.match for case in cases):
            gaps.append(f"nobody would notice this mistake: {mistake}")
    return gaps


def _small_mistakes(correlation: Correlation) -> Iterator[tuple[str, Correlation]]:
    """Give the correlation with one mistake in it, for each mistake that people often make."""
    count, timespan = correlation.at_least, correlation.timespan
    if correlation.kind in COUNTING:
        for wrong in (count - 1, count + 1):
            yield f"{wrong} and not {count}", replace(correlation, at_least=wrong)
    yield "half of the timespan", replace(correlation, timespan=timespan // 2)
    yield "twice the timespan", replace(correlation, timespan=timespan * 2)
    if correlation.group_by:
        yield "no group-by", replace(correlation, group_by=())
    if correlation.kind == "value_count":
        yield "event_count and not value_count", replace(correlation, kind="event_count")
    if correlation.kind == "temporal_ordered":
        yield "temporal and not temporal_ordered", replace(correlation, kind="temporal")


def find_lost_files(paths: Sequence[Path], used: set[Path]) -> list[Path]:
    """Return test cases without a rule. Maybe somebody deleted the rule, and nobody noticed."""
    # isdir(), because until Python 3.12, rglob() raises an error for a name that is too long.
    found = [each for path in paths if os.path.isdir(path) for each in path.rglob("*" + ENDING)]
    return sorted(set(found) - used)
