"""Test the rules with events. Each rule has a file with test events in the same folder:

    rules/ssh_failed_login.yml
    rules/ssh_failed_login.tests.jsonl

Each line is one test case. It has an event, and says if the rule must find it, and why:

    {"match": true, "why": "a line from syslog", "event": {"@timestamp": "...", "message": "..."}}

The event goes through the same code as an event from outside. So what "minisiem add" would refuse
or change is also refused or changed here.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from minisiem.detection import RuleError
from minisiem.reader import parse_json
from minisiem.rules import Rule, read_file
from minisiem.schema import Event, SchemaError, parse_event

ENDING = ".tests.jsonl"
NAMES = ("match", "why", "event")


@dataclass(frozen=True)
class Case:
    line: int
    match: bool  # must the rule find the event?
    why: str
    event: Event


@dataclass
class Result:
    rule: Rule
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
            result.cases.append(_read_case(number, line, now))
        except SchemaError as error:
            result.problems.append(f"line {number}: {error}")
    # If a line cannot be read, the other checks would only complain that it is missing.
    if not result.problems:
        result.problems += _find_wrong_answers(rule, result.cases)
        result.problems += _find_gaps(rule, result.cases)
    return result


def _read_case(number: int, line: bytes, now: datetime) -> Case:
    raw = parse_json(line)
    if not isinstance(raw, dict) or set(raw) != set(NAMES):
        raise SchemaError(f"needs exactly these names: {', '.join(NAMES)}")
    # For Python, the text "false" is true.
    if not isinstance(raw["match"], bool):
        raise SchemaError("match: must be true or false")
    if not isinstance(raw["why"], str) or not raw["why"].strip():
        raise SchemaError("why: must be a text")
    return Case(number, raw["match"], raw["why"], parse_event(raw["event"], now))


def _find_wrong_answers(rule: Rule, cases: Sequence[Case]) -> list[str]:
    return [
        f"line {case.line}: the rule {'does not find' if case.match else 'finds'} this event: "
        f"{case.why!a}"
        for case in cases
        if rule.matches(case.event) != case.match
    ]


def _find_gaps(rule: Rule, cases: Sequence[Case]) -> list[str]:
    """Say what the cases do not test."""
    # The rule never finds an event of another program, even if its searches are wrong. So such a
    # case is allowed, but it proves nothing about the searches.
    seen = [case for case in cases if rule.looks_at(case.event)]
    gaps = []
    if not any(case.match for case in cases):
        gaps.append("there is no event that the rule must find")
    if all(case.match for case in seen):
        gaps.append("there is no event of the right logsource that the rule must not find")
    if gaps:
        return gaps
    # With "a or b", an event that fits a is enough for a match. Then nobody sees a mistake in b.
    for name, fits in rule.searches.items():
        answers = {fits(case.event) for case in seen}
        if len(answers) == 1:
            gaps.append(f"the search {name!a} fits {'every' if answers.pop() else 'no'} event")
    return gaps


def find_lost_files(paths: Sequence[Path], used: set[Path]) -> list[Path]:
    """Return test cases without a rule. Maybe somebody deleted the rule, and nobody noticed."""
    # isdir(), because until Python 3.12, rglob() raises an error for a name that is too long.
    found = [each for path in paths if os.path.isdir(path) for each in path.rglob("*" + ENDING)]
    return sorted(set(found) - used)
