"""Read Sigma rules from files. https://sigmahq.io

A rule that cannot be used is a problem with a name and a reason, and never a silent skip. The
README says which part of Sigma is supported.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import ClassVar

import yaml

from minisiem.condition import NAME, RESERVED, read_condition
from minisiem.correlation import Correlation, read_parts
from minisiem.detection import RuleError, Test, read_search
from minisiem.logsource import read_logsource
from minisiem.schema import Event

NEEDED = ("title", "id", "level")
# What a rule for single events needs too. A correlation has the part "correlation" instead.
FOR_EVENTS = ("logsource", "detection")
# These are for people. minisiem does not need them.
FOR_PEOPLE = (
    "description",
    "references",
    "author",
    "date",
    "modified",
    "license",
    "related",
    "falsepositives",
    "fields",
)
KNOWN = ("name", "tags", "status", "taxonomy", *FOR_PEOPLE)

LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
TECHNIQUE = re.compile(r"attack\.(t[0-9]{4}(\.[0-9]{3})?)")
LARGEST_FILE = 1_000_000
# YAML has more types, and a file can ask for them with "!!int". Sigma needs only these.
YAML_NULL, YAML_TEXT = "tag:yaml.org,2002:null", "tag:yaml.org,2002:str"
YAML_TYPES = (YAML_NULL, YAML_TEXT, "tag:yaml.org,2002:seq", "tag:yaml.org,2002:map")


@dataclass(frozen=True)
class Rule:
    id: str
    name: str  # for correlations, because nobody can read an id. It can be empty
    title: str
    level: str
    techniques: tuple[str, ...]  # of MITRE ATT&CK, such as T1110.001
    looks_at: Test  # the logsource: is this the right kind of event?
    searches: Mapping[str, Test]
    condition: Test  # puts the searches together

    def matches(self, event: Event) -> bool:
        return self.looks_at(event) and self.condition(event)


@dataclass
class Loaded:
    rules: list[Rule] = field(default_factory=list)
    # Each one comes after the rules and correlations that it needs.
    correlations: list[Correlation] = field(default_factory=list)
    files: dict[str, Path] = field(default_factory=dict)  # from which file, for the id of a rule
    problems: list[tuple[Path, str]] = field(default_factory=list)  # which file, and why

    def with_alerts(self) -> set[str]:
        """Return the ids of the rules that give alerts.

        This is as in Sigma. A rule that is only a part of a correlation gives no alert of its own,
        except if the correlation has "generate: true". And the level "informational" is for normal
        things that a correlation needs, such as a login that works.
        """
        silent = {part for each in self.correlations if not each.generate for part in each.rules}
        return {
            rule.id
            for rule in (*self.rules, *self.correlations)
            if rule.level != "informational" and rule.id not in silent
        }


class RuleYaml(yaml.SafeLoader):
    """YAML without its surprises.

    Normally, "no" is False, "010" is 8, and "22:22" is 1342. Then a rule would look for something
    else than its author. Here, only null has a meaning, and everything else is a text. The schema
    knows which fields are numbers.
    """

    yaml_implicit_resolvers: ClassVar = {}

    def compose_node(self, parent: yaml.Node | None, index: object) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            # Some short lines with aliases of aliases can become gigabytes.
            raise _yaml_error("aliases are not supported", self.peek_event().start_mark)
        node = super().compose_node(parent, index)
        if node.tag not in YAML_TYPES:
            # The library has a function for each type, and "!!timestamp x" makes one of them crash.
            raise _yaml_error(f"the type {node.tag!a} is not supported", node.start_mark)
        return node

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[str, object]:
        seen: set[str] = set()
        for key, _ in node.value:
            if key.tag != YAML_TEXT:
                raise _yaml_error("a name must be a text", key.start_mark)
            # YAML forbids this, but the library takes the last one and forgets the first one.
            if key.value in seen:
                raise _yaml_error(f"{key.value!a} is there twice", key.start_mark)
            seen.add(key.value)
        return super().construct_mapping(node, deep)


RuleYaml.add_implicit_resolver(YAML_NULL, re.compile(r"(~|null|Null|NULL|)\Z"), ["~", "n", "N", ""])


def _yaml_error(problem: str, mark: yaml.Mark) -> yaml.MarkedYAMLError:
    return yaml.MarkedYAMLError(problem=problem, problem_mark=mark)


def load_rules(paths: Sequence[Path]) -> Loaded:
    """Read files, and all .yml and .yaml files in folders."""
    loaded = Loaded()
    correlations: list[Correlation] = []
    known: dict[str, Path] = {}  # ids and names
    for path in _find_files(paths, loaded.problems):
        try:
            rule = read_rule(read_file(path))
            for what, key in (("id", rule.id), ("name", rule.name)):
                if key in known:
                    raise RuleError(f"the same {what} as {str(known[key])!a}")
        except RuleError as error:
            loaded.problems.append((path, str(error)))
            continue
        known.update({key: path for key in (rule.id, rule.name) if key})
        loaded.files[rule.id] = path
        if isinstance(rule, Correlation):
            correlations.append(rule)
        else:
            loaded.rules.append(rule)
    _connect(loaded, correlations)
    return loaded


def _connect(loaded: Loaded, waiting: list[Correlation]) -> None:
    """Find the rules of each correlation. A correlation can also need another correlation."""
    ids = {key: rule.id for rule in loaded.rules for key in (rule.id, rule.name)}
    problems: dict[str, str] = {}
    while ready := [each for each in waiting if all(name in ids for name in each.rules)]:
        for each in ready:
            waiting.remove(each)
            rules = tuple(ids[name] for name in each.rules)
            if len(set(rules)) < len(rules):
                problems[each.id] = "a rule is there twice, with its name and with its id"
                continue
            ids[each.id] = ids[each.name] = each.id
            loaded.correlations.append(replace(each, rules=rules))
    # What is left can never work. Two correlations that need each other are here too.
    for each in waiting:
        missing = next(name for name in each.rules if name not in ids)
        problems[each.id] = (
            f"no {missing!a}: it is not here, it cannot be used, or it needs this correlation too"
        )
    for number, reason in problems.items():
        loaded.problems.append((loaded.files.pop(number), f"correlation: rules: {reason}"))


def _find_files(paths: Sequence[Path], problems: list[tuple[Path, str]]) -> Iterator[Path]:
    for path in paths:
        # Not path.is_dir(), because it raises an error if we may not look.
        if not os.path.isdir(path):
            yield path
            continue
        count = 0
        # Not rglob(), because it says nothing about a folder that it may not read.
        for folder, folders, files in os.walk(path, onerror=lambda e: _add(problems, e)):
            folders.sort()
            for name in folders:
                if Path(folder, name).is_symlink():
                    problems.append((Path(folder, name), "a link to a folder is not followed"))
            for name in sorted(files):
                if name.lower().endswith((".yml", ".yaml")):
                    count += 1
                    yield Path(folder, name)
        if not count:
            problems.append((path, "no .yml file in this folder"))


def _add(problems: list[tuple[Path, str]], error: OSError) -> None:
    problems.append((Path(error.filename), f"cannot read it: {error.strerror}"))


def read_file(path: Path) -> bytes:
    try:
        # A pipe with the name of a rule would wait for ever.
        if path.exists() and not path.is_file():
            raise RuleError("not a normal file")
        with open(path, "rb") as file:
            data = file.read(LARGEST_FILE + 1)
    except OSError as error:
        raise RuleError(f"cannot read it: {error.strerror}") from error
    if len(data) > LARGEST_FILE:
        raise RuleError(f"more than {LARGEST_FILE:,} bytes")
    return data


def read_rule(data: bytes) -> Rule | Correlation:
    raw = _read_yaml(data)
    if not isinstance(raw, dict):
        raise RuleError("not a Sigma rule")
    needed = (*NEEDED, *(("correlation",) if "correlation" in raw else FOR_EVENTS))
    for name in raw:
        if name not in needed and name not in KNOWN:
            supported = ", ".join((*needed, *KNOWN))
            raise RuleError(f"{name!a} is not supported. Supported: {supported}")
    for name in needed:
        if raw.get(name) is None:
            raise RuleError(f"{name} is missing")
    # The title goes to the terminal. A rule from the internet could clear the screen with it.
    for name in ("title", "name"):
        value = raw.get(name, "")
        if not isinstance(value, str) or not value.isprintable():
            raise RuleError(f"{name}: must be one line of text")
    rule_id = str(raw["id"]).lower()
    if not UUID.fullmatch(rule_id):
        raise RuleError("id: must be a UUID, such as the output of 'uuidgen'")
    _check_word(raw, "level", LEVELS)
    _check_word(raw, "status", STATUSES)
    _check_word(raw, "taxonomy", ("sigma",))
    techniques = _read_techniques(raw.get("tags"))
    about = (rule_id, raw.get("name", ""), raw["title"], raw["level"], techniques)
    if "correlation" not in raw:
        return Rule(*about, *_read_tests(raw))
    try:
        return Correlation(*about, **read_parts(raw["correlation"]))
    except RuleError as error:
        raise RuleError(f"correlation: {error}") from error


def _read_yaml(data: bytes) -> object:
    try:
        return yaml.load(data, RuleYaml)  # noqa: S506 - it is a SafeLoader, with less in it
    except yaml.MarkedYAMLError as error:
        line = error.problem_mark.line + 1
        raise RuleError(f"line {line}: {ascii(error.problem)[1:-1]}") from error
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise RuleError("not valid YAML") from error


def _check_word(raw: dict[str, object], name: str, words: Sequence[str]) -> None:
    if raw.get(name) is not None and raw[name] not in words:
        raise RuleError(f"{name}: not one of: {', '.join(words)}")


def _read_techniques(tags: object) -> tuple[str, ...]:
    techniques = []
    for tag in tags if isinstance(tags, list) else [] if tags is None else [tags]:
        if re.match(r"attack\.t[0-9]", str(tag)):
            found = TECHNIQUE.fullmatch(str(tag))
            if not found:
                raise RuleError(f"tags: {str(tag)!a} is no technique, such as attack.t1110.001")
            techniques.append(found[1].upper())
    return tuple(techniques)


def _read_tests(raw: dict[str, object]) -> tuple[Test, dict[str, Test], Test]:
    try:
        looks_at, names = read_logsource(raw["logsource"])
    except RuleError as error:
        raise RuleError(f"logsource: {error}") from error
    detection = raw["detection"]
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        raise RuleError("detection: needs searches and one condition")
    searches: dict[str, Test] = {}
    for name, search in detection.items():
        if name == "condition":
            continue
        if name == "timeframe":
            raise RuleError("detection: timeframe is not supported")
        if name in RESERVED or not NAME.fullmatch(name):
            raise RuleError(f"detection: {name!a} is not possible as a name")
        try:
            searches[name] = read_search(search, names)
        except RuleError as error:
            raise RuleError(f"detection: {name}: {error}") from error
    try:
        condition = read_condition(detection["condition"], searches)
    except RuleError as error:
        raise RuleError(f"detection: condition: {error}") from error
    return looks_at, searches, condition


def detect(rules: Sequence[Rule], event: Event) -> list[Rule]:
    """Return the rules that match this event."""
    return [rule for rule in rules if rule.matches(event)]
