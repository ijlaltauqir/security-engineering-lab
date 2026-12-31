"""Read Sigma rules from files. https://sigmahq.io

A rule that cannot be used is a problem with a name and a reason, and never a silent skip. The
README says which part of Sigma is supported.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar

import yaml

from minisiem.condition import NAME, RESERVED, read_condition
from minisiem.detection import RuleError, Test, read_search
from minisiem.logsource import read_logsource
from minisiem.schema import Event

NEEDED = ("title", "id", "level", "logsource", "detection")
# These are for people. minisiem does not need them.
FOR_PEOPLE = (
    "name",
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
KNOWN = (*NEEDED, "tags", "status", "taxonomy", *FOR_PEOPLE)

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
    files: dict[str, Path] = field(default_factory=dict)  # from which file, for the id of a rule
    problems: list[tuple[Path, str]] = field(default_factory=list)  # which file, and why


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
    for path in _find_files(paths, loaded.problems):
        try:
            rule = read_rule(read_file(path))
            if rule.id in loaded.files:
                raise RuleError(f"the same id as {str(loaded.files[rule.id])!a}")
        except RuleError as error:
            loaded.problems.append((path, str(error)))
        else:
            loaded.files[rule.id] = path
            loaded.rules.append(rule)
    return loaded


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


def read_rule(data: bytes) -> Rule:
    raw = _read_yaml(data)
    if not isinstance(raw, dict):
        raise RuleError("not a Sigma rule")
    for name in raw:
        if name not in KNOWN:
            raise RuleError(f"{name!a} is not supported. Supported: {', '.join(KNOWN)}")
    for name in NEEDED:
        if raw.get(name) is None:
            raise RuleError(f"{name} is missing")
    # The title goes to the terminal. A rule from the internet could clear the screen with it.
    if not isinstance(raw["title"], str) or not raw["title"].isprintable():
        raise RuleError("title: must be one line of text")
    rule_id = str(raw["id"]).lower()
    if not UUID.fullmatch(rule_id):
        raise RuleError("id: must be a UUID, such as the output of 'uuidgen'")
    _check_word(raw, "level", LEVELS)
    _check_word(raw, "status", STATUSES)
    _check_word(raw, "taxonomy", ("sigma",))
    techniques = _read_techniques(raw.get("tags"))
    return Rule(rule_id, raw["title"], raw["level"], techniques, *_read_tests(raw))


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
