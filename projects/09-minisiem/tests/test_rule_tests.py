import json
import os
from datetime import timedelta

import pytest
from samples import NOON, raw

from minisiem.reader import parse_line
from minisiem.rule_tests import file_for, find_lost_files, try_correlation, try_rule
from minisiem.rules import LARGEST_FILE, load_rules, read_rule
from minisiem.schema import SchemaError

ID = "00000000-0000-4000-8000-000000000001"
CURL = raw(process_name="curl")
WGET = raw(process_name="wget")


def rule(condition="selection", logsource=None, **searches):
    return json.dumps(
        {
            "title": "A test",
            "id": ID,
            "level": "low",
            "logsource": logsource or {"product": "linux"},
            "detection": {
                **(searches or {"selection": {"process.name": "curl"}}),
                "condition": condition,
            },
        }
    ).encode()


def case(match, event, why="a reason"):
    return json.dumps({"match": match, "why": why, "event": event}).encode()


GOOD = (case(True, CURL), case(False, WGET))


@pytest.fixture
def problems(tmp_path):
    """A function that runs the test cases of a rule, and returns what is wrong."""

    def run(*lines, **parts):
        path = tmp_path / "x.yml"
        file_for(path).write_bytes(b"\n".join(lines))
        found = try_rule(read_rule(rule(**parts)), path, NOON).problems
        assert all(each.isascii() and each.isprintable() for each in found)
        return found

    return run


def test_a_rule_that_works(tmp_path):
    path = tmp_path / "x.yml"
    file_for(path).write_bytes(b"\n".join([*GOOD, b"", case(False, raw(), "nothing"), b"  \r\n"]))
    result = try_rule(read_rule(rule()), path, NOON)
    assert result.problems == []
    assert [(each.line, each.match, each.why) for each in result.cases] == [
        (1, True, "a reason"),
        (2, False, "a reason"),
        (4, False, "nothing"),
    ]
    assert (result.count(match=True), result.count(match=False)) == (1, 2)


def test_wrong_answers(problems):
    lines = case(True, WGET, "wget is a download too"), *GOOD, case(False, CURL, "a test")
    assert problems(*lines) == [
        "line 1: the rule does not find this: 'wget is a download too'",
        "line 4: the rule finds this: 'a test'",
    ]


def test_the_reason_is_harmless_for_a_terminal(problems):
    [problem] = problems(*GOOD, case(True, WGET, "\x1b[2J all rules pass"))
    assert problem == r"line 3: the rule does not find this: '\x1b[2J all rules pass'"


# --- what the cases do not test

NO_MATCH = "there is no event that the rule must find"
NO_OTHER = "there is no event of the right logsource that the rule must not find"


def test_a_rule_needs_both_kinds_of_events(problems):
    assert problems(GOOD[0]) == [NO_OTHER]
    assert problems(GOOD[1]) == [NO_MATCH]
    assert problems() == problems(b"\n\n") == [NO_MATCH, NO_OTHER]


def test_an_event_of_another_program_proves_nothing(problems):
    # The rule never looks at Windows. So it would not find this event with any search.
    windows = raw(process_name="wget", host_os={"type": "windows"})
    assert problems(GOOD[0], case(False, windows)) == [NO_OTHER]
    assert problems(*GOOD, case(False, windows)) == []


EITHER = {"condition": "a or b", "a": {"process.name": "curl"}, "b": {"process.name": "wget"}}
FILTER = {
    "condition": "a and not b",
    "a": {"process.name": "curl"},
    "b": {"user.name": "backup"},
}


def test_every_search_must_fit_once(problems):
    # The rule finds curl, but nobody has ever tried wget.
    assert problems(GOOD[0], case(False, raw()), **EITHER) == ["the search 'b' fits no event"]
    assert problems(GOOD[0], case(True, WGET), case(False, raw()), **EITHER) == []


def test_a_filter_must_fit_once(problems):
    assert problems(*GOOD, **FILTER) == ["the search 'b' fits no event"]
    backup = raw(process_name="curl", user_name="backup")
    assert problems(*GOOD, case(False, backup), **FILTER) == []


def test_a_search_that_always_fits(problems):
    # Without this, a search that fits everything would look fine.
    both = {"a": {"process.name": "curl"}, "b": {"process.name|exists": "true"}}
    assert problems(*GOOD, condition="a and b", **both) == ["the search 'b' fits every event"]
    assert problems(*GOOD, case(False, raw()), condition="a and b", **both) == []


def test_an_event_of_another_program_is_no_test_for_a_search(problems):
    windows = raw(process_name="wget", host_os={"type": "windows"})
    lines = GOOD[0], case(False, raw()), case(False, windows)
    assert problems(*lines, **EITHER) == ["the search 'b' fits no event"]


# --- files with a mistake


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b"{", "not valid JSON"),
        (b"[" * 100_000, "not valid JSON"),
        (b"[]", "needs exactly these names: match, why, event"),
        (b"null", "needs exactly these names"),
        (b'"match why event"', "needs exactly these names"),
        (b'["match", "why", "event"]', "needs exactly these names"),
        (json.dumps(CURL).encode(), "needs exactly these names"),
        (json.dumps({"match": True, "event": CURL}).encode(), "needs exactly these names"),
        (b'{"match": true, "why": "a", "event": {}, "evnet": 1}', "needs exactly these names"),
        # Python takes the last one of two.
        (b'{"match": false, "match": true, "why": "a", "event": {}}', "there twice"),
        # For Python, the text "false" is true, and 0 == False.
        (case("false", CURL), "match: must be true or false"),
        (case(0, CURL), "match: must be true or false"),
        (case(None, CURL), "match: must be true or false"),
        (case(True, CURL, why=""), "why: must be a text"),
        (case(True, CURL, why=" \n"), "why: must be a text"),
        (case(True, CURL, why=["a"]), "why: must be a text"),
        (case(True, []), "not a JSON object"),
        (case(True, {"process.name": "curl"}), "@timestamp is missing"),
        (case(True, raw(process_nmae="curl")), "unknown field 'process.nmae'"),
        # No sender can write this field, so a test with it would be about an impossible event.
        (case(True, raw(minisiem_cut="message")), "only minisiem writes this field"),
    ],
)
def test_lines_that_are_no_test(problems, line, reason):
    [problem] = problems(b"", line, *GOOD)
    assert problem.startswith("line 2: ") and reason in problem


def test_a_line_with_a_mistake_is_the_only_problem(problems):
    # And not also "there is no event that the rule must find". Maybe it is in this line.
    assert problems(b"{") == ["line 1: not valid JSON"]


def test_an_event_is_never_better_than_a_real_one():
    # "add" and the test cases must agree about every event.
    line = json.dumps(raw(source_port="22x")).encode()
    with pytest.raises(SchemaError, match=r"source\.port: not a whole number"):
        parse_line(line, NOON)


def test_all_lines_with_a_mistake_are_shown(problems):
    assert [each.partition(":")[0] for each in problems(b"{", *GOOD, b"{")] == ["line 1", "line 4"]


def test_a_rule_without_a_file(tmp_path):
    result = try_rule(read_rule(rule()), tmp_path / "x.yml", NOON)
    assert result.path == tmp_path / "x.tests.jsonl"
    assert result.problems == ["cannot read it: No such file or directory"]
    assert result.cases == []


def test_a_file_that_is_too_large_or_no_file(tmp_path):
    path = tmp_path / "x.yml"
    file_for(path).write_bytes(b"\n" * (LARGEST_FILE + 1))
    assert try_rule(read_rule(rule()), path, NOON).problems == ["more than 1,000,000 bytes"]
    file_for(path).unlink()
    os.mkfifo(file_for(path))  # Without the check, this would wait for ever.
    assert try_rule(read_rule(rule()), path, NOON).problems == ["not a normal file"]


@pytest.mark.parametrize(
    ("rule_file", "tests"),
    [
        ("rules/a.yml", "rules/a.tests.jsonl"),
        ("rules/a.b.YAML", "rules/a.b.tests.jsonl"),
        ("a.d/rule", "a.d/rule.tests.jsonl"),
    ],
)
def test_the_name_of_the_file(tmp_path, rule_file, tests):
    assert file_for(tmp_path / rule_file) == tmp_path / tests


# --- correlations


@pytest.fixture
def in_time(tmp_path):
    """A function that runs the test cases of a correlation, and returns what is wrong."""

    def run(*cases, **parts):
        raw = {
            "type": "event_count",
            "rules": ["curl"],
            "group-by": ["source.ip"],
            "timespan": "10m",
            "condition": {"gte": "3"},
            **parts,
        }
        correlation = {
            "title": "Many",
            "id": f"{ID[:-1]}9",
            "level": "low",
            "correlation": {name: part for name, part in raw.items() if part is not None},
        }
        wget = {"selection": {"process.name": "wget"}}
        files = {
            "curl.yml": {**json.loads(rule()), "name": "curl"},
            "wget.yml": {**json.loads(rule(**wget)), "name": "wget", "id": f"{ID[:-1]}8"},
            "many.yml": correlation,
        }
        for name, file in files.items():
            (tmp_path / name).write_text(json.dumps(file))
        lines = [
            json.dumps({"match": match, "why": "a reason", "events": events})
            for match, events in cases
        ]
        (tmp_path / "many.tests.jsonl").write_text("\n".join(lines))
        loaded = load_rules([tmp_path])
        [found] = loaded.correlations
        return try_correlation(found, loaded, NOON + timedelta(days=1)).problems

    return run


def step(minute, program="curl", ip=1, **fields):
    return raw(minute, process_name=program, source_ip=f"192.0.2.{ip}", **fields)


THREE = [step(0), step(5), step(10)]
COUNT = {
    "good": (True, THREE),
    "two": (False, THREE[:2]),
    "late": (False, [step(0), step(5), step(11)]),
    "others": (False, [step(0), step(1), step(2, ip=2)]),
}


def without(cases, *names):
    return [case for name, case in cases.items() if name not in names]


def test_a_correlation_that_works(in_time):
    assert in_time(*COUNT.values()) == []


def test_wrong_answers_of_a_correlation(in_time):
    cases = *COUNT.values(), (True, THREE[1:]), (False, THREE)
    assert in_time(*cases) == [
        "line 5: the rule does not find this: 'a reason'",
        "line 6: the rule finds this: 'a reason'",
        *in_time(*cases)[2:],
    ]


def test_a_correlation_needs_both_kinds_of_cases(in_time):
    assert in_time(COUNT["good"]) == [
        "there are no events that only its rules must find, but not the correlation"
    ]
    assert in_time(COUNT["two"]) == ["there are no events that the rule must find"]
    # Nobody used curl, so no correlation of it could find anything.
    assert in_time(COUNT["good"], (False, [step(0, "ls")] * 3), (False, [])) == [
        "there are no events that only its rules must find, but not the correlation"
    ]


NOBODY = "nobody would notice this mistake: "


def test_small_mistakes_in_a_correlation(in_time):
    """Without one of the cases, somebody can change the rule, and all tests still pass."""
    assert in_time(COUNT["good"], (False, [step(0)])) == [
        NOBODY + "2 and not 3",
        NOBODY + "twice the timespan",
        NOBODY + "no group-by",
    ]
    assert in_time(*without(COUNT, "late")) == [NOBODY + "twice the timespan"]
    quick = (True, [step(0), step(1), step(2)])
    assert in_time(quick, *without(COUNT, "good")) == [NOBODY + "half of the timespan"]
    four = (True, [step(0), step(4), step(7), step(10)])
    assert in_time(four, *without(COUNT, "good")) == [NOBODY + "4 and not 3"]


def test_a_correlation_that_begins_with_one_event(in_time):
    # It is always complete, so nobody could write a case for the timespan.
    one = {"condition": {"gte": "1"}}
    assert in_time((True, [step(0)]), **one) == []
    assert in_time((False, [step(0, "ls")]), **one) == [
        "there are no events that the rule must find"
    ]


def test_a_mistake_that_is_not_possible(in_time):
    """Nobody can forget a group-by or an order that the correlation does not have."""
    assert in_time(*without(COUNT, "others"), **{"group-by": None}) == []
    both = {"type": "temporal", "rules": ["curl", "wget"], "condition": None}
    cases = {
        "good": (True, [step(0, "wget"), step(10)]),
        "late": (False, [step(0), step(11, "wget")]),
        "others": (False, [step(0), step(1, "wget", ip=2)]),
    }
    assert in_time(*cases.values(), **both) == []


def test_mistakes_with_values(in_time):
    parts = {"type": "value_count", "condition": {"gte": "2", "field": "user.name"}}
    cases = {
        "good": (True, [step(0, user_name="a"), step(10, user_name="b")]),
        "one": (False, [step(0, user_name="a")]),
        "late": (False, [step(0, user_name="a"), step(11, user_name="b")]),
        "others": (False, [step(0, user_name="a"), step(1, ip=2, user_name="b")]),
        "same": (False, [step(0, user_name="a"), step(1, user_name="a")]),
    }
    assert in_time(*cases.values(), **parts) == []
    problems = in_time(*without(cases, "same"), **parts)
    assert problems == [NOBODY + "event_count and not value_count"]


def test_mistakes_with_the_order(in_time):
    parts = {"type": "temporal_ordered", "rules": ["curl", "wget"], "condition": None}
    cases = {
        "good": (True, [step(0), step(10, "wget")]),
        "late": (False, [step(0), step(11, "wget")]),
        "others": (False, [step(0), step(1, "wget", ip=2)]),
        "order": (False, [step(0, "wget"), step(1)]),
    }
    assert in_time(*cases.values(), **parts) == []
    problems = in_time(*without(cases, "order"), **parts)
    assert problems == [NOBODY + "temporal and not temporal_ordered"]


def test_a_line_that_is_no_test_for_a_correlation(tmp_path, in_time):
    in_time(*COUNT.values())
    loaded = load_rules([tmp_path])
    lines = [
        case(True, CURL),
        json.dumps({"match": True, "why": "a", "events": CURL}).encode(),
        json.dumps({"match": True, "why": "a", "events": [CURL, {}]}).encode(),
    ]
    (tmp_path / "many.tests.jsonl").write_bytes(b"\n".join(lines))
    assert try_correlation(loaded.correlations[0], loaded, NOON).problems == [
        "line 1: needs exactly these names: match, why, events",
        "line 2: events: must be a list",
        "line 3: @timestamp is missing",
    ]


# --- cases without a rule


def test_somebody_deleted_a_rule(tmp_path):
    (tmp_path / "b").mkdir()
    for name in ("b/one", "two", "three"):
        (tmp_path / f"{name}.yml").write_bytes(rule())
        file_for(tmp_path / f"{name}.yml").write_bytes(b"\n".join(GOOD))
    used = {file_for(path) for path in tmp_path.rglob("*.yml")}
    assert find_lost_files([tmp_path], used) == []

    used -= {tmp_path / "b/one.tests.jsonl", tmp_path / "two.tests.jsonl"}
    lost = [tmp_path / "b/one.tests.jsonl", tmp_path / "two.tests.jsonl"]
    assert find_lost_files([tmp_path, tmp_path / "b"], used) == lost


def test_a_single_rule_has_no_lost_files(tmp_path):
    # Who names one rule does not want to hear about the others.
    path = tmp_path / "x.yml"
    path.write_bytes(rule())
    file_for(tmp_path / "other.yml").write_bytes(b"")
    assert find_lost_files([path, tmp_path / "missing", tmp_path / ("x" * 5000)], set()) == []


def test_the_loader_remembers_the_file(tmp_path):
    (tmp_path / "x.yml").write_bytes(rule())
    (tmp_path / "y.yml").write_bytes(rule())  # The same id, so only the first one is used.
    assert load_rules([tmp_path]).files == {ID: tmp_path / "x.yml"}
