import json
import os

import pytest
from samples import NOON, raw

from minisiem.reader import parse_line
from minisiem.rule_tests import file_for, find_lost_files, try_rule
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
        "line 1: the rule does not find this event: 'wget is a download too'",
        "line 4: the rule finds this event: 'a test'",
    ]


def test_the_reason_is_harmless_for_a_terminal(problems):
    [problem] = problems(*GOOD, case(True, WGET, "\x1b[2J all rules pass"))
    assert problem == r"line 3: the rule does not find this event: '\x1b[2J all rules pass'"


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
