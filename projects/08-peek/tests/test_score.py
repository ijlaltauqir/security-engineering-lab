import json
import re
from pathlib import Path

import pytest
from samples import DEMO, pe, windows_program, zip_of

from peek.capabilities import LINUX, WINDOWS, Capability
from peek.disguise import Finding
from peek.report import as_json, as_text, examine
from peek.score import FINDINGS, HIGH, HINTS, MEDIUM, MOST_HINTS, Reason, rate

ROOT = Path(__file__).parents[1]
README = (ROOT / "README.md").read_text()

INJECT = "write code into another process and start it"
ENCRYPT = "go through folders and encrypt data"
CLIPBOARD = "read the clipboard"


def score_of(*rules, can=(), complete=True):
    findings = [Finding(rule, "T1027", "evidence") for rule in rules]
    capabilities = [Capability(action, "T1055", ["f"]) for action in can]
    return rate(findings, capabilities, complete=complete)


def test_the_score_is_the_sum_of_its_reasons():
    score = score_of("few_imports", "hidden_extension", "packed", can=[CLIPBOARD])
    assert score.reasons == [
        Reason(40, "hidden_extension"),
        Reason(15, "packed"),
        Reason(10, "few_imports"),
        Reason(5, CLIPBOARD),
    ]
    assert (score.points, score.level, score.complete) == (70, "high", True)


def test_a_rule_counts_only_once():
    assert score_of("packed", "upx", "packed", "packed").points == 15 + 5


def test_the_maximum():
    score = score_of("delete_backups", "ransom_note", "bad_signature")
    assert score.points == 100
    # The reasons keep their points. The report must not hide that there was more.
    assert [reason.points for reason in score.reasons] == [50, 50, 40]
    assert score_of("delete_backups", "ransom_note").points == 100
    assert score_of("delete_backups", "clear_logs", "upx").points == 95


def test_only_the_heaviest_hints_count():
    score = score_of(can=[CLIPBOARD, "download a file", ENCRYPT, INJECT])
    assert score.reasons == [Reason(15, INJECT), Reason(10, ENCRYPT)]


def test_an_action_of_most_programs_has_no_points():
    assert score_of(can=["start other programs", "change the registry"]).reasons == []


@pytest.mark.parametrize(
    ("rules", "points", "level"),
    [
        ([], 0, "nothing found"),
        (["upx"], 5, "low"),
        (["packed", "few_imports"], 25, "low"),
        (["chat_key"], 30, "medium"),
        (["hidden_extension", "two_formats"], 55, "medium"),
        (["hidden_extension", "sandbox_check"], 60, "high"),
    ],
)
def test_the_levels(rules, points, level):
    score = score_of(*rules)
    assert (score.points, score.level) == (points, level)


@pytest.mark.parametrize(
    ("rules", "level"),
    [
        ([], "unknown"),
        (["packed"], "unknown"),
        (["hidden_extension", "two_formats"], "unknown"),
        (["hidden_extension", "sandbox_check"], "high"),  # more cannot make it better
    ],
)
def test_a_report_that_is_not_complete_is_never_harmless(rules, level):
    score = score_of(*rules, complete=False)
    assert (score.level, score.complete) == (level, False)


def test_a_rule_without_points_is_an_error():
    # With 0 points, nobody would notice that somebody forgot it.
    with pytest.raises(KeyError):
        score_of("new_rule")


def test_every_rule_has_points():
    source = "".join(path.read_text() for path in (ROOT / "src/peek").glob("*.py"))
    rules = set(re.findall(r'Finding\(\s*"(\w+)"', source))
    assert len(rules) == 13
    rules |= set(re.findall(r"^rule (\w+)", (ROOT / "src/peek/rules.yar").read_text(), re.M))
    assert rules == set(FINDINGS)


def test_every_hint_exists():
    # A spelling mistake here would mean 0 points, and no error.
    actions = {action for action, _, _ in WINDOWS + LINUX}
    assert set(HINTS) <= actions


def test_what_the_readme_promises():
    assert max(FINDINGS.values()) < HIGH
    assert min(FINDINGS.values()) > 0
    packer = ["packed", "writable_code", "few_imports", "upx"]
    assert MEDIUM <= sum(FINDINGS[rule] for rule in packer) < HIGH
    assert sum(sorted(HINTS.values())[-MOST_HINTS:]) < MEDIUM
    rows = re.findall(r"^\| (\d+) \|([^|]*)\|([^|]*)\|$", README, re.M)
    findings = {rule: int(points) for points, rules, _ in rows for rule in _split(rules, ", ")}
    assert findings == FINDINGS
    hints = {action: int(points) for points, _, actions in rows for action in _split(actions, "; ")}
    assert hints == HINTS


def _split(cell, separator):
    return [name.strip(" `") for name in cell.split(separator) if name.strip()]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (
            "invoice.pdf.exe",
            "75 of 100, high: 40 hidden_extension, 15 packed, 10 writable_code, 10 few_imports",
        ),
        ("service.exe", f"70 of 100, high: 50 delete_backups, 15 {INJECT}, 5 {CLIPBOARD}"),
        ("notes.txt", "0 of 100, nothing found. This does not mean that the file is harmless"),
    ],
)
def test_the_text_about_the_score(name, text):
    lines = as_text(examine(name, name, DEMO[name])).splitlines()
    assert lines[-1] == f"  score             {text}"


def test_the_text_about_an_incomplete_score():
    lines = as_text(examine("a", "a", pe()[:100])).splitlines()
    assert lines[-1] == (
        "  score             at least 0 of 100, unknown. A part of the file was not read"
    )
    lines = as_text(examine("a", "a.pdf.exe", pe()[:100])).splitlines()
    assert lines[-1] == "  score             at least 40 of 100, unknown: 40 hidden_extension"


def test_json_of_an_incomplete_score():
    report = json.loads(as_json(examine("a", "a", pe()[:100])))
    assert report["score"] == {"points": 0, "level": "unknown", "complete": False, "reasons": []}


def test_harmless_bytes_behind_a_program_do_not_make_the_score_smaller():
    # Nothing in the table takes points away.
    program = windows_program([("a", "rwx", b"\xc3")])
    alone = examine("a", "a.exe", program).score.points
    more = b"This program is harmless. score 0 of 100" + zip_of("harmless.txt")
    assert examine("a", "a.exe", program + more).score.points >= alone > 0
