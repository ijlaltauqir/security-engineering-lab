"""Is the measurement right, and are the numbers in the README still true?"""

import subprocess
import sys
import tomllib
from pathlib import Path

import measure
import pytest
from fakes import seeded
from measure import SAMPLE, Group, as_table, fill, precision_and_recall

from secretsniff.rules import builtin_rules, parse_rules

README = Path(__file__).parents[1] / "README.md"
# A rule that finds the word "never", and one that finds every line.
NOTHING, EVERYTHING = (
    parse_rules(
        f"""[[rules]]
        id = "x"
        description = "x"
        keywords = [{keywords}]
        regex = "(?P<secret>{regex})"
        min_entropy = 0""".encode()
    )
    for keywords, regex in (('"never"', "never"), ('"a", "e"', "."))
)


def test_the_table_in_the_readme_is_true():
    # So nobody can change a rule and forget what the README says about it.
    table = as_table(measure.measure(builtin_rules()))
    assert f"$ python tests/measure.py\n{table}\n```" in README.read_text(encoding="utf-8")


def test_precision_and_recall_of_a_small_example():
    # 4 lines with a secret, 3 of them are reported. 6 lines without, and one of them is reported.
    groups = [Group("a", True, 3, 3), Group("b", True, 1, 0), Group("c", False, 6, 1)]
    assert precision_and_recall(groups) == (3 / 4, 3 / 4)
    groups = [Group("a", True, 4, 1), Group("c", False, 6, 0)]
    assert precision_and_recall(groups) == (1, 1 / 4)


def test_rules_that_report_nothing_or_everything():
    assert precision_and_recall(measure.measure(NOTHING)) == (0, 0)
    groups = measure.measure(EVERYTHING)
    assert all(group.reported == group.lines for group in groups)
    precision, recall = precision_and_recall(groups)
    assert recall == 1
    assert precision == sum(g.lines for g in groups if g.secret) / sum(g.lines for g in groups)


def test_every_line_gets_new_random_values():
    rng = seeded(1)
    line = "{hex 32} {hex 32} {digit 1} ${{ name_{digit 2} }} {upper} {x: 1}"
    first, second = fill(line, rng), fill(line, rng)
    assert first != second
    assert first.split()[0] != first.split()[1]
    assert len(first) == 32 + 1 + 32 + len(" 1 ${{ name_12 }} {upper} {x: 1}")
    assert first.endswith(" }} {upper} {x: 1}")


def test_the_sample_has_no_spelling_mistake():
    groups = tomllib.loads(SAMPLE.read_text(encoding="utf-8"))["groups"]
    assert {group["secret"] for group in groups} == {True, False}
    lines = [line for group in groups for line in group["lines"]]
    assert len(set(lines)) == len(lines)
    with pytest.raises(KeyError):
        fill("{alphanum 20}", seeded(1))
    for line in lines:
        fill(line, seeded(1))


def test_other_rules_from_a_file(tmp_path):
    rules = tmp_path / "mine.toml"
    rules.write_text(
        """[[rules]]
        id = "aws"
        description = "AWS access key ID"
        keywords = ["AKIA"]
        regex = "(?P<secret>AKIA[A-Z0-9]{16})"
        min_entropy = 2.5"""
    )
    done = subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "tests/measure.py", str(rules)],
        cwd=README.parent,
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout.endswith("precision 100%, recall 3%\n")  # one line of 35
