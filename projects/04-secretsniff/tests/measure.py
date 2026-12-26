"""Precision and recall of the rules, measured on the lines in sample.toml.

    python tests/measure.py              the built-in rules
    python tests/measure.py mine.toml    other rules, to compare the two

Precision: how many of the reported lines have a secret in them?
Recall: how many of the lines with a secret in them are reported?
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from random import Random
from string import digits
from typing import NamedTuple

from fakes import ALNUM, BASE64, BASE64URL, HEX, UPPER, pick, seeded

from secretsniff.engine import find_secrets
from secretsniff.rules import Rule, builtin_rules, load_rules

SAMPLE = Path(__file__).with_name("sample.toml")
ALPHABETS = {
    "alnum": ALNUM,
    "base64": BASE64,
    "base64url": BASE64URL,
    "digit": digits,
    "hex": HEX,
    "upper": UPPER,
}
# Every line is tried with 100 random values, because one value can be found by luck.
TRIES = 100


class Group(NamedTuple):
    name: str
    secret: bool
    lines: int
    reported: float  # how many of the lines, so 2.5 means that one line is found half of the time


def fill(line: str, rng: Random) -> str:
    """Replace {alnum 20} by 20 random letters and digits, and the same for the others."""
    return re.sub(
        r"\{(\w+) (\d+)\}", lambda hole: pick(rng, ALPHABETS[hole[1]], int(hole[2])), line
    )


def measure(rules: list[Rule]) -> list[Group]:
    rng = seeded(1)
    groups = []
    for group in tomllib.loads(SAMPLE.read_text(encoding="utf-8"))["groups"]:
        texts = [fill(line, rng) for line in group["lines"] for _ in range(TRIES)]
        reported = sum(bool(find_secrets(text, rules)) for text in texts) / TRIES
        groups.append(Group(group["name"], group["secret"], len(group["lines"]), reported))
    return groups


def precision_and_recall(groups: list[Group]) -> tuple[float, float]:
    right = sum(group.reported for group in groups if group.secret)
    reported = sum(group.reported for group in groups)
    secrets = sum(group.lines for group in groups if group.secret)
    # Rules that report nothing are never wrong. That must not look like a good result.
    return (right / reported if reported else 0.0), right / secrets


def as_table(groups: list[Group]) -> str:
    rows = [f"{'secret':<8}{'group':<46}{'lines':>5}{'reported':>10}"]
    for group in groups:
        label = "yes" if group.secret else "no"
        share = group.reported / group.lines
        rows.append(f"{label:<8}{group.name:<46}{group.lines:>5}{share:>10.0%}")
    precision, recall = precision_and_recall(groups)
    return "\n".join([*rows, f"precision {precision:.0%}, recall {recall:.0%}"])


if __name__ == "__main__":
    print(as_table(measure(load_rules(sys.argv[1]) if sys.argv[1:] else builtin_rules())))
