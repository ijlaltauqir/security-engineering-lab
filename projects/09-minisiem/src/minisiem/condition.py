"""Read the condition of a rule, such as "selection and not 1 of filter_*".

"not" is the strongest word, then "and", then "or". The parser has one method for each of them,
and each one calls the next stronger one. This is called recursive descent.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Mapping
from fnmatch import fnmatchcase

from minisiem.detection import RuleError, Test, all_of, any_of, negate

WORD = re.compile(r"[()]|[^\s()]+")
NAME = re.compile(r"[A-Za-z0-9_-]+")
PATTERN = re.compile(r"[A-Za-z0-9_*-]+")
RESERVED = ("and", "or", "not", "of", "them", "1", "any", "all")
# Each "(" and each "not" needs a function inside of another one, and Python has a limit there.
DEEPEST = 50


def read_condition(condition: str, searches: Mapping[str, Test]) -> Test:
    parser = _Parser(condition, searches)
    test = parser.read_or(depth=0)
    if parser.words:
        raise RuleError(f"cannot read {parser.words[0]!a} at this place")
    for name in searches:
        # Maybe a filter that somebody has forgotten. Then the rule does not do what he believes.
        if name not in parser.used:
            raise RuleError(f"the search {name!a} is never used")
    return test


class _Parser:
    def __init__(self, condition: str, searches: Mapping[str, Test]) -> None:
        self.words = deque(WORD.findall(condition))
        self.searches = searches
        self.used: set[str] = set()

    def next_is(self, word: str) -> bool:
        """Take the next word, but only if it is this one."""
        if self.words and self.words[0] == word:
            self.words.popleft()
            return True
        return False

    def take(self) -> str:
        if not self.words:
            raise RuleError("something is missing at the end")
        return self.words.popleft()

    def read_or(self, depth: int) -> Test:
        tests = [self.read_and(depth)]
        while self.next_is("or"):
            tests.append(self.read_and(depth))
        return any_of(tests)

    def read_and(self, depth: int) -> Test:
        tests = [self.read_not(depth)]
        while self.next_is("and"):
            tests.append(self.read_not(depth))
        return all_of(tests)

    def read_not(self, depth: int) -> Test:
        if depth > DEEPEST:
            raise RuleError(f"more than {DEEPEST} levels")
        if self.next_is("not"):
            return negate(self.read_not(depth + 1))
        if self.next_is("("):
            test = self.read_or(depth + 1)
            if not self.next_is(")"):
                raise RuleError("a ')' is missing")
            return test
        return self.read_searches()

    def read_searches(self) -> Test:
        word = self.take()
        if word in ("1", "any", "all") and self.next_is("of"):
            tests = [self.use(name) for name in self.find_names(self.take())]
            return all_of(tests) if word == "all" else any_of(tests)
        return self.use(word)

    def use(self, name: str) -> Test:
        if name not in self.searches:
            raise RuleError(f"there is no search {name!a}")
        self.used.add(name)
        return self.searches[name]

    def find_names(self, pattern: str) -> list[str]:
        if not PATTERN.fullmatch(pattern):
            raise RuleError(f"cannot read {pattern!a} at this place")
        # In Sigma, "_" at the beginning means: only if somebody writes it down.
        hidden = pattern.startswith("_")
        names = [
            name
            for name in self.searches
            if (pattern == "them" or fnmatchcase(name, pattern))
            and (hidden or not name.startswith("_"))
        ]
        if not names:
            raise RuleError(f"no search has a name like {pattern!a}")
        return names
