import itertools

import pytest

from minisiem.condition import DEEPEST, read_condition
from minisiem.detection import RuleError

NAMES = ("a", "b", "c")


def searches(*names):
    """Tests that only look if their own name is in the event."""
    return {name: lambda event, name=name: name in event for name in names}


def refused(condition, *names):
    with pytest.raises(RuleError) as error:
        read_condition(condition, searches(*(names or NAMES)))
    return str(error.value)


# On the right side, Python itself says what the right answer is.
@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("a and b and c", lambda a, b, c: a and b and c),
        ("a or b or c", lambda a, b, c: a or b or c),
        ("a or b and c", lambda a, b, c: a or (b and c)),
        ("a and b or c", lambda a, b, c: (a and b) or c),
        ("(a or b) and c", lambda a, b, c: (a or b) and c),
        ("(a or b)and(c)", lambda a, b, c: (a or b) and c),
        ("a and not b or c", lambda a, b, c: (a and not b) or c),
        ("not a or b and c", lambda a, b, c: (not a) or (b and c)),
        ("not (a or b) and c", lambda a, b, c: not (a or b) and c),
        ("not not a and b and c", lambda a, b, c: a and b and c),
        ("1 of them", lambda a, b, c: a or b or c),
        ("any of them", lambda a, b, c: a or b or c),
        ("all of them", lambda a, b, c: a and b and c),
        ("not 1 of them", lambda a, b, c: not (a or b or c)),
        ("not all of them", lambda a, b, c: not (a and b and c)),
        ("a and\n  b\tand c", lambda a, b, c: a and b and c),
    ],
)
def test_conditions(condition, expected):
    test = read_condition(condition, searches(*NAMES))
    for values in itertools.product([False, True], repeat=3):
        event = {name for name, there in zip(NAMES, values, strict=True) if there}
        assert test(event) == expected(*values), event


def test_patterns():
    names = ("selection_a", "selection_b", "filter")
    test = read_condition("all of selection_* and not 1 of f*r", searches(*names))
    assert test({"selection_a", "selection_b"})
    assert not test({"selection_a"})
    assert not test({"selection_a", "selection_b", "filter"})


def test_a_pattern_without_a_star():
    assert read_condition("1 of a", searches("a"))({"a"})


def test_hidden_searches():
    test = read_condition("1 of them or (a and _b)", searches("a", "_b"))
    assert test({"a"})
    assert not test({"_b"})
    assert read_condition("1 of _* or a", searches("a", "_b"))({"_b"})
    assert "'*'" in refused("1 of * or _b", "_b")


def test_names_that_begin_like_a_word_of_sigma():
    names = ("notepad", "order", "android", "all-in", "of_1")
    test = read_condition("notepad and order and android and all-in and of_1", searches(*names))
    assert test(set(names))


def test_a_search_that_is_never_used():
    # Somebody forgot his filter.
    assert refused("a", "a", "filter") == "the search 'filter' is never used"
    assert refused("1 of them", "a", "_filter") == "the search '_filter' is never used"


@pytest.mark.parametrize(
    ("condition", "reason"),
    [
        ("", "something is missing at the end"),
        ("a and", "something is missing at the end"),
        ("not", "something is missing at the end"),
        ("(", "something is missing at the end"),
        ("1 of", "something is missing at the end"),
        ("(a and b", "a ')' is missing"),
        ("a and b)", "cannot read ')' at this place"),
        ("a b", "cannot read 'b' at this place"),
        ("a not b", "cannot read 'not' at this place"),
        ("()", "there is no search ')'"),
        ("a and or b", "there is no search 'or'"),
        ("a and d", "there is no search 'd'"),
        ("a AND b", "cannot read 'AND' at this place"),
        ("A", "there is no search 'A'"),
        ("1", "there is no search '1'"),
        ("2 of them", "there is no search '2'"),
        ("a*", "there is no search 'a*'"),
        ("1 of d*", "no search has a name like 'd*'"),
        ("1 of (a)", "cannot read '(' at this place"),
        ("1 of [ab]", "cannot read '[ab]' at this place"),
        ("1 of a?", "cannot read 'a?' at this place"),
        ("1 of them | count() > 5", "cannot read '|' at this place"),
        ("a | near b", "cannot read '|' at this place"),
        ("a\x1b[2J", r"there is no search 'a\x1b[2J'"),
    ],
)
def test_conditions_with_a_mistake(condition, reason):
    assert refused(condition) == reason


def test_a_condition_that_is_too_deep():
    fine = "(" * DEEPEST + "a" + ")" * DEEPEST
    assert read_condition(fine, searches("a"))({"a"})
    assert "more than 50 levels" in refused(f"({fine})", "a")
    # Without a limit, these would end the program.
    for word in ("not ", "(", "a and (", "not a or not ("):
        assert "more than 50 levels" in refused(word * 100_000 + "a", "a")


def test_the_deepest_condition_also_works():
    deep = "a"
    for _ in range(DEEPEST // 2):
        deep = f"b or a and not (b or {deep})"
    test = read_condition(deep, searches("a", "b"))
    assert test({"a"}) in (True, False)
    assert test({"b"}) is True
