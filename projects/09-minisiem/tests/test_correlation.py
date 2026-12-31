import random

import pytest

from minisiem.correlation import KINDS, MICROSECONDS, Correlation, Hit, find_complete, read_parts
from minisiem.detection import RuleError

SECOND = MICROSECONDS


def parts(**changes):
    """The part "correlation" as it comes from the YAML file. None removes a line."""
    raw = {
        "type": "event_count",
        "rules": ["a"],
        "group-by": ["source.ip"],
        "timespan": "10m",
        "condition": {"gte": "5"},
    }
    raw.update({name.replace("_", "-"): value for name, value in changes.items()})
    return {name: value for name, value in raw.items() if value is not None}


def in_time(**changes):
    return parts(**{"type": "temporal", "rules": ["a", "b"], "condition": None, **changes})


# --- reading


def test_a_correlation():
    assert read_parts(parts()) == {
        "kind": "event_count",
        "rules": ("a",),
        "group_by": ("source.ip",),
        "timespan": 600 * SECOND,
        "at_least": 5,
        "field": "",
        "generate": False,
    }


def test_the_other_types():
    found = read_parts(parts(type="value_count", condition={"gt": "5", "field": "user.name"}))
    assert (found["at_least"], found["field"]) == (6, "user.name")
    for kind in ("temporal", "temporal_ordered"):
        found = read_parts(in_time(type=kind, rules=["a", "b", "c"], generate="true"))
        assert (found["kind"], found["at_least"], found["generate"]) == (kind, 3, True)


def test_one_name_needs_no_list():
    found = read_parts(parts(rules="a", group_by="user.name"))
    assert (found["rules"], found["group_by"]) == (("a",), ("user.name",))
    assert read_parts(parts(group_by=None))["group_by"] == ()


@pytest.mark.parametrize(
    ("timespan", "seconds"),
    [("1s", 1), ("90s", 90), ("2m", 120), ("3h", 10_800), ("30d", 2_592_000), ("720h", 2_592_000)],
)
def test_timespans(timespan, seconds):
    assert read_parts(parts(timespan=timespan))["timespan"] == seconds * SECOND


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("x", "needs a type, rules and a timespan"),
        ([], "needs a type, rules and a timespan"),
        (parts(type=None), "type is missing"),
        (parts(rules=None), "rules is missing"),
        (parts(timespan=None), "timespan is missing"),
        (parts(type="value_avg"), "type: 'value_avg' is not supported. Supported: event_count, "),
        (parts(type=["event_count"]), "type: \"['event_count']\" is not supported"),
        # A correlation without its aliases would look at the wrong fields.
        (parts(aliases={"ip": {"a": "source.ip"}}), "'aliases' is not supported"),
        (parts(group_bye=["user.name"]), "'group-bye' is not supported"),
        (parts(rules=[]), "rules: must be a name or a list of names"),
        (parts(rules=[["a"]]), "rules: must be a name or a list of names"),
        (parts(rules=[""]), "rules: must be a name or a list of names"),
        (parts(rules=["a", "a"]), "rules: a name is there twice"),
        (parts(group_by=[]), "group-by: must be a name or a list of names"),
        (parts(group_by=["src_ip"]), "group-by: unknown field 'src_ip'"),
        # This name would go into the SQL.
        (parts(group_by=["x') OR 1=1 --"]), "group-by: unknown field"),
        (parts(group_by=["host.ip"]), "group-by: 'host.ip' can have more than one value"),
        (parts(timespan="10"), "timespan: '10' is not possible"),
        (parts(timespan="0m"), "timespan: '0m' is not possible"),
        (parts(timespan="10M"), "timespan: '10M' is not possible"),  # a month in Sigma
        (parts(timespan="1.5h"), "timespan: '1.5h' is not possible"),
        (parts(timespan="-5m"), "timespan: '-5m' is not possible"),
        (parts(timespan="31d"), "timespan: '31d' is not possible"),
        (parts(timespan="9999999999d"), "timespan: '9999999999d' is not possible"),
        (parts(timespan="1\N{ARABIC-INDIC DIGIT ONE}m"), "is not possible"),
        (parts(timespan=["10m"]), "is not possible"),
        (parts(generate="yes"), "generate: must be true or false"),
        (parts(condition=None), "condition: event_count needs one, such as 'gte: 5'"),
        (parts(condition="a and b"), "condition: event_count needs one"),
        (parts(condition={}), "condition: needs gte or gt"),
        (parts(condition={"lt": "5"}), "condition: needs gte or gt"),
        (parts(condition={"eq": "5"}), "condition: needs gte or gt"),
        (parts(condition={"gte": "5", "lte": "9"}), "condition: needs gte or gt"),
        (parts(condition={"gte": "0"}), "condition: gte: not a whole number from 1 to 1000000"),
        (parts(condition={"gte": "five"}), "condition: gte: not a whole number"),
        (parts(condition={"gt": "-1"}), "condition: gt: not a whole number from 0"),
        (parts(condition={"gte": ["5"]}), "condition: gte: not a whole number"),
        (
            parts(condition={"gte": "5", "field": "user.name"}),
            "condition: value_count needs a field, and event_count cannot have one",
        ),
        (parts(type="value_count"), "condition: value_count needs a field"),
        (
            parts(type="value_count", condition={"gte": "5", "field": "usr"}),
            "condition: unknown field 'usr'",
        ),
        (
            parts(type="value_count", condition={"gte": "5", "field": "tags"}),
            "condition: 'tags' can have more than one value",
        ),
        (in_time(rules=["a"]), "rules: temporal needs at least two"),
        (in_time(condition={"gte": "1"}), "condition: not possible for temporal"),
        (in_time(condition="a or b"), "condition: not possible for temporal"),
    ],
)
def test_what_is_refused(raw, reason):
    with pytest.raises(RuleError) as error:
        read_parts(raw)
    assert str(error.value).startswith(reason) or reason in str(error.value)
    assert str(error.value).isascii() and str(error.value).isprintable()


# --- the window


def correlation(kind="event_count", rules=1, timespan=10, at_least=3):
    names = tuple("abcdef"[:rules])
    if kind.startswith("temporal"):
        at_least = rules
    field = "user.name" if kind == "value_count" else ""
    about = ("id", "", "A test", "low", ())
    return Correlation(*about, kind, names, (), timespan, at_least, field)


def windows(correlation, hits, known=()):
    """The numbers of the events in each complete window."""
    found = find_complete(correlation, hits, lambda hit: hit.event not in known)
    return [[hit.event for hit in window] for window in found]


def at(*times):
    return [Hit(time, number, 0) for number, time in enumerate(times, start=1)]


def test_the_window_has_two_ends():
    assert windows(correlation(), at(0, 5, 10)) == [[1, 2, 3]]
    assert windows(correlation(), at(0, 5, 11)) == []
    assert windows(correlation(), at(0, 5)) == []


def test_the_window_slides():
    # Four quiet events first. With fixed windows (0 to 9, 10 to 19), 5 and 6 would be cut apart.
    assert windows(correlation(), at(0, 9, 11, 18, 31, 38, 40)) == [[2, 3, 4], [5, 6, 7]]


def test_a_hit_is_only_given_once():
    assert windows(correlation(), at(0, 1, 2, 3, 4)) == [[1, 2, 3], [4], [5]]


def test_what_has_left_the_window_is_not_given():
    # 1 is not a part of any complete window, because 4 comes too late for it.
    assert windows(correlation(), at(0, 9, 11, 12)) == [[2, 3, 4]]


def test_a_known_window_is_not_given_again():
    assert windows(correlation(), at(0, 1, 2, 3), known=[3, 4]) == []
    # But the next one says all that is in it, and not only what comes after the known one.
    assert windows(correlation(), at(0, 1, 2, 3), known=[3]) == [[1, 2, 3, 4]]


def test_an_event_that_two_rules_find_counts_once():
    both = [Hit(0, 1, 0), Hit(0, 1, 1), Hit(1, 2, 0), Hit(1, 2, 1)]
    assert windows(correlation(rules=2), both) == []
    assert windows(correlation(rules=2), [*both, Hit(2, 3, 0)]) == [[1, 1, 2, 2, 3]]


def users(*names):
    return [Hit(time, time + 1, 0, name) for time, name in enumerate(names)]


def test_count_different_values():
    count = correlation("value_count")
    assert windows(count, users("root", "root", "admin", "root")) == []
    assert windows(count, users("root", "root", "admin", "bob")) == [[1, 2, 3, 4]]


def test_a_value_that_leaves_the_window():
    # "root" is there twice. It only leaves the window with the second one.
    hits = [Hit(0, 1, 0, "root"), Hit(4, 2, 0, "root"), Hit(9, 3, 0, "bob"), Hit(13, 4, 0, "eve")]
    assert windows(correlation("value_count"), hits) == [[2, 3, 4]]
    hits[3] = Hit(15, 4, 0, "eve")
    assert windows(correlation("value_count"), hits) == []


def test_an_event_without_the_field_is_not_a_value():
    # Three programs that forget the user name are not a third user.
    assert windows(correlation("value_count"), users("root", None, "bob", None)) == []
    assert windows(correlation("value_count"), users("root", None, "bob", "eve")) == [[1, 3, 4]]


def test_all_rules_in_any_order():
    both = correlation("temporal", rules=2)
    assert windows(both, [Hit(0, 1, 1), Hit(5, 2, 0)]) == [[1, 2]]
    assert windows(both, [Hit(0, 1, 0), Hit(5, 2, 0)]) == []
    assert windows(both, [Hit(0, 1, 0), Hit(11, 2, 1)]) == []


def test_all_rules_in_this_order():
    ordered = correlation("temporal_ordered", rules=3)
    assert windows(ordered, [Hit(0, 1, 0), Hit(1, 2, 1), Hit(10, 3, 2)]) == [[1, 2, 3]]
    assert windows(ordered, [Hit(0, 1, 0), Hit(1, 2, 1), Hit(11, 3, 2)]) == []
    assert windows(ordered, [Hit(0, 1, 1), Hit(1, 2, 0), Hit(2, 3, 2)]) == []
    # The first chain is too old, but there is a second one.
    late = [Hit(0, 1, 0), Hit(1, 2, 1), Hit(8, 3, 0), Hit(9, 4, 1), Hit(15, 5, 2)]
    assert windows(ordered, late) == [[3, 4, 5]]
    # The first step comes again, but nothing after it. The old chain is still the right one.
    assert windows(ordered, [Hit(0, 1, 0), Hit(1, 2, 1), Hit(5, 3, 0), Hit(9, 4, 2)]) != []


def test_only_the_last_rule_completes_the_order():
    hits = [Hit(0, 1, 0), Hit(1, 2, 1), Hit(2, 3, 0), Hit(3, 4, 1)]
    assert windows(correlation("temporal_ordered", rules=2), hits) == [[1, 2], [3, 4]]


def is_complete(correlation, window):
    """The same question for one window, without any memory of the window before."""
    if correlation.kind == "event_count":
        return len({hit.event for hit in window}) >= correlation.at_least
    if correlation.kind == "value_count":
        return len({hit.value for hit in window}) >= correlation.at_least
    if correlation.kind == "temporal":
        return {hit.rule for hit in window} == set(range(len(correlation.rules)))
    wanted = 0
    for hit in window[:-1]:
        wanted += hit.rule == wanted
    last = len(correlation.rules) - 1
    return window[-1].rule == last and wanted >= last


@pytest.mark.parametrize("kind", KINDS)
def test_compare_with_a_simple_loop(kind):
    choose = random.Random(kind)  # noqa: S311
    complete = 0
    for _ in range(400):
        rules = choose.randint(2, 4)
        each = correlation(kind, rules, choose.randint(1, 12), choose.randint(1, 5))
        hits = sorted(
            Hit(choose.randrange(40), number, choose.randrange(rules), choose.choice("abcdef"))
            for number in range(choose.randrange(25))
        )
        # Hits at the same time are in the order of the rules, as the database gives them.
        hits.sort(key=lambda hit: (hit.time, hit.rule, hit.event))
        expected = set()
        for end, hit in enumerate(hits, start=1):
            window = [old for old in hits[:end] if old.time >= hit.time - each.timespan]
            if is_complete(each, window):
                expected.add(hit.event)
        found = list(find_complete(each, hits, lambda hit: True))
        assert {window[-1].event for window in found} == expected
        for window in found:
            assert window[-1].time - window[0].time <= each.timespan
        complete += len(found)
    assert complete > 200  # or this test would compare nothing with nothing
