import re

import pytest

from secretsniff.rules import RuleError, builtin_rules, load_rules, parse_rules

GOOD = {
    "id": '"demo-key"',
    "description": '"Demo key"',
    "keywords": '["demo_"]',
    "regex": "'(?P<secret>demo_[a-z]{8})'",
    "min_entropy": "2.5",
}


def rule(**changes):
    """One rule as TOML. A change to None leaves the line out."""
    fields = {**GOOD, **changes}
    lines = [f"{name} = {value}" for name, value in fields.items() if value is not None]
    return "\n".join(["[[rules]]", *lines, ""])


def parse(text):
    return parse_rules(text.encode())


def test_a_good_rule():
    (demo,) = parse(rule())
    assert (demo.id, demo.description, demo.keywords) == ("demo-key", "Demo key", ("demo_",))
    assert demo.min_entropy == 2.5
    assert demo.regex.search("x demo_abcdefgh")["secret"] == "demo_abcdefgh"


def test_the_order_of_the_file_is_kept():
    rules = parse(rule(id='"b"') + rule(id='"a"') + rule(id='"c"'))
    assert [found.id for found in rules] == ["b", "a", "c"]


def test_keywords_are_compared_in_lower_case():
    # The text is made lower case first, so "DEMO_" as it is would never be found.
    (demo,) = parse(rule(keywords='["DEMO_", "Demo-"]'))
    assert demo.keywords == ("demo_", "demo-")


def test_only_ascii_letters_are_equal_without_case():
    # Without re.ASCII, the regex also finds this letter, and the keyword check does not.
    (demo,) = parse(rule(regex="'(?i)(?P<secret>secret)'"))
    assert demo.regex.search("SECRET")
    assert not demo.regex.search("\N{LATIN SMALL LETTER LONG S}ecret")


@pytest.mark.parametrize(
    "content", ["", "# only a comment", "rules = []", "rules = 5", "[[rule]]", "[rules]"]
)
def test_a_file_without_rules_is_an_error(content):
    with pytest.raises(RuleError):
        parse(content)


@pytest.mark.parametrize("content", [b"[[rules]", b"\xff\xfe", b"a = " + b"[" * 100_000])
def test_a_file_that_is_no_toml_is_an_error(content):
    with pytest.raises(RuleError, match="not valid TOML"):
        parse_rules(content)


@pytest.mark.parametrize("name", GOOD)
def test_every_field_must_be_there(name):
    with pytest.raises(RuleError, match=f"{name} is missing"):
        parse(rule(**{name: None}))


@pytest.mark.parametrize("line", ["min_entropi = 3", "Regex = 'x'", "path = 'x'"])
def test_an_unknown_name_is_an_error(line):
    with pytest.raises(RuleError, match="unknown name"):
        parse(rule() + line)
    with pytest.raises(RuleError, match="unknown name"):
        parse(line + "\n" + rule())


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"id": '""'}, "id must be"),
        ({"id": '"Demo Key"'}, "id must be"),
        ({"id": '"demo\\u001b[2J"'}, "id must be"),  # the id is printed in a terminal
        ({"id": "5"}, "id must be"),
        ({"description": '""'}, "description must be"),
        ({"description": "5"}, "description must be"),
        ({"description": '"two\\nlines"'}, "description must be"),
        ({"keywords": "[]"}, "keywords must be"),
        ({"keywords": '"demo_"'}, "keywords must be"),
        ({"keywords": '["demo_", ""]'}, "every keyword must be"),
        ({"keywords": "[5]"}, "every keyword must be"),
        ({"regex": "5"}, "regex must be"),
        ({"regex": "'(?P<secret>demo'"}, "regex is not valid"),
        ({"regex": "'(?u)(?P<secret>demo)'"}, "regex is not valid"),
        ({"regex": "'(?P<secret>a{99999999999})'"}, "regex is not valid"),
        ({"regex": "'demo_[a-z]{8}'"}, "needs a group"),
        ({"regex": "'(?P<secert>demo_[a-z]{8})'"}, "needs a group"),
        ({"regex": "'(?P<secret>[a-z]*)'"}, "empty text"),
    ],
)
def test_a_wrong_value_is_an_error(changes, reason):
    with pytest.raises(RuleError, match=reason):
        parse(rule(**changes))


@pytest.mark.parametrize("value", ["-1", "6.1", "nan", "inf", "true", '"3"', "[3]"])
def test_a_wrong_entropy_is_an_error(value):
    with pytest.raises(RuleError, match="min_entropy must be"):
        parse(rule(min_entropy=value))


@pytest.mark.parametrize("value", ["0", "6", "3.25"])
def test_a_sensible_entropy(value):
    assert parse(rule(min_entropy=value))[0].min_entropy == float(value)


def test_two_rules_with_the_same_id_are_an_error():
    with pytest.raises(RuleError, match="two rules have the id 'demo-key'"):
        parse(rule() + rule(id='"other"') + rule())


def test_the_error_names_the_rule():
    with pytest.raises(RuleError, match="rule 'demo-key': min_entropy"):
        parse(rule(id='"other"') + rule(min_entropy="9"))
    with pytest.raises(RuleError, match="rule 2: id must be"):
        parse(rule() + rule(id="5"))


def test_a_rule_that_is_no_table_is_an_error():
    with pytest.raises(RuleError, match="rule 1 must be a table"):
        parse("rules = [5]")


def test_a_file_from_disk(tmp_path):
    path = tmp_path / "rules.toml"
    path.write_text(rule())
    assert [found.id for found in load_rules(str(path))] == ["demo-key"]


def test_a_missing_file_is_an_error(tmp_path):
    with pytest.raises(RuleError, match="No such file"):
        load_rules(str(tmp_path / "rules.toml"))


def test_the_builtin_rules():
    rules = builtin_rules()
    assert len(rules) == 10
    # If two rules find the same secret, the first one wins.
    assert rules[-1].id == "generic-secret"


def test_no_builtin_rule_has_a_repeat_without_a_maximum():
    # One * or + in a regex can keep it busy for hours on a text that was made for it.
    # "{12,200}+" is fine. The + there only means that no character is given back.
    for found in builtin_rules():
        without_classes = re.sub(r"\[(?:\\.|[^\]\\])+\]", "[]", found.regex.pattern)
        without_possessive = without_classes.replace("}+", "}")
        assert not re.search(r"(?<!\\)[*+]|,\}", without_possessive), found.id
