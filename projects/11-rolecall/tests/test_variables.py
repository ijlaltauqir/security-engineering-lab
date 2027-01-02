import time

import pytest
from accounts import ACCOUNT, example, export, role, trust, user

from rolecall.account import parse_account
from rolecall.policy import LONGEST_TEXT
from rolecall.variables import Unknown, fill, value_of, without_variables
from rolecall.wildcards import Wildcard

ACCOUNT_DATA = parse_account(example())
BOB = ACCOUNT_DATA.users["bob"]  # he has the tag team=shop
WEB_SERVER = ACCOUNT_DATA.roles["web-server"]


def filled(text, who=BOB):
    """Return the text after filling, if everything in it is known."""
    result = fill(text, who)
    assert (result.unknown, result.without_value) == (set(), set())
    return "".join(result.pattern)


def unknown(text, who=BOB):
    result = fill(text, who)
    assert result.without_value == set()
    assert Wildcard.ANYTHING in result.pattern
    [reason] = result.unknown
    return reason


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("aws:username", "bob"),
        ("AWS:UserName", "bob"),  # names of variables are not case sensitive
        ("aws:userid", BOB.id),
        ("aws:PrincipalType", "User"),
        ("aws:PrincipalArn", f"arn:aws:iam::{ACCOUNT}:user/bob"),
        ("aws:PrincipalAccount", ACCOUNT),
        ("aws:PrincipalTag/team", "shop"),
        ("aws:PrincipalTag/TEAM", "shop"),  # and the tags of users are not, either
        ("aws:PrincipalTag/floor", None),
        ("aws:SourceIp", Unknown.UNKNOWN),
        ("s3:prefix", Unknown.UNKNOWN),
        ("nonsense", Unknown.UNKNOWN),
    ],
)
def test_values_of_a_user(key, value):
    assert value_of(key, BOB) == value


def test_values_of_a_role():
    raw = role("r", trust({"AWS": ACCOUNT}), tags={"team": "shop"}, path="/eu/")
    who = parse_account(export(roles=[raw])).roles["r"]
    assert value_of("aws:username", who) is None  # not unknown. A role never has one
    assert value_of("aws:PrincipalType", who) == "AssumedRole"
    assert value_of("aws:PrincipalArn", who) == f"arn:aws:iam::{ACCOUNT}:role/eu/r"
    # Who takes the role chooses the name of the session, and can bring other tags.
    assert value_of("aws:userid", who) is Unknown.UNKNOWN
    assert value_of("aws:PrincipalTag/team", who) is Unknown.UNKNOWN
    assert value_of("aws:PrincipalTag/floor", who) is Unknown.UNKNOWN


def test_a_value_is_put_into_the_text():
    assert filled("home/${aws:username}/x") == "home/bob/x"
    assert filled("${aws:username}${aws:PrincipalTag/team}") == "bobshop"
    assert filled("no variable, $DEFAULT, {a}") == "no variable, $DEFAULT, {a}"
    assert filled("") == ""


def test_signs_that_are_no_wildcards():
    assert filled("a${*}b${?}c${$}d") == "a*b?c$d"
    assert fill("*?${*}${?}", BOB).pattern == [Wildcard.MANY, Wildcard.ONE, "*", "?"]


def test_the_sign_for_a_dollar_does_not_start_a_new_variable():
    # Otherwise, the text would be read twice, and a text could become a variable.
    assert filled("${$}{aws:username}") == "${aws:username}"


def test_a_value_is_not_read_again():
    # A tag cannot have such a value in AWS. But the file is not from AWS, if somebody changed it.
    who = parse_account(export(users=[user("x", tags={"team": "${aws:username}"})])).users["x"]
    assert filled("${aws:PrincipalTag/team}", who) == "${aws:username}"


@pytest.mark.parametrize("value", ["*", "a?c", "**"])
def test_a_wildcard_in_a_value_is_not_decided(value):
    # If a star in a tag was a wildcard, who may write his own tags could reach everything.
    who = parse_account(export(users=[user("x", tags={"team": value})])).users["x"]
    assert unknown("${aws:PrincipalTag/team}", who) == (
        "what AWS does with the wildcard in the value of aws:PrincipalTag/team"
    )


def test_a_variable_without_a_value():
    assert fill("${aws:username}", WEB_SERVER).without_value == {"aws:username"}
    assert fill("${aws:PrincipalTag/floor}", BOB).without_value == {"aws:PrincipalTag/floor"}


def test_a_default_is_only_for_who_has_no_value():
    assert filled("${aws:PrincipalTag/floor, 'ground'}") == "ground"
    assert filled("${aws:PrincipalTag/floor, ''}") == ""
    assert filled("${aws:PrincipalTag/team, 'ground'}") == "shop"
    assert filled("${aws:username, 'a role'}", WEB_SERVER) == "a role"
    # There is a value, but it is not known. So the default is not the answer.
    assert unknown("${aws:SourceIp, '192.0.2.1'}") == "the value of aws:SourceIp"
    assert "wildcard" in unknown("${aws:PrincipalTag/floor, '*'}")


def test_a_tag_can_have_a_space_in_its_name():
    who = parse_account(export(users=[user("x", tags={"Cost Center": "7"})])).users["x"]
    assert filled("${aws:PrincipalTag/Cost Center}", who) == "7"


@pytest.mark.parametrize(
    "text",
    [
        "${aws:username",  # no end
        "${",
        "${*",
        "${}",
        "${aws:username,'x'}",  # AWS only describes it with one space
        '${aws:username, "x"}',
        "${aws:username, 'x}",
        "${aws:username, 'it's'}",
    ],
)
def test_what_is_not_described_is_not_guessed(text):
    assert unknown(text) == f"what AWS does with '{text}'"


def test_a_user_cannot_hide_the_end_of_a_broken_variable():
    # Everything behind the broken part could be something else, so it is not compared.
    assert fill("a${b*c", BOB).pattern == ["a", Wildcard.ANYTHING]


def test_the_text_without_variables():
    assert without_variables("a:${aws:username}:b${") == "a::b"


@pytest.mark.parametrize("piece", ["${", "${a", "${a}", "${${a}", "$", "${a, 'b'}", "${a, '"])
def test_hostile_variables_do_not_stop_the_tool(piece):
    start = time.process_time()
    fill(piece * (LONGEST_TEXT // len(piece)), BOB)
    assert time.process_time() - start < 2


def test_amazon_uses_a_variable_where_its_documentation_says_no():
    # "You can't use a variable to replace parts of the ARN before the fifth colon", but a policy of
    # Amazon does it: AmazonTimestreamInfluxDBServiceRolePolicy. So rolecall does not refuse it.
    assert filled("arn:aws:kms:eu-west-1:${aws:PrincipalAccount}:key/1") == (
        f"arn:aws:kms:eu-west-1:{ACCOUNT}:key/1"
    )
