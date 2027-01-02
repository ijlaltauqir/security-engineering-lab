import pytest
from accounts import document, statement, trust

from rolecall.policy import (
    LONGEST_TEXT,
    Condition,
    Patterns,
    Principal,
    Principals,
    parse_document,
)
from rolecall.reader import ExportError, parse_json


def only(raw, **options):
    """Return the only statement of a policy."""
    [parsed] = parse_document(raw, "policy", **options).statements
    return parsed


def refused(raw, **options):
    with pytest.raises(ExportError) as caught:
        parse_document(raw, "policy", **options)
    return str(caught.value)


def without(fields, name):
    return {key: value for key, value in fields.items() if key != name}


def test_a_normal_statement():
    parsed = only(document(statement(["s3:Get*", "s3:List*"], "arn:aws:s3:::shop/*", Sid="Read")))
    assert parsed.number == 1
    assert parsed.sid == "Read"
    assert parsed.effect == "Allow"
    assert parsed.actions == Patterns(("s3:Get*", "s3:List*"), inverted=False)
    assert parsed.resources == Patterns(("arn:aws:s3:::shop/*",), inverted=False)
    assert parsed.principals is None
    assert parsed.conditions == ()


def test_statements_have_numbers_because_a_sid_is_optional():
    parsed = parse_document(document(statement(), statement(Effect="Deny")), "policy")
    assert [(s.number, s.sid, s.effect) for s in parsed.statements] == [
        (1, None, "Allow"),
        (2, None, "Deny"),
    ]


def test_one_statement_needs_no_list():
    assert only({"Version": "2012-10-17", "Statement": statement()}) == only(document(statement()))


def test_without_a_version_it_is_the_old_one():
    # There, ${aws:username} is not a variable, so this must not be lost.
    assert parse_document({"Statement": [statement()]}, "policy").version == "2008-10-17"
    assert parse_document(document(statement()), "policy").version == "2012-10-17"


@pytest.mark.parametrize("version", ["2012-10-18", "", None, 2012, ["2012-10-17"]])
def test_an_unknown_version_is_an_error(version):
    assert refused(document(statement()) | {"Version": version}) == "policy: unknown 'Version'"


def test_not_action_and_not_resource_are_never_lost():
    parsed = only(document({"Effect": "Allow", "NotAction": "iam:*", "NotResource": ["a", "b"]}))
    assert parsed.actions == Patterns(("iam:*",), inverted=True)
    assert parsed.resources == Patterns(("a", "b"), inverted=True)


@pytest.mark.parametrize("name", ["Action", "Resource"])
def test_both_together_is_an_error(name):
    assert refused(document(statement(**{f"Not{name}": "x"}))) == (
        f"policy, statement 1: '{name}' and 'Not{name}' together"
    )


@pytest.mark.parametrize("name", ["Action", "NotAction", "Resource", "NotResource"])
@pytest.mark.parametrize("value", [[], None, 1, True, {}, ["a", None], ["a", ["b"]], [1]])
def test_what_is_no_text_is_an_error(name, value):
    # "NotAction": [] is the worst one. It could mean: every action that exists.
    raw = without(statement(), name.removeprefix("Not")) | {name: value}
    assert refused(document(raw)) == (
        f"policy, statement 1, '{name}' is not a text, and not a list with texts in it"
    )


@pytest.mark.parametrize(
    "name", ["Actions", "action", "NotEffect", "Conditions", "condition", "Principals", " Sid"]
)
def test_an_unknown_element_is_an_error(name):
    # Who ignores "condition" says "everybody may do this", and the author wanted something else.
    assert refused(document(statement(), statement() | {name: "x"})) == (
        f"policy, statement 2: unknown element '{name}'"
    )


def test_an_unknown_element_around_the_statements_is_an_error():
    assert refused(document(statement()) | {"Condition": {}}) == (
        "policy: unknown element 'Condition'"
    )


def test_an_id_means_nothing():
    assert parse_document(document(statement()) | {"Id": "x"}, "policy") == parse_document(
        document(statement()), "policy"
    )


@pytest.mark.parametrize("effect", ["allow", "ALLOW", "deny", "", None, True, ["Allow"]])
def test_only_allow_and_deny(effect):
    assert refused(document(statement(Effect=effect))) == (
        "policy, statement 1: 'Effect' is not 'Allow' or 'Deny'"
    )


@pytest.mark.parametrize("name", ["Effect", "Action", "Resource"])
def test_a_missing_element_is_an_error(name):
    assert f"'{name}'" in refused(document(without(statement(), name)))


@pytest.mark.parametrize("statements", [[], {}, None, "x", ["x"], [None], [[statement()]]])
def test_no_statement_is_an_error(statements):
    refused({"Version": "2012-10-17", "Statement": statements})


@pytest.mark.parametrize("raw", [None, "", "%7B%22Version%22%7D", [], [document(statement())]])
def test_a_policy_that_is_no_object_is_an_error(raw):
    # If a policy is not valid JSON, the AWS command line leaves it as it is, as one long text.
    assert refused(raw) == "policy is not an object"


def test_a_sid_must_be_a_text():
    assert only(document(statement(Sid=""))).sid == ""  # in an example of AWS
    assert "'Sid' is not a text" in refused(document(statement(Sid=1)))


class TestConditions:
    def parse(self, condition):
        return only(document(statement(Condition=condition))).conditions

    def test_all_of_them(self):
        assert self.parse(
            {
                "StringEquals": {"aws:PrincipalTag/team": ["shop", "web"], "aws:username": "bob"},
                "IpAddress": {"aws:SourceIp": "192.0.2.0/24"},
            }
        ) == (
            Condition("StringEquals", "aws:PrincipalTag/team", ("shop", "web")),
            Condition("StringEquals", "aws:username", ("bob",)),
            Condition("IpAddress", "aws:SourceIp", ("192.0.2.0/24",)),
        )

    def test_values_without_quotation_marks(self):
        text = b'{"Bool": {"a": false, "b": [true]}, "NumericLessThan": {"c": [10, 1.50, "x"]}}'
        assert self.parse(parse_json(text)) == (
            Condition("Bool", "a", ("false",)),
            Condition("Bool", "b", ("true",)),
            Condition("NumericLessThan", "c", ("10", "1.50", "x")),
        )
        assert all(
            type(value) is str for test in self.parse(parse_json(text)) for value in test.values
        )

    def test_none_at_all(self):
        assert self.parse({}) == ()

    def test_the_same_key_in_other_letters_is_a_doubled_key(self):
        # For AWS, both are the same key. So which address is right?
        condition = {"IpAddress": {"aws:SourceIp": "192.0.2.1", "AWS:sourceip": "0.0.0.0/0"}}
        assert refused(document(statement(Condition=condition))) == (
            "policy, statement 1, condition 'IpAddress': the same key is there twice"
        )

    def test_the_same_key_in_two_operators_is_normal(self):
        assert len(self.parse({"StringLike": {"a": "x*"}, "StringNotLike": {"a": "xy*"}})) == 2

    @pytest.mark.parametrize(
        "condition",
        [
            None,
            [],
            "x",
            {"Bool": None},
            {"Bool": "x"},
            {"Bool": []},
            {"Bool": {"a": []}},
            {"Bool": {"a": None}},
            {"Bool": {"a": {}}},
            {"Bool": {"a": [["x"]]}},
        ],
    )
    def test_a_wrong_shape_is_an_error(self, condition):
        assert refused(document(statement(Condition=condition))).startswith(
            "policy, statement 1, condition"
        )


class TestTrust:
    """A trust policy says who can take a role."""

    def who(self, principal):
        return only(trust(principal), trust=True).principals

    def test_every_kind(self):
        assert self.who({"AWS": ["111122223333", "x"], "Service": "ec2.amazonaws.com"}) == (
            Principals(
                (
                    Principal("AWS", "111122223333"),
                    Principal("AWS", "x"),
                    Principal("Service", "ec2.amazonaws.com"),
                ),
                inverted=False,
            )
        )

    def test_the_rare_kinds(self):
        for kind in ("Federated", "CanonicalUser"):
            assert self.who({kind: "x"}) == Principals((Principal(kind, "x"),), inverted=False)

    def test_everybody(self):
        assert self.who("*") == Principals((Principal("*", "*"),), inverted=False)
        assert self.who({"AWS": "*"}) == Principals((Principal("AWS", "*"),), inverted=False)

    def test_not_principal_is_never_lost(self):
        raw = document({"Effect": "Allow", "NotPrincipal": {"AWS": "x"}, "Action": "sts:*"})
        assert only(raw, trust=True).principals == Principals((Principal("AWS", "x"),), True)

    def test_both_together_is_an_error(self):
        assert "'Principal' and 'NotPrincipal' together" in refused(
            trust("*", NotPrincipal="*"), trust=True
        )

    @pytest.mark.parametrize(
        "principal", [None, "", "x", [], ["*"], {}, {"AWS": []}, {"AWS": None}, {"aws": "*"}]
    )
    def test_a_wrong_principal_is_an_error(self, principal):
        assert "'Principal'" in refused(trust(principal), trust=True)

    def test_it_needs_a_principal_and_has_no_resource(self):
        message = "policy, statement 1: a trust policy needs a 'Principal' and no 'Resource'"
        assert refused(document(statement()), trust=True) == message
        assert refused(trust("*", Resource="*"), trust=True) == message
        raw = document({"Effect": "Allow", "Action": "sts:AssumeRole"})
        assert refused(raw, trust=True) == message

    def test_a_normal_policy_has_no_principal(self):
        # Otherwise, a policy for Alice could say that it is about Bob.
        message = "policy, statement 1: this policy needs a 'Resource' and no 'Principal'"
        assert refused(document(statement(Principal="*"))) == message
        assert refused(document(statement(NotPrincipal={"AWS": "x"}))) == message
        assert refused(trust("*")) == message


@pytest.mark.parametrize("name", ["Action", "Resource"])
def test_a_text_that_no_policy_can_have(name):
    # Matching needs more time for a long text, and AWS has a limit for a whole policy.
    longest = "a" * LONGEST_TEXT
    assert only(document(statement() | {name: ["s3:*", longest]}))
    assert refused(document(statement() | {name: ["s3:*", longest + "a"]})) == (
        f"policy, statement 1, '{name}' is longer than any policy can be"
    )
