import pytest
from accounts import (
    ACCOUNT,
    ADMIN,
    OTHER_ACCOUNT,
    document,
    example,
    export,
    managed,
    role,
    statement,
    trust,
    user,
)

from rolecall.account import parse_account
from rolecall.match import (
    NO,
    YES,
    Fit,
    Request,
    action_fits,
    all_of,
    any_of,
    depends,
    opposite,
    statement_fits,
)
from rolecall.policy import Patterns, parse_document

ACCOUNT_DATA = parse_account(example())
ALICE, BOB = ACCOUNT_DATA.users["alice"], ACCOUNT_DATA.users["bob"]
WEB_SERVER = ACCOUNT_DATA.roles["web-server"]
ROOT = f"arn:aws:iam::{ACCOUNT}:root"
QUEUE = f"arn:aws:sqs:eu-west-1:{ACCOUNT}:orders"
MAYBE = depends("x")


def about(raw, who=BOB, action="s3:GetObject", resource="arn:aws:s3:::shop/a", *, trust=False):
    """Return the answer for the only statement of a policy."""
    parsed = parse_document(raw, "policy", trust=trust)
    [only] = parsed.statements
    return statement_fits(only, parsed.version, Request(who, action, resource))


def about_resource(pattern, resource="arn:aws:s3:::shop/a", who=BOB, name="Resource"):
    return about(document({"Effect": "Allow", "Action": "*", name: pattern}), who, "x:y", resource)


def takes(principal, who=BOB, effect="Allow", name="Principal"):
    """Is a trust policy with this principal about this user or role?"""
    raw = document({"Effect": effect, name: principal, "Action": "sts:AssumeRole"})
    return about(raw, who, "sts:AssumeRole", "*", trust=True)


# Three answers


def test_nobody_can_forget_the_third_answer():
    for fit in (YES, NO, MAYBE):
        with pytest.raises(TypeError, match="three answers"):
            bool(fit)
        with pytest.raises(TypeError, match="three answers"):
            any([fit])


def test_one_yes_is_enough():
    assert any_of([NO, MAYBE, YES]) == YES  # what it depends on does not matter any more
    assert any_of([NO, MAYBE, NO]) == MAYBE
    assert any_of([NO, NO]) == NO
    assert any_of([]) == NO
    assert any_of([depends("a"), depends("b", "c")]) == depends("a", "b", "c")


def test_one_no_is_enough():
    assert all_of([YES, MAYBE, NO]) == NO
    assert all_of([YES, MAYBE, YES]) == MAYBE
    assert all_of([YES, YES]) == YES
    assert all_of([]) == YES


def test_the_opposite_of_maybe_is_maybe():
    assert (opposite(YES), opposite(NO), opposite(MAYBE)) == (NO, YES, MAYBE)


# Actions


def test_actions_are_not_case_sensitive():
    assert about(document(statement("S3:getOBJECT"))) == YES
    assert about(document(statement("s3:get*")), action="S3:GETOBJECT") == YES


def test_one_of_many_actions_is_enough():
    assert about(document(statement(["iam:*", "s3:GetObject"]))) == YES
    assert about(document(statement(["iam:*", "s3:GetObjectAcl"]))) == NO


@pytest.mark.parametrize("action", ["iam:CreateUser", "IAM:createuser"])
def test_not_action_is_everything_else(action):
    raw = document({"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"})
    assert about(raw, action=action) == NO
    assert about(raw, action="s3:GetObject") == YES
    # This is how somebody becomes an admin, if the author has only thought of "iam:".
    assert about(raw, action="organizations:LeaveOrganization") == YES


def test_there_are_no_variables_in_an_action():
    assert action_fits(Patterns(("s3:${aws:username}",), inverted=False), "s3:bob") == NO
    assert action_fits(Patterns(("${*}",), inverted=False), "s3:GetObject") == NO


# Resources


def test_resources_are_case_sensitive():
    assert about_resource("arn:aws:s3:::shop/*") == YES
    assert about_resource("arn:aws:s3:::Shop/*") == NO


def test_not_resource_is_everything_else():
    pattern = ["arn:aws:s3:::shop/*", "arn:aws:s3:::logs/*"]
    assert about_resource(pattern, name="NotResource") == NO
    assert about_resource(pattern, "arn:aws:s3:::secret/a", name="NotResource") == YES


@pytest.mark.parametrize(
    "pattern",
    [
        "arn:aws",
        "arn:aws:sqs",
        "arn:aws:s*",
        "arn:aws:sqs:eu*",
        "arn:aws:sqs:eu-west-1",
        f"arn:aws:sqs:eu-west-1:{ACCOUNT}",
    ],
)
def test_an_arn_that_is_too_short_means_everything_behind_it(pattern):
    # It looks like an ARN that fits to nothing. But AWS adds the stars: arn:aws:sqs:*:*:*
    assert about_resource(pattern, QUEUE) == YES
    assert about_resource(pattern, QUEUE, name="NotResource") == NO


def test_a_complete_arn_gets_no_more_stars():
    assert about_resource("arn:aws:sqs:eu-west-1:123456789012:", QUEUE) == NO
    assert about_resource("arn:aws:sqs:eu-west-1:123456789012:order", QUEUE) == NO
    assert about_resource("arn:aws:sns", QUEUE) == NO


def test_the_colon_in_a_variable_is_not_a_field():
    # With a simple count, there are five colons, and the two stars would be missing.
    assert about_resource("arn:aws:sqs:${aws:PrincipalTag/region, 'eu-west-1'}", QUEUE) == YES


def test_a_broken_variable_is_shown_as_it_is_in_the_policy():
    broken = depends("what AWS does with '${aws:username'")
    assert about_resource("arn:aws:sqs:${aws:username", QUEUE) == broken
    assert about_resource("arn:aws:sns:${aws:username", QUEUE) == NO
    # Nobody knows how many fields would be behind the "12".
    assert about_resource("arn:aws:*:12${aws:username", QUEUE) == broken


def test_only_a_star_fits_to_an_action_without_a_resource():
    assert about_resource("*", "*") == YES
    assert about_resource("arn:aws:s3:::*", "*") == NO


def test_a_variable_is_the_name_of_who_asks():
    home = "arn:aws:s3:::home/${aws:username}/*"
    assert about_resource(home, "arn:aws:s3:::home/bob/a") == YES
    assert about_resource(home, "arn:aws:s3:::home/alice/a") == NO
    assert about_resource(home, "arn:aws:s3:::home/alice/a", who=ALICE) == YES
    assert about_resource(home, "arn:aws:s3:::home/bob/a", name="NotResource") == NO


def test_in_the_old_language_a_variable_is_only_text():
    raw = {
        "Version": "2008-10-17",
        "Statement": statement("s3:*", "arn:aws:s3:::home/${aws:username}/*"),
    }
    for version in ({}, {"Version": "2008-10-17"}):
        old = {"Statement": raw["Statement"]} | version
        assert about(old, resource="arn:aws:s3:::home/bob/a") == NO
        assert about(old, resource="arn:aws:s3:::home/${aws:username}/a") == YES
    assert about(raw | {"Version": "2012-10-17"}, resource="arn:aws:s3:::home/bob/a") == YES
    # Stars and short ARNs are older than variables.
    short = {"Statement": statement("s3:*", "arn:aws:s3")}
    assert about(short) == YES


def test_a_value_that_is_not_known_gives_no_answer():
    home = "arn:aws:s3:::home/${aws:PrincipalTag/team}/*"
    on_him = depends("the value of aws:PrincipalTag/team")
    assert about_resource(home, "arn:aws:s3:::home/shop/a", who=WEB_SERVER) == on_him
    assert about_resource(home, "arn:aws:s3:::home/shop/a", WEB_SERVER, "NotResource") == on_him
    # With no value in the world, it could be about another bucket.
    assert about_resource(home, "arn:aws:s3:::shop/a", who=WEB_SERVER) == NO
    assert about_resource(home, "arn:aws:s3:::shop/a", WEB_SERVER, "NotResource") == YES
    # And if another pattern fits, nobody needs the value.
    assert about_resource([home, "*"], "arn:aws:s3:::home/shop/a", who=WEB_SERVER) == YES


def test_a_role_has_no_user_name():
    home = "arn:aws:s3:::home/${aws:username}/*"
    assert about_resource(home, "arn:aws:s3:::home/bob/a", who=WEB_SERVER) == NO
    # The text "${aws:username}" would fit here, but it is no text.
    assert about_resource(home, "arn:aws:s3:::home/${aws:username}/a", who=WEB_SERVER) == NO


def test_with_not_resource_a_missing_value_gives_no_answer():
    # If it fits to nothing, NotResource is about everything. If the statement is invalid, it is
    # about nothing. The documentation says both.
    home = "arn:aws:s3:::home/${aws:username}/*"
    answer = about_resource(home, "arn:aws:s3:::home/bob/a", WEB_SERVER, "NotResource")
    assert answer == depends("what AWS does with aws:username without a value")
    assert about_resource(home, "arn:aws:s3:::shop/a", WEB_SERVER, "NotResource") == YES
    both = "arn:aws:s3:::${aws:PrincipalTag/room}/${aws:PrincipalTag/floor}"
    assert about_resource(both, name="NotResource") == depends(
        "what AWS does with aws:PrincipalTag/floor, aws:PrincipalTag/room without a value"
    )


# Principals


@pytest.mark.parametrize(
    "principal",
    [
        "*",
        {"AWS": "*"},
        {"AWS": ACCOUNT},
        {"AWS": ROOT},  # it looks like one user, and means the whole account
        {"AWS": BOB.arn},
        {"AWS": BOB.id},
        {"Service": "ec2.amazonaws.com", "AWS": [OTHER_ACCOUNT, BOB.arn]},
    ],
)
def test_names_for_bob(principal):
    assert takes(principal) == YES


@pytest.mark.parametrize(
    "principal",
    [
        {"AWS": OTHER_ACCOUNT},
        {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT}:user/bob"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:user/Bob"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:user/bobby"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:role/bob"},
        {"AWS": f"arn:aws-cn:iam::{ACCOUNT}:root"},
        {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/bob/x"},
        {"AWS": "AIDAOLDBOBXXXXEXAMPLE"},  # a deleted user with the same name
        {"Service": "*"},
        {"Service": BOB.arn},
        {"Federated": ACCOUNT},
    ],
)
def test_names_for_others(principal):
    assert takes(principal) == NO


def test_a_session_of_a_role_has_its_own_name():
    session = f"arn:aws:sts::{ACCOUNT}:assumed-role/web-server/i-1"
    assert takes({"AWS": session}, WEB_SERVER) == depends(
        "the name of the session, which must be 'i-1'"
    )
    assert takes({"AWS": [session, WEB_SERVER.arn]}, WEB_SERVER) == YES
    other = f"arn:aws:sts::{ACCOUNT}:assumed-role/web-server-2/i-1"
    assert takes({"AWS": other}, WEB_SERVER) == NO


@pytest.mark.parametrize(
    "name", [f"arn:aws:iam::{ACCOUNT}:user/*", "arn:aws:iam::*:root", "${aws:PrincipalArn}"]
)
def test_there_are_no_wildcards_in_a_principal(name):
    # AWS refuses this. If it is there anyway, nobody knows what it does.
    assert takes({"AWS": name}) == depends(f"what AWS does with the principal '{name}'")


def test_the_canonical_id_is_not_in_the_file():
    assert takes({"CanonicalUser": "79a5"}) == depends("the canonical user ID of the account")


def denied(*names, who=ALICE):
    return takes({"AWS": list(names)}, who, "Deny", "NotPrincipal")


def test_not_principal_needs_the_account_too():
    assert denied(ALICE.arn, ROOT) == NO
    assert denied(ALICE.id, ACCOUNT) == NO
    assert denied(WEB_SERVER.arn, ROOT, who=WEB_SERVER) == NO
    assert denied("*") == NO
    assert takes("*", ALICE, "Deny", "NotPrincipal") == NO
    assert denied(BOB.arn, OTHER_ACCOUNT) == YES


def test_not_principal_with_only_one_of_the_two_is_not_decided():
    # With Principal, ROOT is also Alice. Is it the same here? AWS does not say it.
    answer = depends(
        "what AWS does if 'NotPrincipal' has only the user or role, or only the account"
    )
    assert denied(ALICE.arn) == answer
    assert denied(ROOT) == answer
    assert denied(BOB.arn, ROOT) == answer


def test_not_principal_with_a_session_depends_on_its_name():
    session = f"arn:aws:sts::{ACCOUNT}:assumed-role/web-server/i-1"
    answer = depends("the name of the session, which must be 'i-1'")
    assert denied(session, ROOT, who=WEB_SERVER) == answer
    assert denied(session, WEB_SERVER.arn, ROOT, who=WEB_SERVER) == NO


def test_not_principal_always_hits_who_has_a_limit():
    # This is in the documentation of AWS, and it is easy to lock somebody out with it.
    assert BOB.boundary
    assert denied(BOB.arn, ROOT, who=BOB) == YES


def test_not_principal_with_allow_is_not_decided():
    answer = depends("what AWS does with 'NotPrincipal' and 'Allow' together")
    assert takes({"AWS": OTHER_ACCOUNT}, name="NotPrincipal") == answer
    assert takes({"AWS": [ALICE.arn, ROOT]}, ALICE, name="NotPrincipal") == answer


# Whole statements


def test_all_parts_of_a_statement_must_fit():
    raw = document(statement("s3:GetObject", "arn:aws:s3:::shop/*"))
    assert about(raw) == YES
    assert about(raw, action="s3:PutObject") == NO
    assert about(raw, resource="arn:aws:s3:::other/a") == NO


def test_a_condition_is_never_ignored():
    test = {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}, "Bool": {"aws:SecureTransport": "true"}}
    assert about(document(statement(Condition=test))) == depends(
        "the condition IpAddress aws:SourceIp", "the condition Bool aws:SecureTransport"
    )
    assert about(document(statement("iam:*", Condition=test))) == NO


def test_the_trust_policy_needs_the_right_action():
    raw = trust({"AWS": BOB.arn}, "sts:AssumeRoleWithSAML")
    assert about(raw, action="sts:AssumeRole", trust=True) == NO


def test_a_fit_says_what_it_depends_on():
    assert depends("b", "a", "b") == Fit(None, frozenset({"a", "b"}))


def test_a_managed_policy_keeps_its_own_language():
    # A limit or a policy of Amazon can be old, and the one next to it new.
    old = {"Statement": statement("s3:*", "arn:aws:s3:::${aws:username}")}
    account = parse_account(
        export(users=[user("bob", attached=[ADMIN])], policies=[managed(ADMIN, old)])
    )
    assert account.policies[ADMIN].document.version == "2008-10-17"


def test_other_partitions_have_other_names():
    raw = role("r", trust("*"))
    raw["Arn"] = raw["Arn"].replace("arn:aws:", "arn:aws-cn:")
    who = parse_account(export(roles=[raw])).roles["r"]
    assert takes({"AWS": f"arn:aws-cn:iam::{ACCOUNT}:root"}, who) == YES
    assert takes({"AWS": ROOT}, who) == NO
