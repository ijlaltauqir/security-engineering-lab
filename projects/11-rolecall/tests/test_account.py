import copy

import pytest
from accounts import (
    ACCOUNT,
    ADMIN,
    OTHER_ACCOUNT,
    document,
    example,
    export,
    group,
    local,
    managed,
    role,
    statement,
    trust,
    user,
)

from rolecall.account import parse_account
from rolecall.policy import parse_document
from rolecall.reader import ExportError

EC2 = trust({"Service": "ec2.amazonaws.com"})
READ = document(statement("s3:Get*"))
EVERYTHING = document(statement("*"))


def refused(raw):
    with pytest.raises(ExportError) as caught:
        parse_account(raw)
    return str(caught.value)


def change(raw, *path, value):
    """Return a copy of an export in which one thing is different."""
    raw = copy.deepcopy(raw)
    place = raw
    for step in path[:-1]:
        place = place[step]
    place[path[-1]] = value
    return raw


class TestNormal:
    def test_the_example(self):
        account = parse_account(example())
        assert account.number == ACCOUNT
        assert list(account.users) == ["alice", "bob", "backup-job", "old-intern"]
        assert list(account.groups) == ["admins", "developers"]
        assert list(account.roles) == ["web-server", "github-deploy", "auditor"]
        assert list(account.policies) == [ADMIN, local("deploy"), local("read"), local("no-iam")]
        assert account.warnings == ()

    def test_a_user(self):
        bob = parse_account(example()).users["bob"]
        assert bob.arn == f"arn:aws:iam::{ACCOUNT}:user/bob"
        assert bob.id == "AIDABOBXXXXXXXEXAMPLE"
        assert bob.groups == ("developers",)
        assert bob.attached == ()
        assert bob.inline == {}
        assert bob.boundary == local("no-iam")
        assert bob.tags == {"team": "shop"}

    def test_a_path_is_a_part_of_the_arn(self):
        job = parse_account(example()).users["backup-job"]
        assert job.arn == f"arn:aws:iam::{ACCOUNT}:user/machines/backup-job"
        assert job.boundary is None
        assert job.tags == {}
        expected = parse_document(document(statement("s3:PutObject")), "")
        assert job.inline == {"write-backups": expected}

    def test_a_group(self):
        raw = export(
            groups=[group("ops", attached=[ADMIN], inline={"more": READ})],
            policies=[managed(ADMIN, EVERYTHING)],
        )
        ops = parse_account(raw).groups["ops"]
        assert ops.attached == (ADMIN,)
        assert ops.inline == {"more": parse_document(READ, "")}

    def test_a_role(self):
        raw = export(
            roles=[role("web", EC2, boundary=local("read"), tags={"a": ""})],
            policies=[managed(local("read"), READ)],
        )
        web = parse_account(raw).roles["web"]
        assert web.trust == parse_document(EC2, "", trust=True)
        assert web.boundary == local("read")
        assert web.tags == {"a": ""}

    @pytest.mark.parametrize("partition", ["aws-cn", "aws-us-gov"])
    def test_china_and_the_government_have_other_arns(self, partition):
        raw = export(users=[user("li")])
        raw["UserDetailList"][0]["Arn"] = f"arn:{partition}:iam::{ACCOUNT}:user/li"
        assert parse_account(raw).number == ACCOUNT


class TestOnlyAPart:
    """Half an account looks safe, because the admin is in the other half."""

    @pytest.mark.parametrize(
        "more",
        [
            # The answer of AWS, and what "aws --no-paginate" writes.
            {"IsTruncated": True, "Marker": "AAAA"},
            {"IsTruncated": True},
            {"Marker": "AAAA"},
            # What "aws --max-items 1" writes. There is no IsTruncated in it.
            {"NextToken": "eyJNYXJrZXIiOiBudWxsfQ=="},
            {"NextToken": ""},
            # Nobody writes this. But it does not say that the account is complete.
            {"IsTruncated": "false"},
            {"IsTruncated": None},
        ],
    )
    def test_it_is_an_error(self, more):
        assert refused(example() | more).startswith("this is only a part of the account")

    @pytest.mark.parametrize("more", [{"IsTruncated": False}, {"Marker": None, "NextToken": None}])
    def test_the_last_page_is_complete(self, more):
        assert parse_account(example() | more) == parse_account(example())

    @pytest.mark.parametrize(
        "name", ["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"]
    )
    def test_a_missing_list_is_not_an_empty_list(self, name):
        raw = example()
        del raw[name]
        assert refused(raw) == f"the file: '{name}' is missing"

    def test_nobody_at_all_is_an_error(self):
        assert refused(export()) == "no user, group or role is in the file"
        assert refused({}) == "the file: 'Policies' is missing"
        assert refused(export(policies=[managed(ADMIN, EVERYTHING)])) == (
            "no user, group or role is in the file"
        )

    @pytest.mark.parametrize("raw", [None, [], "x", [example()]])
    def test_another_file_is_an_error(self, raw):
        assert refused(raw) == "the file is not an object"

    def test_without_the_roles_a_number_does_not_fit(self):
        # aws ... --filter User Group LocalManagedPolicy AWSManagedPolicy
        # Every name that is used is there, so only the numbers show it.
        account = parse_account(example() | {"RoleDetailList": []})
        assert account.roles == {}
        assert account.warnings == (
            f"policy '{local('deploy')}': AWS has counted 2 who have it, but in the file are 1. "
            "Maybe users, groups or roles are missing",
            f"policy '{local('read')}': AWS has counted 2 who have it, but in the file are 0. "
            "Maybe users, groups or roles are missing",
        )


class TestMissing:
    """The file uses a name, but does not say what is behind it."""

    def test_a_policy_of_a_user_a_group_or_a_role(self):
        for raw in (
            export(users=[user("x", attached=[ADMIN])]),
            export(groups=[group("x", attached=[ADMIN])]),
            export(roles=[role("x", EC2, attached=[ADMIN])]),
        ):
            assert f"has the policy '{ADMIN}', but it is not in the file" in refused(raw)

    def test_a_permissions_boundary(self):
        # Without the limit, the user would look more powerful than he is.
        for raw in (
            export(users=[user("x", boundary=local("limit"))]),
            export(roles=[role("x", EC2, boundary=local("limit"))]),
        ):
            assert f"has the policy '{local('limit')}', but it is not" in refused(raw)

    def test_an_empty_permissions_boundary_is_not_no_boundary(self):
        # test_damage.py has found this. An empty text is false in Python.
        assert "has the policy ''" in refused(export(users=[user("x", boundary="")]))

    def test_a_permissions_boundary_without_a_policy(self):
        raw = export(users=[user("x")])
        for strange in (None, "", [], {}, {"PermissionsBoundaryArn": None}):
            raw["UserDetailList"][0]["PermissionsBoundary"] = strange
            assert refused(raw).startswith("user 'x', permissions boundary")

    def test_a_group(self):
        assert refused(export(users=[user("bob", ["admins"])])) == (
            "user 'bob': the group 'admins' is not in the file"
        )

    def test_a_group_with_a_strange_name(self):
        for name in (None, 1, ["admins"], {}):
            assert "is not in the file" in refused(export(users=[user("bob", [name])]))

    def test_the_version_that_is_in_force(self):
        raw = export(users=[user("x")], policies=[managed(ADMIN, EVERYTHING, default=2)])
        assert refused(raw) == (
            f"policy '{ADMIN}': the version 'v2', which is in force, is missing"
        )

    def test_a_trust_policy(self):
        raw = export(roles=[role("web", EC2)])
        del raw["RoleDetailList"][0]["AssumeRolePolicyDocument"]
        assert refused(raw) == "role 'web', trust policy is not an object"


class TestVersions:
    """AWS keeps old versions of a policy. Only one is in force."""

    def test_the_old_one_is_kept_but_not_in_force(self):
        # Who may call iam:SetDefaultPolicyVersion can bring the old one back.
        policy = parse_account(example()).policies[local("deploy")]
        assert list(policy.versions) == ["v1", "v2"]
        assert policy.versions["v1"] == parse_document(EVERYTHING, "")
        assert policy.document == policy.versions["v2"] != policy.versions["v1"]

    def test_two_answers_to_the_same_question_are_an_error(self):
        raw = export(users=[user("x")], policies=[managed(ADMIN, READ, EVERYTHING)])
        flags = ("Policies", 0, "PolicyVersionList")
        for changed in (
            change(raw, "Policies", 0, "DefaultVersionId", value="v2"),
            change(raw, *flags, 1, "IsDefaultVersion", value=True),  # both are in force
            change(raw, *flags, 0, "IsDefaultVersion", value=False),  # none is in force
        ):
            assert refused(changed) == (
                f"policy '{ADMIN}': it is not clear which version is in force"
            )

    def test_an_old_version_with_a_mistake_is_an_error_too(self):
        strange = document(statement(Condicion={}))
        raw = export(users=[user("x")], policies=[managed(ADMIN, strange, READ, default=2)])
        assert refused(raw) == (
            f"policy '{ADMIN}', version 'v1', statement 1: unknown element 'Condicion'"
        )


class TestTwice:
    def test_everything_that_has_a_name(self):
        policy = managed(ADMIN, EVERYTHING)
        twice = copy.deepcopy(policy)
        twice["PolicyVersionList"] *= 2
        for raw, message in [
            (export(users=[user("x"), user("x")]), "user 'x'"),
            (export(groups=[group("x"), group("x")]), "group 'x'"),
            (export(roles=[role("x", EC2), role("x", EC2)]), "role 'x'"),
            (export(policies=[policy, policy]), f"policy '{ADMIN}'"),
            (export(policies=[twice]), f"policy '{ADMIN}', version 'v1'"),
        ]:
            assert refused(raw) == f"{message} is there twice"

    def test_a_policy_of_one_user(self):
        raw = export(users=[user("x", inline={"p": READ})])
        raw["UserDetailList"][0]["UserPolicyList"] *= 2
        assert refused(raw) == "user 'x', policy 'p' is there twice"

    def test_a_tag(self):
        raw = export(users=[user("x", tags={"team": "shop"})])
        raw["UserDetailList"][0]["Tags"].append({"Key": "team", "Value": "admins"})
        assert refused(raw) == "user 'x', tag 'team' is there twice"
        # For users and roles, AWS does not see a difference between these two.
        raw = export(users=[user("x", tags={"team": "shop", "Team": "admin"})])
        assert refused(raw) == "user 'x': the same tag is there twice"

    def test_a_user_and_a_role_can_have_the_same_name(self):
        raw = export(users=[user("x")], groups=[group("x")], roles=[role("x", EC2)])
        assert parse_account(raw).warnings == ()


class TestArn:
    @pytest.mark.parametrize(
        "arn",
        [
            f"arn:aws:iam::{ACCOUNT}:user/admin",  # the name of somebody else
            f"arn:aws:iam::{ACCOUNT}:role/bob",
            f"arn:aws:iam::{ACCOUNT}:user/team/bob",  # the path is missing
            f"arn:aws:iam::{ACCOUNT}:user/bob\n",
            f"arn:aws:iam::{ACCOUNT}:user/bob/x",
            f"arn:aws:iam::{ACCOUNT}0:user/bob",
            "arn:aws:iam::*:user/bob",
            "arn:aws:iam::\u0661\u0662\u0663456789012:user/bob",  # digits of another script
            f"arn:aws:sts::{ACCOUNT}:user/bob",
            "bob",
            "",
        ],
    )
    def test_it_must_fit_the_name(self, arn):
        raw = export(users=[user("bob")])
        raw["UserDetailList"][0]["Arn"] = arn
        assert refused(raw) == f"user 'bob': the ARN '{arn}' does not fit the name"

    def test_a_name_is_never_a_pattern(self):
        raw = export(users=[user("b.b")])
        raw["UserDetailList"][0]["Arn"] = f"arn:aws:iam::{ACCOUNT}:user/bob"
        assert "does not fit" in refused(raw)

    def test_two_accounts_in_one_file(self):
        assert refused(export(users=[user("x"), user("y", account=OTHER_ACCOUNT)])) == (
            f"more than one account is in the file: {OTHER_ACCOUNT}, {ACCOUNT}"
        )


class TestNewFields:
    """A field that rolecall does not know is no error, or each news from AWS would stop it."""

    def test_no_field_that_aws_has_today_is_new(self):
        full = {"boundary": ADMIN, "tags": {"a": "b"}}
        raw = export(
            users=[user("x", **full)],
            roles=[role("x", EC2, **full)],
            policies=[managed(ADMIN, EVERYTHING) | {"Description": "x"}],
        )
        assert parse_account(raw).warnings == ()

    @pytest.mark.parametrize(
        ("place", "who"),
        [
            ((), "the file"),
            (("UserDetailList", 1), "user 'bob'"),
            (("GroupDetailList", 0), "group 'admins'"),
            (("RoleDetailList", 0), "role 'web-server'"),
            (("Policies", 0), f"policy '{ADMIN}'"),
        ],
    )
    def test_it_is_a_warning(self, place, who):
        account = parse_account(change(example(), *place, "SecondBoundary", value="x"))
        assert account.warnings == (
            f"{who}: unknown field 'SecondBoundary'. It is ignored, but it could change the "
            "permissions",
        )
        assert account.users == parse_account(example()).users


def test_the_errors_of_a_policy_say_where_it_is():
    strange = document(statement(), statement(Effect="allow"))
    for raw, where in [
        (export(users=[user("x", inline={"p": strange})]), "user 'x', policy 'p'"),
        (export(groups=[group("x", inline={"p": strange})]), "group 'x', policy 'p'"),
        (export(roles=[role("x", EC2, inline={"p": strange})]), "role 'x', policy 'p'"),
    ]:
        assert refused(raw) == f"{where}, statement 2: 'Effect' is not 'Allow' or 'Deny'"
    assert refused(export(roles=[role("x", READ)])).startswith("role 'x', trust policy, statement")
