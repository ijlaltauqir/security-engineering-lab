from accounts import (
    ACCOUNT,
    ADMIN,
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
from rolecall.find import Kind, find_identity, find_statements
from rolecall.match import NO, YES, Request

ROLE = f"arn:aws:iam::{ACCOUNT}:role/target"


def find(account, who, action="s3:GetObject", resource="arn:aws:s3:::shop/a"):
    return find_statements(account, Request(who, action, resource))


def test_every_way_to_get_a_policy():
    anything = document(statement("*"))
    account = parse_account(
        export(
            users=[
                user(
                    "x",
                    ["a", "b"],
                    inline={"own": anything},
                    attached=[ADMIN],
                    boundary=local("limit"),
                ),
                user("y", inline={"of somebody else": anything}),
            ],
            groups=[
                group("a", inline={"in": anything}),
                group("b", attached=[local("more")]),
                group("c", inline={"he is not in it": anything}),
            ],
            policies=[managed(name, anything) for name in (ADMIN, local("limit"), local("more"))],
        )
    )
    found = find(account, account.users["x"])
    assert [(entry.source.kind, entry.source.name) for entry in found] == [
        (Kind.OWN, "user x, own policy own"),
        (Kind.OWN, f"user x, policy {ADMIN} v1"),
        (Kind.OWN, "group a, own policy in"),
        (Kind.OWN, f"group b, policy {local('more')} v1"),
        (Kind.LIMIT, f"limit {local('limit')} v1"),
    ]
    assert {entry.fit for entry in found} == {YES}


def test_statements_that_do_not_fit_are_there_too():
    account = parse_account(example())
    found = find(account, account.users["bob"])
    assert len(found) == 5
    assert [entry.fit for entry in found].count(NO) == 4


def test_only_the_version_in_force_counts():
    # Version 1 of this policy allows everything, and it is still in the file.
    account = parse_account(example())
    found = find(account, account.roles["github-deploy"], "iam:CreateUser", "*")
    assert {entry.fit for entry in found} == {NO}


def test_the_trust_policy_is_only_for_who_takes_this_role():
    target = role("target", trust({"AWS": ACCOUNT}))
    other = role("other", trust({"AWS": ACCOUNT}))
    account = parse_account(export(users=[user("x")], roles=[target, other]))
    who = account.users["x"]
    [entry] = find(account, who, "sts:AssumeRole", ROLE)
    assert (entry.source.kind, entry.source.name) == (Kind.TRUST, "role target, trust policy")
    assert entry.fit == YES
    assert find(account, who, "sts:AssumeRole", ROLE.replace("target", "nobody")) == []


def test_a_role_has_a_limit_too():
    anything = document(statement("*"))
    account = parse_account(
        export(
            roles=[role("target", trust("*"), boundary=local("limit"))],
            policies=[managed(local("limit"), anything)],
        )
    )
    [entry] = find(account, account.roles["target"])
    assert entry.source.kind is Kind.LIMIT


def test_who_is_it():
    account = parse_account(example())
    bob = account.users["bob"]
    assert find_identity(account, "user/bob") is bob
    assert find_identity(account, bob.arn) is bob
    assert find_identity(account, "role/web-server") is account.roles["web-server"]
    machine = account.users["backup-job"]
    assert find_identity(account, "user/backup-job") is machine
    assert find_identity(account, f"arn:aws:iam::{ACCOUNT}:user/machines/backup-job") is machine


def test_a_wrong_name_is_nobody():
    account = parse_account(example())
    for name in (
        "bob",
        "role/bob",
        "user/Bob",
        "user/",
        "",
        "group/admins",
        "user/bob/x",
        "x/auditor",
    ):
        assert find_identity(account, name) is None, name
