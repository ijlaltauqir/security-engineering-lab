from accounts import ADMIN, document, example, export, group, managed, role, statement, trust, user

from rolecall.account import parse_account
from rolecall.find import find_statements
from rolecall.match import Request
from rolecall.show import describe, describe_statements, printable


def show(raw):
    return list(describe(parse_account(raw)))


def trusts(who):
    """Return the lines about who can take a role."""
    return [line for line in show(export(roles=[role("r", who)])) if line.startswith("  trusts")]


def test_the_example():
    lines = show(example())
    assert lines[0] == "account 123456789012: 4 users, 2 groups, 3 roles, 4 managed policies"
    start = lines.index("user bob")
    assert lines[start : start + 4] == [
        "user bob",
        "  in group    developers",
        "  limited by  arn:aws:iam::123456789012:policy/no-iam v1, 1 statement",
        "",
    ]


def test_only_the_version_in_force_is_counted():
    # The old version of this policy has one statement, and the new one has two.
    assert "  policy      arn:aws:iam::123456789012:policy/deploy v2, 2 statements" in show(
        example()
    )


def test_one_is_not_many():
    raw = export(
        users=[user("x", attached=[ADMIN])], policies=[managed(ADMIN, document(statement()))]
    )
    assert show(raw)[0] == "account 123456789012: 1 user, 0 groups, 0 roles, 1 managed policy"


def test_a_user_without_anything():
    assert show(export(users=[user("x")]))[1:] == [
        "",
        "user x",
        "  nothing     no policy and no group",
    ]


def test_who_can_take_a_role():
    assert trusts(trust("*")) == ["  trusts      everybody"]
    assert trusts(trust({"AWS": "*"})) == ["  trusts      everybody"]
    assert trusts(trust({"Service": ["a.amazonaws.com", "b.amazonaws.com"]})) == [
        "  trusts      Service a.amazonaws.com, Service b.amazonaws.com"
    ]
    # Every service of AWS. This is a lot, but it is not everybody.
    assert trusts(trust({"Service": "*"})) == ["  trusts      Service *"]
    assert trusts(trust("*", Condition={"Bool": {"a": "true"}})) == [
        "  trusts      everybody (1 condition)"
    ]


def test_the_opposite_is_never_shown_as_the_same():
    # Without "except" and "NOT", these lines would say the opposite of the policy.
    action = {"Action": "sts:AssumeRole"}
    assert trusts(
        document(
            {"Effect": "Allow", "NotPrincipal": {"AWS": "111122223333"}} | action,
            {"Effect": "Deny", "Principal": {"AWS": "444455556666"}} | action,
        )
    ) == [
        "  trusts      everybody except AWS 111122223333",
        "  trusts      NOT AWS 444455556666",
    ]


def test_a_name_cannot_write_its_own_lines():
    evil = "x\nrole safe\n  trusts      nobody\x1b[2J\u202e"
    raw = export(
        users=[user(evil, [evil], inline={evil: document(statement())})],
        groups=[group(evil)],
        roles=[role("r", trust({"AWS": evil}))],
    )
    lines = show(raw)
    assert all(line.isprintable() for line in lines)
    assert "role safe" not in lines
    assert len(lines) == 11


def test_printable():
    assert printable("Zoë 東京 a b") == "Zoë 東京 a b"
    assert printable("it's a\\b") == "it's a\\b"
    assert printable("a\nb\x1b[2J\u202e\ud800\x00") == r"a\nb\x1b[2J\u202e\ud800\x00"


def ask(raw, who, action="s3:GetObject", resource="*"):
    account = parse_account(raw)
    request = Request({**account.users, **account.roles}[who], action, resource)
    return list(describe_statements(request, find_statements(account, request)))[3:]


def test_what_it_depends_on_is_below_the_statement():
    test = {"Bool": {"aws:SecureTransport": "true"}, "IpAddress": {"aws:SourceIp": "192.0.2.1"}}
    raw = export(users=[user("x", inline={"p": document(statement(Condition=test))})])
    assert ask(raw, "x") == [
        "depends  Allow  user x, own policy p, statement 1",
        "                on the condition Bool aws:SecureTransport",
        "                on the condition IpAddress aws:SourceIp",
        "",
        "1 of 1 statement can be about this",
    ]


def test_a_limit_that_says_nothing_is_shown():
    # Without a limit, this line would mean yes. With the limit, it means no.
    role_arn = "arn:aws:iam::123456789012:role/web-server"
    assert ask(example(), "bob", "iam:PassRole", role_arn) == [
        "fits     Allow  group developers, policy arn:aws:iam::123456789012:policy/deploy v2, "
        "statement 2",
        "nothing         limit arn:aws:iam::123456789012:policy/no-iam v1",
        "",
        "1 of 6 statements can be about this",
    ]


def test_a_limit_is_shown_even_if_nothing_fits():
    assert ask(example(), "bob", "iam:CreateUser") == [
        "nothing         limit arn:aws:iam::123456789012:policy/no-iam v1",
        "",
        "0 of 5 statements can be about this",
    ]


def test_a_limit_that_fits_is_not_nothing():
    lines = ask(example(), "bob", "s3:GetObject")
    assert lines == [
        "fits     Allow  limit arn:aws:iam::123456789012:policy/no-iam v1, statement 1",
        "",
        "1 of 5 statements can be about this",
    ]


def test_a_role_has_no_team_that_is_sure():
    # Who takes the role can bring another tag.
    lines = ask(example(), "github-deploy", "s3:PutObject", "arn:aws:s3:::shop-files/shop/a.zip")
    assert lines[:2] == [
        "depends  Allow  role github-deploy, own policy files, statement 1 (OwnFolders)",
        "                on the value of aws:PrincipalTag/team",
    ]


def test_nothing_is_about_this():
    assert ask(example(), "old-intern") == ["0 of 0 statements can be about this"]


def test_a_deny_is_a_hit_too():
    file = "arn:aws:s3:::shop-files/home/alice/a.txt"
    [line] = [line for line in ask(example(), "bob", "s3:PutObject", file) if "Deny" in line]
    assert line == "fits     Deny   group developers, own policy files, statement 2 (NothingElse)"


def test_names_of_others_cannot_fake_a_line():
    evil = "x\nfits     Allow  user x\x1b[2J"
    test = {evil: {evil: "true"}}
    raw = export(
        users=[user("x", inline={evil: document(statement(Sid=evil, Condition=test))})],
    )
    lines = ask(raw, "x")
    assert len(lines) == 4
    assert all(line.isprintable() for line in lines)
