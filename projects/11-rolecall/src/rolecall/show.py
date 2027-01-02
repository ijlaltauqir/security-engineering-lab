"""Show what is in the account, as text for a person."""

from __future__ import annotations

from collections.abc import Iterator

from rolecall.account import Account, Group, Role, User
from rolecall.find import Found, Kind
from rolecall.match import Request
from rolecall.policy import Document, Statement


def printable(text: str) -> str:
    """Make the text of somebody else safe for a terminal and for one line.

    Who can create a role in this account also chooses its name and its policies. A line break
    in them could fake a line here.
    """
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def describe(account: Account) -> Iterator[str]:
    yield (
        f"account {account.number}: {_count(len(account.users), 'user')}, "
        f"{_count(len(account.groups), 'group')}, {_count(len(account.roles), 'role')}, "
        f"{_count(len(account.policies), 'managed policy', 'managed policies')}"
    )
    for user in account.users.values():
        yield from _describe("user", user, account)
    for group in account.groups.values():
        yield from _describe("group", group, account)
    for role in account.roles.values():
        yield from _describe("role", role, account)


def describe_statements(request: Request, statements: list[Found]) -> Iterator[str]:
    who = request.who
    yield printable(f"{type(who).__name__.lower()} {who.name}, {request.action}")
    yield printable(f"on {request.resource}")
    yield ""
    about = 0
    for found in statements:
        if found.fit.sure is False:
            continue
        about += 1
        word = "fits" if found.fit.sure else "depends"
        sid = f" ({found.statement.sid})" if found.statement.sid else ""
        name = f"{found.source.name}, statement {found.statement.number}{sid}"
        yield printable(f"{word:<8} {found.statement.effect:<5}  {name}")
        for reason in sorted(found.fit.depends_on):
            yield printable(f"{'':<15} on {reason}")

    # A limit without a statement for this is important, and a list of hits would not show it.
    limits = [found for found in statements if found.source.kind is Kind.LIMIT]
    if limits and all(found.fit.sure is False for found in limits):
        yield printable(f"nothing         {limits[0].source.name}")
    if about or limits:
        yield ""
    yield f"{about} of {_count(len(statements), 'statement')} can be about this"


def _describe(kind: str, identity: User | Group | Role, account: Account) -> Iterator[str]:
    rows: list[tuple[str, str]] = []
    if isinstance(identity, Role):
        rows += [("trusts", _who(statement)) for statement in identity.trust.statements]
    if isinstance(identity, User):
        rows += [("in group", name) for name in identity.groups]
    rows += [("own policy", _policy(name, document)) for name, document in identity.inline.items()]
    rows += [("policy", _managed(arn, account)) for arn in identity.attached]
    if not isinstance(identity, Group) and identity.boundary is not None:
        rows.append(("limited by", _managed(identity.boundary, account)))

    yield ""
    yield printable(f"{kind} {identity.name}")
    for label, text in rows or [("nothing", "no policy and no group")]:
        yield printable(f"  {label:<11} {text}")


def _who(statement: Statement) -> str:
    """Say in one line whom a statement of a trust policy is about."""
    principals = statement.principals  # never None here. parse_document() makes sure of this
    names = ", ".join(
        "everybody" if who.name == "*" and who.kind in ("*", "AWS") else f"{who.kind} {who.name}"
        for who in principals.values
    )
    text = f"everybody except {names}" if principals.inverted else names
    if statement.effect == "Deny":
        text = f"NOT {text}"
    if statement.conditions:
        text += f" ({_count(len(statement.conditions), 'condition')})"
    return text


def _managed(arn: str, account: Account) -> str:
    policy = account.policies[arn]
    return _policy(f"{arn} {policy.default}", policy.document)


def _policy(name: str, document: Document) -> str:
    return f"{name}, {_count(len(document.statements), 'statement')}"


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"
