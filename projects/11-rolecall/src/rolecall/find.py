"""Find all statements that are about one request, in all policies that count for a user or role."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum

from rolecall.account import Account, Group, Role, User
from rolecall.match import Fit, Request, statement_fits
from rolecall.policy import Document, Statement


class Kind(Enum):
    """What a policy can do. This is important later, when the statements become an answer."""

    OWN = "his own policies and those of his groups"
    LIMIT = "a permissions boundary. An Allow in it gives nothing"
    TRUST = "the policy of the role that somebody wants to take"


@dataclass(frozen=True)
class Source:
    kind: Kind
    name: str
    document: Document


@dataclass(frozen=True)
class Found:
    source: Source
    statement: Statement
    fit: Fit


def find_statements(account: Account, request: Request) -> list[Found]:
    """Return all statements of all sources, also those that do not fit."""
    return [
        Found(source, statement, statement_fits(statement, source.document.version, request))
        for source in _sources(account, request)
        for statement in source.document.statements
    ]


def _sources(account: Account, request: Request) -> Iterator[Source]:
    who = request.who
    yield from _policies_of(who, account)
    if isinstance(who, User):
        for name in who.groups:
            yield from _policies_of(account.groups[name], account)
    if who.boundary is not None:
        yield _managed(Kind.LIMIT, "limit", who.boundary, account)
    for role in account.roles.values():
        if role.arn == request.resource:
            yield Source(Kind.TRUST, f"role {role.name}, trust policy", role.trust)


def _policies_of(identity: User | Group | Role, account: Account) -> Iterator[Source]:
    owner = f"{type(identity).__name__.lower()} {identity.name}"
    for name, document in identity.inline.items():
        yield Source(Kind.OWN, f"{owner}, own policy {name}", document)
    for arn in identity.attached:
        yield _managed(Kind.OWN, f"{owner}, policy", arn, account)


def _managed(kind: Kind, label: str, arn: str, account: Account) -> Source:
    policy = account.policies[arn]
    return Source(kind, f"{label} {arn} {policy.default}", policy.document)


def find_identity(account: Account, name: str) -> User | Role | None:
    """Find user/bob, role/web-server, or the same as an ARN."""
    kind, _, short = name.partition("/")
    if kind == "user" and short in account.users:
        return account.users[short]
    if kind == "role" and short in account.roles:
        return account.roles[short]
    everybody: list[User | Role] = [*account.users.values(), *account.roles.values()]
    return next((who for who in everybody if who.arn == name), None)
