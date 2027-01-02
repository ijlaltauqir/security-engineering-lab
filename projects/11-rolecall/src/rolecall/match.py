"""Is a statement about this request? It does not say yet if the request is allowed."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from rolecall.account import Role, User
from rolecall.policy import OLD_VERSION, Patterns, Principal, Principals, Statement
from rolecall.variables import fill, without_variables
from rolecall.wildcards import Wildcard, fits, read_wildcards

FIELDS_OF_AN_ARN = 6  # arn:partition:service:region:account:resource


@dataclass(frozen=True)
class Fit:
    """Yes, no, or "it depends". Without the third answer, rolecall would have to guess."""

    sure: bool | None  # None if it depends on something
    depends_on: frozenset[str] = frozenset()

    def __bool__(self) -> bool:
        # "if fit:" would silently make a yes or a no out of "it depends".
        raise TypeError("a Fit has three answers, so look at .sure")


YES = Fit(True)
NO = Fit(False)


def depends(*reasons: str) -> Fit:
    return Fit(None, frozenset(reasons))


def any_of(answers: Iterable[Fit]) -> Fit:
    """One yes is enough. Then it does not matter what the others depend on."""
    reasons: set[str] = set()
    for answer in answers:
        if answer.sure:
            return YES
        reasons |= answer.depends_on
    return depends(*reasons) if reasons else NO


def opposite(answer: Fit) -> Fit:
    """Of yes and no. The opposite of "it depends" is still "it depends"."""
    return answer if answer.sure is None else Fit(not answer.sure)


def all_of(answers: Iterable[Fit]) -> Fit:
    # "All are true" is the same as "none is false".
    return opposite(any_of(opposite(answer) for answer in answers))


@dataclass(frozen=True)
class Request:
    who: User | Role
    action: str
    resource: str  # an ARN, or "*" for actions without a resource, such as s3:ListAllMyBuckets


def statement_fits(statement: Statement, version: str, request: Request) -> Fit:
    parts = [
        action_fits(statement.actions, request.action),
        # Conditions are the work of a later version. Until then, they are not ignored.
        *(depends(f"the condition {test.operator} {test.key}") for test in statement.conditions),
    ]
    # Without a resource it is a trust policy, and that is always about its own role. Without a
    # principal, it is always about the owner of the policy. The caller looks after both.
    if statement.resources is not None:
        parts.append(resource_fits(statement.resources, version, request))
    if statement.principals is not None:
        parts.append(principal_fits(statement.principals, statement.effect, request.who))
    return all_of(parts)


def action_fits(actions: Patterns, action: str) -> Fit:
    """IAM:listusers is the same as iam:ListUsers. There are no variables here."""
    fit = any_of(
        Fit(fits(read_wildcards(pattern.lower()), action.lower())) for pattern in actions.values
    )
    return opposite(fit) if actions.inverted else fit


def resource_fits(resources: Patterns, version: str, request: Request) -> Fit:
    """Here, a and A are different."""
    fit = any_of(
        _one_resource_fits(pattern, resources.inverted, version, request)
        for pattern in resources.values
    )
    return opposite(fit) if resources.inverted else fit


def _one_resource_fits(text: str, inverted: bool, version: str, request: Request) -> Fit:
    if version == OLD_VERSION:
        return Fit(fits(read_wildcards(text + _missing_fields(text)), request.resource))
    filled = fill(text, request.who)
    pattern = filled.pattern
    # If the end is not known, the missing fields can already be in it.
    if pattern[-1:] != [Wildcard.ANYTHING]:
        # Without variables, because in ${aws:username} there is also a colon.
        pattern = pattern + read_wildcards(_missing_fields(without_variables(text)))
    if not fits(pattern, request.resource):
        return NO  # whatever the unknown values are
    if filled.without_value:
        # AWS: it "will not match any resource". So NotResource would be about everything. But on
        # the same page, such a statement can also be invalid, and then it is about nothing.
        names = ", ".join(sorted(filled.without_value))
        return depends(f"what AWS does with {names} without a value") if inverted else NO
    return depends(*filled.unknown) if filled.unknown else YES


def _missing_fields(text: str) -> str:
    """Return ":*:*:*" for arn:aws:sqs. AWS adds this too, so it means every queue."""
    if not text.startswith("arn:"):
        return ""
    return ":*" * (FIELDS_OF_AN_ARN - 1 - text.count(":"))


def principal_fits(principals: Principals, effect: str, who: User | Role) -> Fit:
    if not principals.inverted:
        return any_of(
            any_of([_is_himself(principal, who), _is_his_account(principal, who)])
            for principal in principals.values
        )
    # NotPrincipal is not simply the opposite. AWS has its own rules for it:
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html
    if effect == "Allow":
        return depends("what AWS does with 'NotPrincipal' and 'Allow' together")
    if who.boundary is not None:
        return YES  # somebody with a permissions boundary is always hit, even if he is in the list
    himself = any_of(_is_himself(principal, who) for principal in principals.values)
    account = any_of(_is_his_account(principal, who) for principal in principals.values)
    if himself.sure is None or himself == account:
        return opposite(himself)
    # AWS only says that both must be there, and not what happens with one of them.
    return depends("what AWS does if 'NotPrincipal' has only the user or role, or only the account")


def _is_himself(principal: Principal, who: User | Role) -> Fit:
    if principal.name == "*" and principal.kind in ("*", "AWS"):
        return YES  # everybody
    if principal.kind == "CanonicalUser":
        return depends("the canonical user ID of the account")
    if principal.kind != "AWS":
        return NO  # a service, or somebody who logs in at another place
    # If a user is deleted, AWS writes his ID there. A new user with the old name has a new ID.
    if principal.name in (who.arn, who.id):
        return YES
    partition, number = _partition_and_number(who)
    session = f"arn:{partition}:sts::{number}:assumed-role/{who.name}/"
    if isinstance(who, Role) and principal.name.startswith(session):
        return depends(f"the name of the session, which must be '{principal.name[len(session) :]}'")
    if any(sign in principal.name for sign in "*?$"):
        # There are no wildcards and no variables in a principal, so AWS should not have saved it.
        return depends(f"what AWS does with the principal '{principal.name}'")
    return NO


def _is_his_account(principal: Principal, who: User | Role) -> Fit:
    """:root in an ARN looks like one user, but it means the whole account."""
    partition, number = _partition_and_number(who)
    names = ("*", number, f"arn:{partition}:iam::{number}:root")
    return Fit(principal.kind in ("*", "AWS") and principal.name in names)


def _partition_and_number(who: User | Role) -> tuple[str, str]:
    parts = who.arn.split(":")
    return parts[1], parts[4]  # the partition is "aws", or "aws-cn" in China
