"""The policy language of AWS, as far as it is needed to read a policy.

https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html

There are two kinds of policies here. A normal one belongs to a user, a group or a role, and says
what they may do with which resource. A trust policy belongs to a role and says who can take it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from rolecall.reader import ExportError, NumberText, as_object, field, unknown

# Without "Version", AWS takes the old one. There, ${aws:username} is only text and no variable.
OLD_VERSION = "2008-10-17"
VERSIONS = (OLD_VERSION, "2012-10-17")

DOCUMENT_ELEMENTS = ("Version", "Id", "Statement")
STATEMENT_ELEMENTS = (
    "Sid",
    "Effect",
    "Principal",
    "NotPrincipal",
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
    "Condition",
)
# The longest policy that AWS allows, so one text in it cannot be longer. Matching needs much more
# time for a long text, and with this limit it is always a few milliseconds.
# https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
LONGEST_TEXT = 10_240

PRINCIPAL_KINDS = ("AWS", "Service", "Federated", "CanonicalUser")


@dataclass(frozen=True)
class Patterns:
    """The actions or resources of a statement, such as s3:Get*."""

    values: tuple[str, ...]
    inverted: bool  # True for NotAction and NotResource: everything except these


@dataclass(frozen=True)
class Principal:
    """Somebody who can take a role."""

    kind: str  # one of PRINCIPAL_KINDS, or "*" for everybody
    name: str


@dataclass(frozen=True)
class Principals:
    values: tuple[Principal, ...]
    inverted: bool  # True for NotPrincipal


@dataclass(frozen=True)
class Condition:
    """One test, such as IpAddress, aws:SourceIp, 192.0.2.0/24."""

    operator: str
    key: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class Statement:
    number: int  # the first one is 1. A Sid is optional, so this is the name that always works
    sid: str | None
    effect: str  # "Allow" or "Deny"
    actions: Patterns
    resources: Patterns | None  # None in a trust policy. There, it is always the role itself
    principals: Principals | None  # None in a normal policy. There, it is always the owner
    conditions: tuple[Condition, ...]  # all of them must be true


@dataclass(frozen=True)
class Document:
    version: str
    statements: tuple[Statement, ...]


def parse_document(raw: object, where: str, *, trust: bool = False) -> Document:
    fields = as_object(raw, where)
    _only_known(fields, DOCUMENT_ELEMENTS, where)
    version = fields.get("Version", OLD_VERSION)
    if version not in VERSIONS:
        raise ExportError(f"{where}: unknown 'Version'")
    statements = fields.get("Statement")
    # AWS allows one statement without a list around it.
    if type(statements) is dict:
        statements = [statements]
    if type(statements) is not list or not statements:
        raise ExportError(f"{where}: no 'Statement'")
    return Document(
        version,
        tuple(
            _parse_statement(statement, number, f"{where}, statement {number}", trust)
            for number, statement in enumerate(statements, start=1)
        ),
    )


def _parse_statement(raw: object, number: int, where: str, trust: bool) -> Statement:
    fields = as_object(raw, where)
    _only_known(fields, STATEMENT_ELEMENTS, where)
    # "allow" is an error too. The grammar of AWS only has these two, and a guess could be wrong.
    if fields.get("Effect") not in ("Allow", "Deny"):
        raise ExportError(f"{where}: 'Effect' is not 'Allow' or 'Deny'")

    actions = _parse_patterns(fields, "Action", where)
    resources = _parse_patterns(fields, "Resource", where)
    principals = _parse_principals(fields, where)
    if actions is None:
        raise ExportError(f"{where}: no 'Action'")
    if trust and (principals is None or resources is not None):
        raise ExportError(f"{where}: a trust policy needs a 'Principal' and no 'Resource'")
    if not trust and (principals is not None or resources is None):
        raise ExportError(f"{where}: this policy needs a 'Resource' and no 'Principal'")

    return Statement(
        number=number,
        sid=field(fields, "Sid", str, where) if "Sid" in fields else None,
        effect=fields["Effect"],
        actions=actions,
        resources=resources,
        principals=principals,
        conditions=_parse_conditions(fields.get("Condition", {}), where),
    )


def _only_known(fields: dict[str, Any], known: tuple[str, ...], where: str) -> None:
    # An element that is not understood can turn the meaning around. Somebody who ignores
    # "NotAction" or "Condition" sees another policy than AWS.
    for name in unknown(fields, known):
        raise ExportError(f"{where}: unknown element '{name}'")


def _parse_patterns(fields: dict[str, Any], name: str, where: str) -> Patterns | None:
    inverted = _is_inverted(fields, name, where)
    if inverted is None:
        return None
    name = f"Not{name}" if inverted else name
    return Patterns(_texts(fields[name], f"{where}, '{name}'"), inverted)


def _parse_principals(fields: dict[str, Any], where: str) -> Principals | None:
    inverted = _is_inverted(fields, "Principal", where)
    if inverted is None:
        return None
    name = "NotPrincipal" if inverted else "Principal"
    if fields[name] == "*":
        return Principals((Principal("*", "*"),), inverted)
    where = f"{where}, '{name}'"
    kinds = as_object(fields[name], where)
    _only_known(kinds, PRINCIPAL_KINDS, where)
    if not kinds:
        raise ExportError(f"{where} is empty")
    return Principals(
        tuple(Principal(kind, who) for kind in kinds for who in _texts(kinds[kind], where)),
        inverted,
    )


def _is_inverted(fields: dict[str, Any], name: str, where: str) -> bool | None:
    """True if it is NotAction, False if it is Action, and None if there is neither."""
    if name in fields and f"Not{name}" in fields:
        raise ExportError(f"{where}: '{name}' and 'Not{name}' together")
    if f"Not{name}" in fields:
        return True
    return False if name in fields else None


def _texts(value: object, where: str) -> tuple[str, ...]:
    """Read one text, or a list of texts.

    An empty list is an error. "NotAction": [] would mean every action that exists.
    """
    values = value if type(value) is list else [value]
    if not values or any(type(entry) is not str for entry in values):
        raise ExportError(f"{where} is not a text, and not a list with texts in it")
    if any(len(entry) > LONGEST_TEXT for entry in values):
        raise ExportError(f"{where} is longer than any policy can be")
    return tuple(values)


def _parse_conditions(value: object, where: str) -> tuple[Condition, ...]:
    where = f"{where}, condition"
    conditions = []
    for operator, tests in as_object(value, where).items():
        tests = as_object(tests, f"{where} '{operator}'")
        # For AWS, aws:SourceIp and AWS:sourceip are the same key. So this is a doubled key, and
        # the JSON reader could not see it.
        if len({key.lower() for key in tests}) != len(tests):
            raise ExportError(f"{where} '{operator}': the same key is there twice")
        for key, values in tests.items():
            values = values if type(values) is list else [values]
            texts = _texts([_as_text(entry) for entry in values], f"{where} '{key}'")
            conditions.append(Condition(operator, key, texts))
    return tuple(conditions)


def _as_text(value: object) -> object:
    """In a condition, AWS allows true and 10 without quotation marks. They mean "true" and "10"."""
    if type(value) is bool:
        return "true" if value else "false"
    return str(value) if type(value) in (int, NumberText) else value
