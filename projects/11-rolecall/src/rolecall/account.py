"""All users, groups, roles and policies of an account, from the output of

aws iam get-account-authorization-details
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, TypeVar

from rolecall.policy import Document, parse_document
from rolecall.reader import ExportError, as_object, field, objects, unknown

V = TypeVar("V")

# The fields that AWS has today. rolecall does not use all of them. But a field that is not in
# this list is new, and it could be important. Permissions boundaries also came later.
EXPORT_FIELDS = (
    "UserDetailList",
    "GroupDetailList",
    "RoleDetailList",
    "Policies",
    "IsTruncated",
    "Marker",
    "NextToken",
)
USER_FIELDS = (
    "Path",
    "UserName",
    "UserId",
    "Arn",
    "CreateDate",
    "UserPolicyList",
    "GroupList",
    "AttachedManagedPolicies",
    "PermissionsBoundary",
    "Tags",
)
GROUP_FIELDS = (
    "Path",
    "GroupName",
    "GroupId",
    "Arn",
    "CreateDate",
    "GroupPolicyList",
    "AttachedManagedPolicies",
)
ROLE_FIELDS = (
    "Path",
    "RoleName",
    "RoleId",
    "Arn",
    "CreateDate",
    "AssumeRolePolicyDocument",
    "InstanceProfileList",
    "RolePolicyList",
    "AttachedManagedPolicies",
    "PermissionsBoundary",
    "Tags",
    "RoleLastUsed",
)
POLICY_FIELDS = (
    "PolicyName",
    "PolicyId",
    "Arn",
    "Path",
    "DefaultVersionId",
    "AttachmentCount",
    "PermissionsBoundaryUsageCount",
    "IsAttachable",
    "Description",
    "CreateDate",
    "UpdateDate",
    "PolicyVersionList",
)


@dataclass(frozen=True, kw_only=True)
class Identity:
    """What users, groups and roles have in common."""

    name: str
    arn: str
    id: str  # a name can be used again after somebody is deleted, but this one cannot
    inline: dict[str, Document]  # policies that exist only here, by name
    attached: tuple[str, ...]  # the ARNs of managed policies. All are in Account.policies


@dataclass(frozen=True, kw_only=True)
class Group(Identity):
    pass


@dataclass(frozen=True, kw_only=True)
class User(Identity):
    groups: tuple[str, ...]  # all are in Account.groups
    boundary: str | None  # the ARN of a policy. It gives nothing, it is only a limit
    tags: dict[str, str]


@dataclass(frozen=True, kw_only=True)
class Role(Identity):
    trust: Document  # who can take this role
    boundary: str | None
    tags: dict[str, str]


@dataclass(frozen=True)
class ManagedPolicy:
    """A policy that many can have. AWS keeps up to five versions, and only one is in force."""

    arn: str
    default: str
    versions: dict[str, Document]

    @property
    def document(self) -> Document:
        return self.versions[self.default]


@dataclass(frozen=True)
class Account:
    number: str
    users: dict[str, User]
    groups: dict[str, Group]
    roles: dict[str, Role]
    policies: dict[str, ManagedPolicy]  # by ARN
    warnings: tuple[str, ...]  # the file can be used, but something could be missing


def parse_account(raw: object) -> Account:
    export = as_object(raw, "the file")
    _refuse_a_part(export)
    warnings = _new_fields(export, EXPORT_FIELDS, "the file")
    users: dict[str, User] = {}
    groups: dict[str, Group] = {}
    roles: dict[str, Role] = {}
    policies: dict[str, ManagedPolicy] = {}
    counts: dict[str, int] = {}  # by ARN: how many have this policy, as AWS has counted it

    for entry in objects(export, "Policies", "the file"):
        arn = field(entry, "Arn", str, "a policy")
        where = f"policy '{arn}'"
        _add(policies, arn, _parse_managed(entry, arn, where), where)
        counts[arn] = field(entry, "AttachmentCount", int, where)
        warnings += _new_fields(entry, POLICY_FIELDS, where)

    for entry in objects(export, "GroupDetailList", "the file"):
        name = field(entry, "GroupName", str, "a group")
        where = f"group '{name}'"
        _add(groups, name, Group(**_parse_identity(entry, "Group", name, where)), where)
        warnings += _new_fields(entry, GROUP_FIELDS, where)

    for entry in objects(export, "UserDetailList", "the file"):
        name = field(entry, "UserName", str, "a user")
        where = f"user '{name}'"
        user = User(
            **_parse_identity(entry, "User", name, where),
            groups=_parse_groups(entry, groups, where),
            boundary=_parse_boundary(entry, where),
            tags=_parse_tags(entry, where),
        )
        _add(users, name, user, where)
        warnings += _new_fields(entry, USER_FIELDS, where)

    for entry in objects(export, "RoleDetailList", "the file"):
        name = field(entry, "RoleName", str, "a role")
        where = f"role '{name}'"
        trust = entry.get("AssumeRolePolicyDocument")
        role = Role(
            **_parse_identity(entry, "Role", name, where),
            trust=parse_document(trust, f"{where}, trust policy", trust=True),
            boundary=_parse_boundary(entry, where),
            tags=_parse_tags(entry, where),
        )
        _add(roles, name, role, where)
        warnings += _new_fields(entry, ROLE_FIELDS, where)

    everybody: list[User | Group | Role] = [*users.values(), *groups.values(), *roles.values()]
    _check_policies_exist(everybody, policies)
    warnings += _compare_counts(everybody, counts)
    return Account(_find_number(everybody), users, groups, roles, policies, tuple(warnings))


def _refuse_a_part(export: dict[str, Any]) -> None:
    """Half an account looks safe, because the admin is in the other half.

    There are two ways to see it. AWS itself answers with IsTruncated and Marker. But the command
    line removes them, and with --max-items it only writes a NextToken.
    """
    whole = export.get("IsTruncated", False) is False
    if not whole or any(export.get(name) is not None for name in ("Marker", "NextToken")):
        raise ExportError(
            "this is only a part of the account. Save it again without --max-items and "
            "--no-paginate"
        )


def _new_fields(fields: dict[str, Any], known: tuple[str, ...], where: str) -> list[str]:
    return [
        f"{where}: unknown field '{name}'. It is ignored, but it could change the permissions"
        for name in unknown(fields, known)
    ]


def _add(found: dict[str, V], name: str, value: V, where: str) -> None:
    if name in found:
        raise ExportError(f"{where} is there twice")
    found[name] = value


def _parse_identity(entry: dict[str, Any], kind: str, name: str, where: str) -> dict[str, Any]:
    """Return the fields of Identity. AWS calls them UserName, GroupName and RoleName."""
    inline: dict[str, Document] = {}
    for policy in objects(entry, f"{kind}PolicyList", where):
        policy_name = field(policy, "PolicyName", str, f"{where}, a policy")
        place = f"{where}, policy '{policy_name}'"
        _add(inline, policy_name, parse_document(policy.get("PolicyDocument"), place), place)

    arn = field(entry, "Arn", str, where)
    path = field(entry, "Path", str, where)
    # Policies use the ARN, and people read the name. They must not mean two different users.
    if not re.fullmatch(
        rf"arn:aws[a-z-]*:iam::[0-9]{{12}}:{kind.lower()}{re.escape(path + name)}", arn
    ):
        raise ExportError(f"{where}: the ARN '{arn}' does not fit the name")
    return {
        "name": name,
        "arn": arn,
        "id": field(entry, f"{kind}Id", str, where),
        "inline": inline,
        "attached": tuple(
            field(policy, "PolicyArn", str, where)
            for policy in objects(entry, "AttachedManagedPolicies", where)
        ),
    }


def _parse_groups(entry: dict[str, Any], groups: dict[str, Group], where: str) -> tuple[str, ...]:
    names = field(entry, "GroupList", list, where)
    for name in names:
        if type(name) is not str or name not in groups:
            raise ExportError(f"{where}: the group '{name}' is not in the file")
    return tuple(names)


def _parse_boundary(entry: dict[str, Any], where: str) -> str | None:
    if "PermissionsBoundary" not in entry:
        return None
    where = f"{where}, permissions boundary"
    boundary = as_object(entry["PermissionsBoundary"], where)
    return field(boundary, "PermissionsBoundaryArn", str, where)


def _parse_tags(entry: dict[str, Any], where: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    # If there are no tags, AWS leaves the field out.
    for tag in objects(entry, "Tags", where) if "Tags" in entry else []:
        key = field(tag, "Key", str, f"{where}, a tag")
        _add(tags, key, field(tag, "Value", str, f"{where}, tag '{key}'"), f"{where}, tag '{key}'")
    # For users and roles, Team and team are the same tag. Only one of them can be right.
    if len({key.lower() for key in tags}) != len(tags):
        raise ExportError(f"{where}: the same tag is there twice")
    return tags


def _parse_managed(entry: dict[str, Any], arn: str, where: str) -> ManagedPolicy:
    default = field(entry, "DefaultVersionId", str, where)
    versions: dict[str, Document] = {}
    for version in objects(entry, "PolicyVersionList", where):
        number = field(version, "VersionId", str, f"{where}, a version")
        place = f"{where}, version '{number}'"
        _add(versions, number, parse_document(version.get("Document"), place), place)
        # AWS says it in two places. If they do not agree, nobody knows which one is in force.
        if field(version, "IsDefaultVersion", bool, place) != (number == default):
            raise ExportError(f"{where}: it is not clear which version is in force")
    if default not in versions:
        raise ExportError(f"{where}: the version '{default}', which is in force, is missing")
    return ManagedPolicy(arn, default, versions)


def _check_policies_exist(
    everybody: list[User | Group | Role], policies: dict[str, ManagedPolicy]
) -> None:
    for identity in everybody:
        needed = list(identity.attached)
        # Not "if identity.boundary". An empty name would then mean that there is no limit.
        if not isinstance(identity, Group) and identity.boundary is not None:
            needed.append(identity.boundary)
        for arn in needed:
            if arn not in policies:
                raise ExportError(
                    f"'{identity.arn}' has the policy '{arn}', but it is not in the file. Save the "
                    "account again without --filter"
                )


def _compare_counts(everybody: list[User | Group | Role], counts: dict[str, int]) -> list[str]:
    """Find out if somebody is missing. With --filter, the list of roles can be empty.

    Then no name is missing, and it looks like an account without roles. But AWS has counted how
    many have each policy.
    """
    seen = Counter(arn for identity in everybody for arn in identity.attached)
    return [
        f"policy '{arn}': AWS has counted {count} who have it, but in the file are {seen[arn]}. "
        "Maybe users, groups or roles are missing"
        for arn, count in counts.items()
        if count != seen[arn]
    ]


def _find_number(everybody: list[User | Group | Role]) -> str:
    numbers = {identity.arn.split(":")[4] for identity in everybody}
    if not numbers:
        raise ExportError("no user, group or role is in the file")
    if len(numbers) > 1:
        raise ExportError(f"more than one account is in the file: {', '.join(sorted(numbers))}")
    return numbers.pop()
