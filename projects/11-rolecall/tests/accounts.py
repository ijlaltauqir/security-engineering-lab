"""AWS accounts made in code. Every name is invented, and the account numbers are from the
documentation of AWS. "python tests/accounts.py FILE" writes the example of the README.

Each function returns what AWS would write into the export.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ACCOUNT = "123456789012"
OTHER_ACCOUNT = "111122223333"
CREATED = "2026-03-01T09:00:00+00:00"

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
GITHUB = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"


def statement(action: Any = "s3:GetObject", resource: Any = "*", **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource} | more


def document(*statements: Any) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def trust(principal: Any, action: Any = "sts:AssumeRole", **more: Any) -> dict[str, Any]:
    return document({"Effect": "Allow", "Principal": principal, "Action": action} | more)


def local(name: str) -> str:
    """Return the ARN of a policy that belongs to the example account."""
    return f"arn:aws:iam::{ACCOUNT}:policy/{name}"


def user(name: str, groups: Any = (), **more: Any) -> dict[str, Any]:
    return _identity("User", name, more) | {"GroupList": list(groups)}


def group(name: str, **more: Any) -> dict[str, Any]:
    return _identity("Group", name, more)


def role(name: str, who: dict[str, Any], **more: Any) -> dict[str, Any]:
    return _identity("Role", name, more) | {
        "AssumeRolePolicyDocument": who,
        "InstanceProfileList": [],
        "RoleLastUsed": {},
    }


def _identity(kind: str, name: str, more: dict[str, Any]) -> dict[str, Any]:
    path = more.get("path", "/")
    letters = {"User": "AIDA", "Group": "AGPA", "Role": "AROA"}[kind]
    fields = {
        "Path": path,
        f"{kind}Name": name,
        f"{kind}Id": f"{letters}{name.upper():X<10.10}EXAMPLE",
        "Arn": f"arn:aws:iam::{more.get('account', ACCOUNT)}:{kind.lower()}{path}{name}",
        "CreateDate": CREATED,
        f"{kind}PolicyList": [
            {"PolicyName": name, "PolicyDocument": content}
            for name, content in more.get("inline", {}).items()
        ],
        "AttachedManagedPolicies": [
            {"PolicyName": arn.rpartition("/")[2], "PolicyArn": arn}
            for arn in more.get("attached", ())
        ],
    }
    if "boundary" in more:
        fields["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "PermissionsBoundaryPolicy",
            "PermissionsBoundaryArn": more["boundary"],
        }
    if "tags" in more:
        fields["Tags"] = [{"Key": key, "Value": value} for key, value in more["tags"].items()]
    return fields


def managed(arn: str, *documents: dict[str, Any], default: int = 1) -> dict[str, Any]:
    """A managed policy. The first document is version v1."""
    return {
        "PolicyName": arn.rpartition("/")[2],
        "PolicyId": "ANPAPOLICYEXAMPLE",
        "Arn": arn,
        "Path": "/",
        "DefaultVersionId": f"v{default}",
        "AttachmentCount": 0,  # export() counts both
        "PermissionsBoundaryUsageCount": 0,
        "IsAttachable": True,
        "CreateDate": CREATED,
        "UpdateDate": CREATED,
        "PolicyVersionList": [
            {
                "Document": content,
                "VersionId": f"v{number}",
                "IsDefaultVersion": number == default,
                "CreateDate": CREATED,
            }
            for number, content in enumerate(documents, start=1)
        ],
    }


def export(
    users: Any = (), groups: Any = (), roles: Any = (), policies: Any = ()
) -> dict[str, Any]:
    """Put everything together, and count who has which policy. AWS does this too."""
    everybody = [*users, *groups, *roles]
    counts = Counter(
        policy["PolicyArn"]
        for identity in everybody
        for policy in identity["AttachedManagedPolicies"]
    )
    limits = Counter(
        identity["PermissionsBoundary"]["PermissionsBoundaryArn"]
        for identity in everybody
        if "PermissionsBoundary" in identity
    )
    return {
        "UserDetailList": list(users),
        "GroupDetailList": list(groups),
        "RoleDetailList": list(roles),
        "Policies": [
            policy
            | {
                "AttachmentCount": counts[policy["Arn"]],
                "PermissionsBoundaryUsageCount": limits[policy["Arn"]],
            }
            for policy in policies
        ],
    }


def example() -> dict[str, Any]:
    """A small company with a web shop."""
    github = {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "StringLike": {"token.actions.githubusercontent.com:sub": "repo:example-org/shop:*"},
    }
    # Everybody has an own folder, and there is one for each team. Nobody writes outside of them.
    bucket = "arn:aws:s3:::shop-files"
    folders = [f"{bucket}/home/${{aws:username}}/*", f"{bucket}/${{aws:PrincipalTag/team}}/*"]
    files = document(
        statement("s3:*Object", folders, Sid="OwnFolders"),
        {
            "Sid": "NothingElse",
            "Effect": "Deny",
            "Action": "s3:Put*",
            "NotResource": [*folders, "arn:aws:s3:::shop/*"],
        },
    )
    return export(
        users=[
            user("alice", ["admins"]),
            user("bob", ["developers"], boundary=local("no-iam"), tags={"team": "shop"}),
            user(
                "backup-job",
                path="/machines/",
                inline={"write-backups": document(statement("s3:PutObject"))},
            ),
            user("old-intern"),
        ],
        groups=[
            group("admins", attached=[ADMIN]),
            group("developers", attached=[local("deploy")], inline={"files": files}),
        ],
        roles=[
            role("web-server", trust({"Service": "ec2.amazonaws.com"}), attached=[local("read")]),
            role(
                "github-deploy",
                trust({"Federated": GITHUB}, "sts:AssumeRoleWithWebIdentity", Condition=github),
                attached=[local("deploy")],
                inline={"files": files},
            ),
            role("auditor", trust({"AWS": OTHER_ACCOUNT}), attached=[local("read")]),
        ],
        policies=[
            managed(ADMIN, document(statement("*"))),
            # The first version was too much, and somebody has repaired it. But AWS keeps it.
            managed(
                local("deploy"),
                document(statement("*")),
                document(
                    statement(["s3:PutObject", "cloudfront:CreateInvalidation"]),
                    statement("iam:PassRole", f"arn:aws:iam::{ACCOUNT}:role/web-server"),
                ),
                default=2,
            ),
            managed(local("read"), document(statement(["s3:Get*", "s3:List*"]))),
            managed(
                local("no-iam"),
                document({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),
            ),
        ],
    )


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(json.dumps(example(), indent=4) + "\n")
