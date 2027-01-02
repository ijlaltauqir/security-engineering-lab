"""Policy variables, such as ${aws:username} in arn:aws:s3:::home/${aws:username}/*.

https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from rolecall.account import Role, User
from rolecall.wildcards import Token, Wildcard, read_wildcards


class Unknown(Enum):
    """There is a value, but it is not in the file. This is not the same as no value (None)."""

    UNKNOWN = "unknown"


TAG = "aws:principaltag/"

# If the } is missing, everything up to the end belongs to it.
_VARIABLE = re.compile(r"\$\{([^}]*)(\}|\Z)")
# ${aws:username} or ${aws:username, 'nobody'}. The second text is for somebody without a value.
# There can be a space in the name of a tag: ${aws:PrincipalTag/Cost Center}.
_KEY_AND_DEFAULT = re.compile(r"([^,']+)(?:, '([^']*)')?")


@dataclass(frozen=True)
class Filled:
    """A text of a policy, after all variables have got their values."""

    pattern: list[Token]
    unknown: frozenset[str]  # what has to be known before the answer is sure
    without_value: frozenset[str]  # variables that have no value for this user or role


def value_of(key: str, who: User | Role) -> str | Unknown | None:
    """Return the value, None if there is none for sure, or Unknown."""
    key = key.lower()  # AWS:UserName is the same as aws:username
    values: dict[str, str | None] = {
        "aws:principalarn": who.arn,
        "aws:principalaccount": who.arn.split(":")[4],
    }
    if isinstance(who, User):
        if key.startswith(TAG):
            return {TAG + name.lower(): value for name, value in who.tags.items()}.get(key)
        values |= {"aws:username": who.name, "aws:userid": who.id, "aws:principaltype": "User"}
    else:
        # Who takes a role chooses the name of the session, and it is a part of aws:userid. He can
        # also bring tags that replace the tags of the role. So both stay unknown.
        values |= {"aws:username": None, "aws:principaltype": "AssumedRole"}
    return values.get(key, Unknown.UNKNOWN)


def without_variables(text: str) -> str:
    return _VARIABLE.sub("", text)


def fill(text: str, who: User | Role) -> Filled:
    """Put the values into the text. What is not known becomes ANYTHING."""
    pattern: list[Token] = []
    unknown: set[str] = set()
    without_value: set[str] = set()
    end = 0
    for variable in _VARIABLE.finditer(text):
        pattern += read_wildcards(text[end : variable.start()])
        end = variable.end()
        inside, bracket = variable.groups()
        if inside in ("*", "?", "$") and bracket:
            pattern.append(inside)  # ${*} is a real star, and no wildcard
            continue
        parts = _KEY_AND_DEFAULT.fullmatch(inside)
        if parts is None or not bracket:
            unknown.add(f"what AWS does with '{variable.group()}'")
            pattern.append(Wildcard.ANYTHING)
            continue

        key, default = parts.groups()
        value = value_of(key, who)
        if value is None:
            value = default
        if value is None:
            without_value.add(key)
        elif value is Unknown.UNKNOWN:
            unknown.add(f"the value of {key}")
        elif "*" in value or "?" in value:
            # Is it a wildcard, or only a letter? AWS does not say it.
            unknown.add(f"what AWS does with the wildcard in the value of {key}")
        else:
            pattern += value
            continue
        pattern.append(Wildcard.ANYTHING)
    pattern += read_wildcards(text[end:])
    return Filled(pattern, frozenset(unknown), frozenset(without_value))
