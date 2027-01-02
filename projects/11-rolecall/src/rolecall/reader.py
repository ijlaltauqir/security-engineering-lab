"""Read JSON strictly. What is not clear is an error, and never a guess.

The functions here know nothing about AWS. They only make sure that a value is there, and that it
has the right type. `where` says in the error message which part of the file is meant.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Collection
from typing import Any, TypeVar

T = TypeVar("T", str, bool, int, list)

NAMES_OF_TYPES = {str: "a text", bool: "true or false", int: "a whole number", list: "a list"}


class ExportError(Exception):
    """This file cannot be used. So nothing is said about the account at all."""


class NumberText(str):
    """A number with a point, exactly as it is in the file. A float would make 0.1 of 0.10."""


def parse_json(data: bytes) -> object:
    try:
        # From bytes, because then Python also finds out if this is UTF-16. PowerShell writes that.
        return json.loads(
            data,
            object_pairs_hook=_no_repeats,
            parse_float=NumberText,
            parse_constant=_not_json,
        )
    except RecursionError:
        # Hostile input: a hundred thousand "[" are enough.
        raise ExportError("not valid JSON: too many brackets inside each other") from None
    except ValueError as error:
        raise ExportError(f"not valid JSON: {error}") from None


def _no_repeats(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) == len(pairs):
        return fields
    # Of {"Effect": "Deny", "Effect": "Allow"}, Python takes the last one and says nothing.
    repeated = Counter(name for name, _ in pairs).most_common(1)[0][0]
    raise ExportError(f"'{repeated}' is there twice in the same object")


def _not_json(constant: str) -> object:
    # Python reads NaN and Infinity, but they are not a part of JSON.
    raise ExportError(f"not valid JSON: {constant}")


def as_object(value: object, where: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise ExportError(f"{where} is not an object")
    return value


def field(fields: dict[str, Any], name: str, kind: type[T], where: str) -> T:
    """Return a field that must be there."""
    if name not in fields:
        raise ExportError(f"{where}: '{name}' is missing")
    # Not isinstance(), because in Python, True is also a whole number.
    if type(fields[name]) is not kind:
        raise ExportError(f"{where}: '{name}' is not {NAMES_OF_TYPES[kind]}")
    return fields[name]


def objects(fields: dict[str, Any], name: str, where: str) -> list[dict[str, Any]]:
    """Return a field that must be a list of objects. It can be empty."""
    entries = field(fields, name, list, where)
    return [as_object(entry, f"{where}: an entry of '{name}'") for entry in entries]


def unknown(fields: dict[str, Any], known: Collection[str]) -> list[str]:
    return [name for name in fields if name not in known]
