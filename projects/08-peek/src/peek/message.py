"""Send a report from the process that reads the file to the one that shows it.

If a hostile file takes over the first process, it can send anything. So the message is JSON, and
every value in it is checked. With pickle, the usual way in Python, the message could run code in
the second process too. A false report can still lie, but it cannot do more than that.
"""

from __future__ import annotations

import json
from dataclasses import fields, is_dataclass
from functools import cache
from math import isfinite
from types import UnionType
from typing import Any, get_args, get_origin, get_type_hints

from peek.kinds import KINDS, Kind
from peek.report import HASHES, Report
from peek.score import FINDINGS


class FalseMessage(Exception):
    """This is not a report that peek could have written."""


def encode(report: Report) -> bytes:
    return json.dumps(report, default=_to_plain).encode("ascii")


def decode(message: bytes) -> Report:
    try:
        report = _build(Report, json.loads(message))
        _check(report)
    # RecursionError: a million brackets, [[[[...
    except (ValueError, TypeError, LookupError, RecursionError) as error:
        raise FalseMessage(f"{type(error).__name__}: {error}"[:200]) from None
    return report


def _to_plain(value: Any) -> Any:
    """json asks this function when it does not know a type."""
    if isinstance(value, Kind):
        return value.name
    if isinstance(value, bytes):
        return value.hex()
    if is_dataclass(value):
        return {field.name: getattr(value, field.name) for field in fields(value)}
    raise TypeError(type(value).__name__)


def _build(wanted: Any, value: Any) -> Any:
    """Return the value as the wanted type, for example list[Finding], or raise an error."""
    if wanted is Kind:
        return KINDS[value]
    if wanted is bytes:
        return bytes.fromhex(value)
    if is_dataclass(wanted):
        types = _types_of(wanted)
        if not isinstance(value, dict) or value.keys() != types.keys():
            raise ValueError(f"this is no {wanted.__name__}")
        return wanted(**{name: _build(types[name], value[name]) for name in types})

    origin, inside = get_origin(wanted), get_args(wanted)
    if origin is UnionType:  # always "something | None" here
        return None if value is None else _build(inside[0], value)
    if origin in (list, dict):
        _check_type(value, origin)
        if origin is dict:
            return {key: _build(inside[1], part) for key, part in value.items()}
        return [_build(inside[0], part) for part in value]
    _check_type(value, wanted)
    return value


def _check_type(value: Any, wanted: type) -> None:
    # Not isinstance: for Python, True is also an int.
    if type(value) is not wanted:
        raise ValueError(f"{wanted.__name__} expected, and not {type(value).__name__}")
    # Python also reads NaN and Infinity, but no other program accepts them in JSON.
    if wanted is float and not isfinite(value):
        raise ValueError("a number that is not finite")


@cache  # a report can have a million texts
def _types_of(wanted: type) -> dict[str, Any]:
    return get_type_hints(wanted)


def _check(report: Report) -> None:
    """Look for values with a correct type that would still stop the program later."""
    if not report.kinds or tuple(report.hashes) != HASHES:
        raise ValueError("no kind or other hashes")
    if report.pe:
        if not 0 <= report.pe.timestamp < 2**32:
            raise ValueError("a time that does not fit in 4 bytes")
        for kind in report.pe.overlay.kinds if report.pe.overlay else []:
            KINDS[kind]
    for found in report.findings:
        FINDINGS[found.rule]
