"""Damage the example in every place, and look if somebody notices it."""

import copy
import random

import pytest
from accounts import example

from rolecall.account import parse_account
from rolecall.find import find_statements
from rolecall.match import Request
from rolecall.reader import ExportError
from rolecall.show import describe, describe_statements


def places(value, path=()):
    """Give the path to every key and to every entry of a list."""
    keys = (
        value if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ()
    )
    for key in keys:
        yield (*path, key)
        yield from places(value[key], (*path, key))


def parent(raw, path):
    for step in path[:-1]:
        raw = raw[step]
    return raw


def test_no_field_disappears_in_secret():
    """Without a field, there is an error or a warning, or it makes no difference.

    Only these fields can be missing in a real account, and then it is really another account.
    """
    optional = {"Condition", "StringEquals", "StringLike", "PermissionsBoundary", "Tags", "Version"}
    optional |= {"Sid"}  # only a name for people
    original = parse_account(example())
    silent = set()
    tried = 0
    for path in places(example()):
        if isinstance(path[-1], int):
            continue
        raw = example()
        del parent(raw, path)[path[-1]]
        tried += 1
        try:
            account = parse_account(raw)
        except ExportError:
            continue
        if account != original and not account.warnings:
            silent.add(path[-1])
    assert tried > 200
    assert silent <= optional | {
        "token.actions.githubusercontent.com:aud",
        "token.actions.githubusercontent.com:sub",
    }


@pytest.mark.parametrize(
    "value", [None, True, 0, -1, "", "x", "\n", "\ud800", [], {}, [[]], [{}], {"": ""}], ids=ascii
)
def test_a_wrong_value_in_any_place_does_not_crash_it(value):
    for path in places(example()):
        raw = example()
        parent(raw, path)[path[-1]] = copy.deepcopy(value)
        read_or_refuse(raw)


def test_random_damage_does_not_crash_it():
    chance = random.Random(11)  # noqa: S311  always the same damage
    for _ in range(3000):
        raw = example()
        for _ in range(chance.randint(1, 4)):
            # Put a part of the export into another place.
            source, target = chance.choices(list(places(raw)), k=2)
            part = copy.deepcopy(parent(raw, source)[source[-1]])
            parent(raw, target)[target[-1]] = part
        read_or_refuse(raw)


def read_or_refuse(raw):
    try:
        account = parse_account(raw)
    except ExportError:
        return
    assert all(line.isprintable() for line in describe(account))
    for who in [*account.users.values(), *account.roles.values()]:
        request = Request(who, "sts:AssumeRole", who.arn)
        lines = describe_statements(request, find_statements(account, request))
        assert all(line.isprintable() for line in lines)
