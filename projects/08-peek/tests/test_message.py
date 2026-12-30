"""The process that reads the file can be hijacked. What can it do with its message?"""

import json
import pickle
import random
from dataclasses import replace

import pytest
from linux_samples import elf, kernel_module
from samples import DEMO, GIF, TEXTS, pe, signed, windows_program, zip_of

from peek.message import FalseMessage, decode, encode
from peek.report import as_json, as_text, examine
from peek.webpage import as_html, make_card

# Together, they have a value for every field.
REPORTS = {
    name: examine(name, name, data, shortest=4)
    for name, data in {
        **DEMO,
        "empty": b"",
        "damaged.exe": pe()[:100],
        "signed.exe": signed(pe(), hidden=b"x" * 50),
        "overlay.exe": windows_program([("a", "rwx", b"\xc3")]) + GIF + zip_of("a"),
        "module.ko": kernel_module(["printk"]),
        "canary": elf(imports=["__stack_chk_fail"], libraries=["\x1b[2J", "\xe9"]),
        "texts": TEXTS + b"\xff\xfe\0http://a.example",
    }.items()
}
SERVICE = REPORTS["service.exe"]


def changed(**fields):
    return json.dumps(json.loads(encode(SERVICE)) | fields).encode()


@pytest.mark.parametrize("report", REPORTS.values(), ids=list(REPORTS))
def test_the_report_arrives_without_a_change(report):
    message = encode(report)
    assert decode(message) == report
    assert as_json(decode(message)) == as_json(report)


def test_names_that_are_no_text():
    # A name in Linux can have any bytes. Python shows them as half characters.
    report = replace(SERVICE, file="\udcff\n\x1b", problems=["\udcff"])
    assert decode(encode(report)) == report


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"\xff",
        b"null",
        b"[]",
        b'"report"',
        b"{}",
        b"[" * 1_000_000,
        encode(SERVICE)[:-1],
        encode(SERVICE) * 2,
        pickle.dumps({"file": "a"}),
        changed(more=1),
        changed(file=None),
        changed(size="1"),
        changed(size=1.5),
        changed(size=True),
        changed(kinds=[]),
        changed(kinds=["harmless"]),
        changed(kinds=[["pe"]]),
        changed(kinds="pe"),
        changed(begins="xy"),
        changed(begins=5),
        changed(entropy=float("nan")),
        changed(parts=[float("inf")]),
        changed(parts=[1]),
        changed(entropy=1).replace(b'"entropy": 1,', b'"entropy": 1e999,'),
        changed(hashes={}),
        # In the JSON for the user, this would be the name of the file.
        changed(hashes=SERVICE.hashes | {"file": "other.exe"}),
        changed(findings=[{"rule": "packed"}]),
        changed(findings=[{"rule": "new", "technique": "T1", "evidence": "a"}]),
        changed(findings=[["packed", "T1", "a"]]),
        changed(problems=[1]),
        changed(problems={"a": 1}),
        changed(strings=[None]),
        changed(pe=[]),
        changed(size=0).replace(b'"timestamp": 1700000000', b'"timestamp": 4294967296'),
        changed(size=0).replace(b'"timestamp": 1700000000', b'"timestamp": -1'),
        changed(size=0).replace(
            b'"overlay": null',
            b'"overlay": {"offset": 1, "size": 1, "kinds": ["new"], "entropy": 1.0}',
        ),
    ],
)
def test_a_message_that_is_no_report(message):
    with pytest.raises(FalseMessage) as error:
        decode(message)
    assert len(str(error.value)) <= 200


def test_the_examples_above_are_wrong_only_in_one_place():
    assert decode(changed()) == SERVICE
    good = b'"overlay": {"offset": 1, "size": 1, "kinds": ["pdf"], "entropy": 1.0}'
    assert decode(changed().replace(b'"overlay": null', good)).pe.overlay.kinds == ["pdf"]
    assert decode(changed().replace(b"1700000000", b"4294967295")).pe.timestamp == 2**32 - 1
    assert decode(changed().replace(b"1700000000", b"0")).pe.timestamp == 0


VALUES = [
    *(None, True, 0, -1, 2**64, 10**4000, 1e308, -1.0, float("nan"), "", "a", "\udcff\x1b[2J"),
    *("<script>", "pe", "x" * 5000, [], {}, [[]], {"a": 1}, "T1027", "packed", "\u202e"),
]


def places(value, path=()):
    yield path
    if isinstance(value, dict | list):
        for key in value if isinstance(value, dict) else range(len(value)):
            yield from places(value[key], (*path, key))


def test_a_false_message_never_stops_the_program():
    # Either it is refused, or all three reports can still be written.
    chance = random.Random(5)  # noqa: S311  always the same changes, not a secret
    plain = [json.loads(encode(report)) for report in REPORTS.values()]
    refused = accepted = 0
    for _ in range(4000):
        message = json.loads(json.dumps(chance.choice(plain)))
        *path, last = chance.choice([place for place in places(message) if place])
        parent = message
        for key in path:
            parent = parent[key]
        parent[last] = chance.choice(VALUES)
        try:
            report = decode(json.dumps(message).encode())
        except FalseMessage:
            refused += 1
            continue
        accepted += 1
        assert as_text(report).replace("\n", "").isprintable()
        line = as_json(report)
        assert line[:-1].isprintable()
        json.loads(line, parse_constant=pytest.fail)
        assert "<script>" not in as_html([make_card(report)], [])
    assert refused > 1000 and accepted > 300
