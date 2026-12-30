from dataclasses import replace

import pytest
from samples import DEMO, RETURN, dice, pe, signed, windows_program

from peek.pe import read_program
from peek.tricks import find_tricks, shorten

HIDDEN = dice(4000)
DOTNET = {14: (0x1000, 72)}


def tricks(data):
    program, _ = read_program(data)
    return [(found.rule, found.technique) for found in find_tricks(program)]


def test_a_normal_program_has_no_finding():
    sections = [
        (".text", "r-x", RETURN * 5000),
        (".data", "rw-", b"data", 100_000),
        (".bss", "rw-", b"", 100_000),  # empty is normal here
        (".rsrc", "r--", HIDDEN),  # a compressed picture
    ]
    data = windows_program(sections, imports={"KERNEL32.dll": ["ExitProcess"]})
    assert tricks(data) == []
    assert tricks(signed(data)) == []


def test_the_program_of_the_readme():
    program, _ = read_program(DEMO["invoice.pdf.exe"])
    assert [(found.rule, found.evidence) for found in find_tricks(program)] == [
        ("writable_code", "the program can write new code into CODE0, CODE1 and run it"),
        ("packed", "CODE0 is for code, but it is empty in the file"),
        ("packed", "CODE1 is for code, but parts of it are compressed or encrypted"),
        (
            "few_imports",
            "it imports only 3 functions, but GetProcAddress can find all others when it runs",
        ),
    ]


@pytest.mark.parametrize(
    ("section", "expected"),
    [
        (("a", "rwx", RETURN), [("writable_code", "T1027.002")]),
        (("a", "-wx", RETURN), [("writable_code", "T1027.002")]),
        (("a", "r-x", b"", 9000), [("packed", "T1027.002")]),
        (("a", "r-x", b"", 0), [("strange_start", "T1027")]),  # this section is nowhere
        (("a", "r-x", HIDDEN), [("packed", "T1027.002")]),
        (("a", "r-x", bytes(90_000) + HIDDEN), [("packed", "T1027.002")]),
        (("a", "r-x", HIDDEN[:900]), []),  # too small to say something
        (("a", "r-x", bytes(9000)), []),
    ],
)
def test_hidden_code(section, expected):
    assert tricks(windows_program([section])) == expected


def test_pictures_in_the_code_of_dotnet_are_normal():
    assert tricks(pe(HIDDEN, tables=DOTNET)) == []


def test_dotnet_does_not_excuse_the_other_tricks():
    section = ("a", "rwx", b"", 9000)
    assert [rule for rule, _ in tricks(windows_program([section], tables=DOTNET))] == [
        "writable_code",
        "packed",
    ]


@pytest.mark.parametrize(
    ("imports", "found"),
    [
        ({"KERNEL32.dll": ["GetProcAddress"]}, True),
        ({"KERNEL32.dll": ["GetProcAddress"], "USER32.dll": ["a"] * 18}, True),
        ({"KERNEL32.dll": ["GetProcAddress"], "USER32.dll": ["a"] * 19}, False),
        ({"KERNEL32.dll": ["GetProcAddress"], "USER32.dll": ["a"] * 200}, False),
        ({"KERNEL32.dll": ["ExitProcess", "LoadLibraryA"]}, False),  # small, but all is there
    ],
)
def test_few_imports(imports, found):
    data = windows_program([(".text", "r-x", RETURN)], imports=imports)
    assert tricks(data) == ([("few_imports", "T1027.007")] if found else [])


def test_the_evidence_for_few_imports():
    imports = {"KERNEL32.dll": ["GetProcAddress"]}
    data = windows_program([(".text", "r-x", RETURN)], delayed=imports)
    program, _ = read_program(data)
    assert [found.evidence for found in find_tricks(program)] == [
        "it imports only 1 function, but GetProcAddress can find all others when it runs"
    ]


@pytest.mark.parametrize(
    ("options", "found"),
    [
        ({"entry": 0x1000}, False),
        ({"entry": 0x2000}, True),  # in the data
        ({"entry": 0x9000}, True),  # behind the program
        ({"entry": 0x40}, True),  # in the header
        ({"entry": 0}, True),
        ({"entry": 0, "library": True}, False),
        ({"entry": 0, "tables": DOTNET}, False),
        ({"entry": 0x2000, "library": True}, True),
        ({"entry": 0x2000, "tables": DOTNET}, True),
    ],
)
def test_a_strange_start(options, found):
    data = windows_program([("a", "r-x", RETURN), ("b", "rw-", RETURN)], **options)
    assert tricks(data) == ([("strange_start", "T1027")] if found else [])


@pytest.mark.parametrize(
    ("entry", "evidence"),
    [
        (0x2000, "it starts at 0x2000, in section b, and this is not a place for code"),
        (0x9000, "it starts at 0x9000, in no section, and this is not a place for code"),
    ],
)
def test_the_evidence_for_a_strange_start(entry, evidence):
    data = windows_program([("a", "r-x", RETURN), ("b", "rw-", RETURN)], entry=entry)
    program, _ = read_program(data)
    assert [found.evidence for found in find_tricks(program)] == [evidence]


def test_a_bad_signature():
    assert tricks(signed(pe(), fingerprint=bytes(32))) == [("bad_signature", "T1036.001")]
    assert tricks(pe(tables={4: (9_000_000, 5000)})) == [("bad_signature", "T1036.001")]


def test_each_state_of_the_signature_has_its_own_evidence():
    program, _ = read_program(signed(pe()))
    texts = [
        find_tricks(replace(program, signature=replace(program.signature, state=state)))[0].evidence
        for state in ("damaged", "does not fit this file")
    ]
    assert "none that can be read" in texts[0]
    assert "from another file" in texts[1]


def test_data_behind_the_signature():
    data = signed(pe(), hidden=b"12345678" * 500)
    assert tricks(data) == [("hidden_in_signature", "T1027.009")]
    program, _ = read_program(data)
    assert find_tricks(program)[0].evidence.startswith("4,00")


def test_a_list_of_names_is_short():
    assert shorten([]) == ""
    assert shorten(["a"]) == "a"
    assert shorten(["a", "b", "c", "d"]) == "a, b, c, d"
    assert shorten(["a", "b", "c", "d", "e"]) == "a, b, c, d and 1 more"
    assert shorten(["a"] * 5000, 1) == "a and 4,999 more"


def test_many_sections_give_one_finding():
    data = windows_program([(f"s{n}", "rwx", RETURN) for n in range(90)])
    program, _ = read_program(data)
    (found,) = find_tricks(program)
    assert (
        found.evidence
        == "the program can write new code into s0, s1, s2, s3 and 86 more and run it"
    )
