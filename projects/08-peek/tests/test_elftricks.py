from dataclasses import replace

import pytest
from linux_samples import PAGE, QUIT, changed, elf, kernel_module, linux_program, static_elf
from samples import dice

from peek.elf import DEBUG_FILE, read_elf
from peek.elftricks import find_elf_tricks

RANDOM = dice(32 * 1024)


def tricks(data):
    program, _ = read_elf(data)
    return [(found.rule, found.technique) for found in find_elf_tricks(program)]


def evidence(data):
    program, _ = read_elf(data)
    return [found.evidence for found in find_elf_tricks(program)]


def test_normal_files_have_no_finding():
    segments = [
        ("r-x", QUIT * 5000),
        ("r--", RANDOM),  # a compressed picture
        ("rw-", b"data", 100_000),
        ("rw-", b"", 100_000),  # empty is normal here
    ]
    for data in (
        linux_program(segments, imports=["puts"], exports=["helper"], symbols=9),
        elf(entries=(), loader="", entry=0),  # a library without a start
        static_elf(),
        kernel_module(["printk"], ["init_module"]),
    ):
        assert tricks(data) == []


@pytest.mark.parametrize(
    ("segment", "expected"),
    [
        (("rwx", QUIT), [("writable_code", "T1027.002")]),
        (("-wx", QUIT), [("writable_code", "T1027.002")]),
        (("r-x", b"", 9000), [("packed", "T1027.002")]),
        (("rw-", b"", 9000), []),
        (("r-x", RANDOM), [("packed", "T1027.002")]),
        (("r-x", bytes(3 * len(RANDOM)) + RANDOM), [("packed", "T1027.002")]),  # 25%
        (("r-x", bytes(4 * len(RANDOM)) + RANDOM), []),  # honest programs have up to 16%
        (("r-x", bytes(9000)), []),
        (("rwx", b"", 9000), [("writable_code", "T1027.002"), ("packed", "T1027.002")]),
    ],
)
def test_hidden_code(segment, expected):
    # It starts in the second segment, and the first one is the interesting one.
    data = linux_program([segment, ("r-x", QUIT)])
    start = read_elf(data)[0].segments[-1].address
    assert tricks(changed(data, 24, "Q", start)) == expected


def test_an_empty_segment_without_memory_is_nothing():
    data = linux_program([("r-x", b"", 0), ("r-x", QUIT)], entry=2 * PAGE)
    assert tricks(data) == []


def test_the_evidence_for_hidden_code():
    segments = [("rwx", b"", 9000), ("rwx", RANDOM), ("r-x", QUIT)]
    assert evidence(linux_program(segments, entry=0x4000)) == [
        "the program can write new code into the segment at 0x1000, 0x4000 and run it",
        "the segment at 0x1000 is for code, but it is empty in the file",
        "100% of the code at 0x4000 is compressed or encrypted",
    ]


@pytest.mark.parametrize(
    ("options", "found"),
    [
        ({"entry": PAGE}, False),
        ({"entry": 2 * PAGE}, True),  # in the data
        ({"entry": 9 * PAGE}, True),  # nowhere
        ({"entry": 0}, True),  # a program must have a start
        ({"entry": 0, "entries": (), "loader": ""}, False),  # and a library does not
        ({"entry": 2 * PAGE, "entries": (), "loader": ""}, True),
        ({"entry": 0, "entries": ()}, True),  # a library that is also a program
    ],
)
def test_a_strange_start(options, found):
    data = linux_program([("r-x", QUIT), ("rw-", QUIT)], **options)
    assert tricks(data) == ([("strange_start", "T1027")] if found else [])


def test_the_evidence_for_a_strange_start():
    data = linux_program([("r-x", QUIT), ("rw-", QUIT)], entry=0x2000)
    assert evidence(data) == ["it starts at 0x2000, and this is not a place for code"]


@pytest.mark.parametrize(
    ("data", "rule", "technique", "words"),
    [
        (changed(elf(), 4, "B", 1), "false_header", "T1027", "For Linux, this is 64-bit x86"),
        (elf(sections=False), "no_sections", "T1027.008", "is missing or damaged"),
        (changed(elf(), 40, "Q", 2**60), "no_sections", "T1027.008", "is missing or damaged"),
        (
            elf(imports=["execve"], shown=(["libc.so.6"], ["puts"])),
            "false_sections",
            "T1027",
            "show other libraries or functions",
        ),
    ],
)
def test_lies_for_other_tools(data, rule, technique, words):
    assert tricks(data) == [(rule, technique)]
    assert words in evidence(data)[0]


def test_an_empty_file_with_names_for_a_debugger_is_normal():
    program, _ = read_elf(linux_program([("rwx", b"", 9000)]))
    assert program.role == DEBUG_FILE
    assert find_elf_tricks(program) == []
    assert find_elf_tricks(replace(program, role="program"))
