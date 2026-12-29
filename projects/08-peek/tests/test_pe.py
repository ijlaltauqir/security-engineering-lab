import struct

import pytest
from samples import RETURN, dice, pe, signed, windows_program, zip_of

from peek.imports import Import
from peek.pe import Overlay, read_program

CODE = (".text", "r-x", RETURN)


def read(data):
    """Read a program that is not damaged."""
    program, problems = read_program(data)
    assert problems == []
    return program


def test_a_whole_program():
    program = read(
        windows_program(
            [CODE, (".data", "rw-", b"abc", 5000)],
            imports={"KERNEL32.dll": ["CreateFileW"]},
        )
    )
    assert (program.machine, program.role, program.dotnet) == (
        "64-bit x86",
        "program for the terminal",
        False,
    )
    assert (program.timestamp, program.reproducible) == (1_700_000_000, False)
    assert (program.entry_point, program.entry_section, program.entry_rights) == (
        0x1000,
        ".text",
        "r-x",
    )
    assert [(s.name, s.rights, s.size, s.memory) for s in program.sections] == [
        (".text", "r-x", 512, 1),
        (".data", "rw-", 512, 5000),
        (".idata", "rw-", 512, 83),
    ]
    assert program.imports == [Import("KERNEL32.dll", ["CreateFileW"], delayed=False)]
    assert (program.overlay, program.signature) == (None, None)


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, ("64-bit x86", "program for the terminal")),
        ({"bits": 32}, ("32-bit x86", "program for the terminal")),
        ({"machine": 0xAA64}, ("64-bit ARM", "program for the terminal")),
        ({"bits": 32, "machine": 0x01C4}, ("32-bit ARM", "program for the terminal")),
        ({"machine": 0x5064}, ("machine 0x5064", "program for the terminal")),
        ({"subsystem": 1}, ("64-bit x86", "driver or system program")),
        ({"subsystem": 2}, ("64-bit x86", "program with windows")),
        ({"subsystem": 10}, ("64-bit x86", "program that starts before Windows (EFI)")),
        ({"subsystem": 99}, ("64-bit x86", "program")),
        ({"subsystem": 2, "library": True}, ("64-bit x86", "library")),
    ],
)
def test_the_kind_of_program(options, expected):
    program = read(pe(**options))
    assert (program.machine, program.role) == expected


def test_a_dotnet_program():
    assert read(pe(tables={14: (0x1000, 72)})).dotnet


def debug_entry(kind):
    return struct.pack("<IIHHIIII", 0, 0, 0, 0, kind, 0, 0, 0)


@pytest.mark.parametrize(
    ("entries", "expected"),
    [([], False), ([2], False), ([16], True), ([2, 13, 16], True), ([2, 13, 14], False)],
)
def test_a_reproducible_program_has_no_time(entries, expected):
    content = b"".join(debug_entry(kind) for kind in entries)
    sections = [CODE, (".rdata", "r--", content)]
    tables = {6: (0x2000, len(content))}
    assert read(windows_program(sections, tables=tables)).reproducible is expected


@pytest.mark.parametrize("place", [(0x9000_0000, 28), (0x1000, 27), (0x1000, 0xFFFF_FFFF)])
def test_a_false_debug_table(place):
    assert read(pe(tables={6: place})).reproducible is False


@pytest.mark.parametrize("rights", ["---", "r--", "-w-", "--x", "rwx"])
def test_the_rights_of_a_section(rights):
    (section,) = read(windows_program([(".text", rights, RETURN)])).sections
    assert section.rights == rights


def test_the_entropy_of_a_section():
    program = read(windows_program([CODE, ("random", "rw-", dice(8192)), ("empty", "rw-", b"", 9)]))
    text, random, empty = program.sections
    assert text.entropy < 0.1
    assert random.entropy > 7.9
    assert (empty.size, empty.memory, empty.entropy, empty.highest) == (0, 9, 0, 0)


def test_zeros_do_not_hide_the_random_part_of_a_section():
    (section,) = read(pe(dice(4096) + bytes(60_000))).sections
    assert section.entropy < 1
    assert section.highest > 7.5


def test_a_strange_name_of_a_section():
    (section,) = read(windows_program([("\x1b[2J\xff\n", "r-x", RETURN)])).sections
    assert section.name == "\x1b[2J\\xff\n"  # the report makes the others safe


def test_the_overlay():
    program = pe()
    behind = zip_of("a.txt")
    assert read(program + behind).overlay == Overlay(
        offset=len(program), size=len(behind), kinds=["zip"], entropy=pytest.approx(2.86, abs=0.01)
    )


def test_the_signature_is_not_an_overlay():
    assert read(signed(pe())).overlay is None


def test_an_overlay_before_and_behind_the_signature():
    program = pe()
    overlay = read(signed(program + b"12345678") + b"abcd").overlay
    assert (overlay.offset, overlay.size) == (len(program), 12)


def test_a_false_table_cannot_hide_the_overlay():
    # Windows ignores table 15. The function of pefile believes it, and then finds no overlay.
    program = pe()
    behind = dice(5000)
    overlay = read(pe(tables={15: (len(program), len(behind))}) + behind).overlay
    assert overlay.size == len(behind)


def test_a_signature_in_the_middle_of_the_program_hides_nothing():
    program = pe(tables={4: (512, 100)}) + b"overlay"
    assert read(program).overlay.size == 7


def test_a_file_without_its_end():
    program, problems = read_program(pe(dice(5000))[:-100])
    assert problems == ["the end of the file is missing, for example of section .text"]
    assert program.sections[0].size == 5120  # what the header says


def test_fewer_sections_than_the_header_says():
    _, problems = read_program(pe(promised=9))
    assert problems == ["only 1 of 9 sections could be read"]


def test_sections_that_overlap_cannot_waste_our_time():
    # 2,000 sections, and each one is the whole file. Without a limit, this is work for hours.
    data = bytearray(windows_program([(f"s{n}", "r--", b"") for n in range(2000)]) + dice(500_000))
    headers = 64 + 24 + 240
    for number in range(2000):
        struct.pack_into("<II", data, headers + 40 * number + 16, 400_000, 80_896)
    program, problems = read_program(bytes(data))
    assert problems == ["the sections overlap, so not all of them were read"]
    assert len(program.sections) == 1


@pytest.mark.parametrize("length", [88, 100, 150, 156])
def test_a_program_without_the_most_important_header(length):
    program, problems = read_program(pe()[:length])
    assert program is None
    assert problems == [
        "this Windows program is damaged: No Optional Header found, invalid PE32 or PE32+ file."
    ]


@pytest.mark.parametrize("count", range(17))
def test_a_program_with_few_tables(count):
    # The number of tables is in the file. Small programs can have none.
    data = bytearray(pe(tables={14: (0x1000, 72)}))
    struct.pack_into("<I", data, 64 + 24 + 108, count)
    program = read(bytes(data))
    assert (program.imports, program.signature) == ([], None)
    assert program.dotnet is (count > 14)


@pytest.mark.parametrize("seed", range(200))
def test_random_damage_does_not_crash(seed):
    good = signed(
        windows_program(
            [CODE, (".data", "rw-", debug_entry(16))],
            imports={"KERNEL32.dll": ["a", "b", 3]},
            delayed={"b.dll": ["c"]},
            bits=(32, 64)[seed % 2],
            tables={6: (0x2000, 28)},
        )
        + b"overlay"
    )
    damaged = bytearray(good)
    places, values = dice(2000)[seed * 8 :][:8], dice(4000)[2000 + seed * 8 :][:8]
    for place, value in zip(places, values, strict=True):
        damaged[64 + place * 5 % 700] = value
    read_program(bytes(damaged))
    read_program(bytes(damaged[: len(good) * seed // 200]))
