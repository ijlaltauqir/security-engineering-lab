import platform
import struct
import subprocess
from pathlib import Path

import pytest
from linux_samples import (
    LOADER,
    PAGE,
    QUIT,
    changed,
    elf,
    kernel_module,
    linux_program,
    row_of,
    static_elf,
)
from samples import dice

from peek.elf import DEBUG_FILE, Hardening, LoadedSegment, read_elf
from peek.elffile import DYNAMIC, INTERPRETER

STACK, RELRO = 0x6474_E551, 0x6474_E552
LIBRARY = {"entries": (), "loader": "", "entry": 0}
HARMLESS = (["libc.so.6"], ["puts"])


def read(data):
    """Read a program that is not damaged."""
    program, problems = read_elf(data)
    assert problems == []
    return program


def test_a_whole_program():
    data = linux_program([("r-x", QUIT * 500), ("rw-", b"abc", 9000)], symbols=7)
    program = read(data)
    assert (program.machine, program.role) == ("64-bit x86", "program")
    assert (program.loader, program.libraries) == (LOADER, ["libc.so.6"])
    assert (program.entry_point, program.entry_rights) == (PAGE, "r-x")
    assert (program.sections, program.symbols, program.honest_header) == ("normal", 7, True)
    assert program.hardening == Hardening(pie=True, nx=True, relro="full", canary=False)
    assert program.segments[1:] == [
        LoadedSegment(PAGE, "r-x", 4500, 4500, entropy=2.6416, high=0),
        LoadedSegment(3 * PAGE, "rw-", 3, 9000, entropy=1.585, high=0),
    ]


@pytest.mark.parametrize(
    ("options", "machine"),
    [
        ({"machine": 62, "bits": 32}, "32-bit x86"),
        ({"machine": 183}, "64-bit ARM"),
        ({"machine": 8, "bits": 32, "order": ">"}, "32-bit MIPS, big-endian"),
        ({"machine": 8, "bits": 32}, "32-bit MIPS"),
        ({"machine": 22, "order": ">"}, "64-bit IBM Z, big-endian"),
        ({"machine": 258}, "64-bit machine 258"),
    ],
)
def test_the_machine(options, machine):
    assert read(static_elf(**options)).machine == machine


@pytest.mark.parametrize(
    ("data", "role"),
    [
        (elf(), "program"),
        (elf(kind=2, entries=()), "program"),
        (elf(entries=[(21, 0)]), "program"),  # older ones have only the entry for debuggers
        (elf(entries=[(0x6FFFFFFB, 0x0800_0000)]), "program"),
        (elf(entries=[(0x6FFFFFFB, 1)]), "library that is also a program"),
        (elf(entries=()), "library that is also a program"),
        (elf(**LIBRARY), "library"),
        (static_elf(), "program with all libraries inside"),
        (elf(loader="", libraries=()), "library"),  # nothing in the file says that it is a program
        (elf(loader="", exports=["a"]), "program with all libraries inside"),
        (kernel_module(), "object file or kernel module"),
        (static_elf(kind=4), "memory of a crashed program"),
    ],
)
def test_the_role(data, role):
    assert read(data).role == role


def test_only_the_first_name_of_a_loader_counts():
    # So does Linux.
    place = elf().index(LOADER.encode())
    more = [(INTERPRETER, 4, place + 5, 0, 4, 4)]
    assert read(elf(more_segments=more)).loader == LOADER


def test_the_name_of_the_loader_comes_from_its_place_in_the_file():
    data = elf()
    assert read(changed(data, row_of(data, INTERPRETER) + 16, "Q", 2**50)).loader == LOADER


@pytest.mark.parametrize("size", [0, 5, 2**40])
def test_the_name_of_the_loader_has_no_end(size):
    data = elf()
    _, problems = read_elf(changed(data, row_of(data, INTERPRETER) + 32, "Q", size))
    assert problems == ["the name of the loader cannot be read"]


def test_a_hostile_name_of_a_loader():
    assert read(elf(loader="lib/\x1b\n\xff")).loader == "lib/\x1b\n\\xff"  # the report cleans it


@pytest.mark.parametrize("rights", ["---", "r--", "-w-", "--x", "rwx"])
def test_the_rights(rights):
    program = read(linux_program([(rights, QUIT)]))
    assert program.segments[1].rights == program.entry_rights == rights


@pytest.mark.parametrize(
    ("content", "high"),
    [
        (b"", 0),
        (bytes(64 * 1024), 0),
        (dice(64 * 1024), 1),
        (bytes(48 * 1024) + dice(16 * 1024), 0.25),
        (dice(256), 0),  # too small to say something
    ],
)
def test_how_much_of_a_segment_looks_random(content, high):
    assert read(linux_program([("r-x", content)])).segments[1].high == high


def test_the_stack():
    data = elf()
    assert read(data).hardening.nx is True
    assert read(elf(stack="rwx")).hardening.nx is False
    assert read(elf(stack="r-x")).hardening.nx is False
    # Linux takes the last one.
    assert read(elf(more_segments=[(STACK, 7, 0, 0, 0, 0)])).hardening.nx is False


@pytest.mark.parametrize(
    ("bits", "machine", "expected"), [(64, 62, True), (32, 3, None), (64, 183, None)]
)
def test_without_a_word_about_the_stack_it_depends_on_the_machine(bits, machine, expected):
    assert read(elf(bits=bits, machine=machine, stack="")).hardening.nx is expected


@pytest.mark.parametrize(
    ("entries", "relro", "expected"),
    [
        ([(24, 0)], True, "full"),
        ([(30, 8)], True, "full"),
        ([(30, 7)], True, "partial"),
        ([(0x6FFFFFFB, 1)], True, "full"),
        ([(0x6FFFFFFB, 0x0800_0000)], True, "partial"),
        ([], True, "partial"),
        ([(24, 0)], False, "none"),
    ],
)
def test_the_addresses_of_functions(entries, relro, expected):
    assert read(elf(entries=entries, relro=relro)).hardening.relro == expected


def test_the_canary():
    assert read(elf(imports=["puts", "__stack_chk_fail"])).hardening.canary is True
    assert read(elf(exports=["__stack_chk_fail"])).hardening.canary is True
    assert read(elf(imports=["puts"])).hardening.canary is False
    # The canaries of the libraries are also in there. So nobody can say it.
    assert read(static_elf()).hardening.canary is None


def test_a_random_address():
    assert read(elf()).hardening.pie is True
    assert read(elf(kind=2)).hardening.pie is False


def test_a_kernel_module():
    program = read(kernel_module(["printk", "commit_creds"], ["init_module"]))
    assert (program.imports, program.exports) == (["printk", "commit_creds"], ["init_module"])
    assert (program.symbols, program.hardening, program.sections) == (4, None, "normal")
    assert read(kernel_module(["printk"], bits=32)).imports == ["printk"]


@pytest.mark.parametrize("link", [3, 99])
def test_a_kernel_module_without_names(link):
    _, problems = read_elf(kernel_module(["printk"], link=link))
    assert problems == ["some names cannot be read"]


def test_a_damaged_kernel_module():
    data = kernel_module(["printk"])
    _, problems = read_elf(changed(data, 60, "H", 500))
    assert problems == ["the list of sections is not complete"]
    symbols = struct.unpack_from("<Q", data, 40)[0] + 2 * 64
    _, problems = read_elf(changed(data, symbols + 32, "Q", 24 * 1000))
    assert "the list of symbols is not complete" in problems


def test_a_file_with_names_for_a_debugger():
    # Linux keeps them outside of the programs. All parts are there, but they are empty.
    data = linux_program([("r-x", b"", 5000), ("rw-", b"", 500)], entry=0)
    data = changed(data, row_of(data, DYNAMIC) + 16, "Q", 2 * PAGE)  # this is empty too
    program = read(data)
    assert program.role == DEBUG_FILE
    assert (program.libraries, program.loader, program.hardening) == ([], "", None)
    assert read(changed(data, 24, "Q", PAGE)).role == DEBUG_FILE


@pytest.mark.parametrize(
    ("segments", "entry"),
    [
        ([("r-x", b"", 5000), ("r-x", QUIT)], 0),  # there is code
        ([("r-x", b"", 5000), ("rw-", QUIT)], 3 * PAGE),  # it starts in another segment
        ([("rw-", b"", 5000)], 0),  # there is no place for code
    ],
)
def test_a_program_cannot_pretend_to_be_such_a_file(segments, entry):
    assert read(linux_program(segments, entry=entry)).role == "program"


def false_sections(kind, offset=0, link=None, size=None):
    """Change the section of this kind."""
    data = elf(imports=["puts", "exit"])
    rows = struct.unpack_from("<Q", data, 40)[0]
    row = next(r for r in range(rows, len(data), 64) if data[r + 4] == kind)
    if offset:
        data = changed(data, row + 24, "Q", offset)
    if size:
        data = changed(data, row + 32, "Q", size)
    return data if link is None else changed(data, row + 40, "I", link)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (elf(imports=["puts"]), "normal"),
        (static_elf(), "normal"),
        (elf(imports=["execve"], shown=HARMLESS), "false"),
        (elf(libraries=["evil.so"], shown=(["libc.so.6"], [])), "false"),
        (elf(sections=False), "missing"),
        (false_sections(11, offset=PAGE), "false"),
        (false_sections(11, size=48), "false"),  # the last function is not in it
        (false_sections(11, link=5), "false"),  # there are only 5 sections
        (false_sections(11, link=99), "false"),
        (false_sections(11, link=3), "false"),
        (false_sections(6, offset=PAGE), "false"),
        (changed(elf(), 60, "H", 1), "false"),  # there are sections, but they show nothing
    ],
)
def test_the_sections_are_compared_with_what_linux_uses(data, expected):
    assert read(data).sections == expected


def test_a_section_with_false_names():
    data = elf(imports=["puts", "exit"])
    names = data.index(b"\0libc.so.6\0puts\0")
    moved = len(data)
    data += data[names : names + 24].replace(b"puts", b"gets")
    rows = struct.unpack_from("<Q", data, 40)[0]
    data = changed(data, rows + 64 + 24, "Q", moved)
    program = read(data)
    assert (program.imports, program.sections) == (["puts", "exit"], "false")


@pytest.mark.parametrize("length", [4, 30, 51, 63])
def test_a_file_that_is_too_short(length):
    program, problems = read_elf(elf()[:length])
    assert program is None
    assert problems[0].startswith("this Linux program is damaged: its header is")


@pytest.mark.parametrize("seed", range(200))
def test_random_damage_does_not_crash(seed):
    good = elf(
        imports=["puts", "exit"],
        exports=["helper"],
        hash_table=("gnu", "old")[seed % 2],
        bits=(64, 32)[seed // 2 % 2],
        machine=(62, 3)[seed // 2 % 2],
        symbols=5,
    )
    damaged = bytearray(good)
    places, values = dice(3200)[seed * 16 :][:16], dice(8000)[3200 + seed * 8 :][:8]
    for number, value in enumerate(values):
        place = int.from_bytes(places[2 * number : 2 * number + 2]) % 1500
        damaged[place if place < 1000 else len(good) - 1500 + place] = value
    damaged[:4] = b"\x7fELF"
    read_elf(bytes(damaged))
    read_elf(bytes(damaged[: len(good) * seed // 200]))


@pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "x86_64" or not Path(LOADER).exists(),
    reason="the harmless programs are for Linux on 64-bit x86",
)
@pytest.mark.parametrize(
    "data",
    [
        pytest.param(elf(imports=["puts"], exports=["helper"]), id="normal"),
        pytest.param(elf(imports=["puts"], relocations="plt", hash_table="old"), id="old"),
        pytest.param(static_elf(), id="static"),
        pytest.param(elf(kind=2, imports=["puts"]), id="fixed address"),
        pytest.param(elf(imports=["execve"], shown=HARMLESS), id="false sections"),
        pytest.param(elf(sections=False), id="no sections"),
        pytest.param(changed(elf(), 40, "Q", 2**60), id="damaged sections"),
        pytest.param(changed(elf(), 4, "BB", 1, 2), id="false header"),
        pytest.param(changed(elf(), row_of(elf(), DYNAMIC) + 8, "Q", 0), id="false place"),
        pytest.param(elf(stack=""), id="nothing about the stack"),
    ],
)
def test_linux_really_starts_these_programs(data, tmp_path):
    # So these lies are no theory. The only thing that the programs do is to end with 0.
    path = tmp_path / "program"
    path.write_bytes(data)
    path.chmod(0o700)
    assert subprocess.run([path], timeout=20, check=False).returncode == 0  # noqa: S603
