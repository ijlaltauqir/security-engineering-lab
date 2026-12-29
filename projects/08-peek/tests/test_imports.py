import hashlib
import struct

import pefile
import pytest
from samples import RETURN, pe, windows_program

from peek.imports import Import, _is_whole
from peek.pe import read_program

CODE = (".text", "r-x", RETURN)


def read(data):
    """Read a program that is not damaged."""
    program, problems = read_program(data)
    assert problems == []
    return program


@pytest.mark.parametrize("bits", [32, 64])
def test_the_imphash(bits):
    # The definition: "library.function" in small letters, without .dll, .ocx and .sys, in the
    # order of the file. Functions with only a number are "ord7", but these three libraries are
    # so common that pefile knows the names behind the numbers.
    program = read(
        windows_program(
            [CODE],
            imports={
                "KERNEL32.dll": ["VirtualAlloc", "CreateThread"],
                "WS2_32.dll": [4],
                "Other.Drv": [7],
            },
            bits=bits,
        )
    )
    text = b"kernel32.virtualalloc,kernel32.createthread,ws2_32.connect,other.drv.ord7"
    assert program.imphash == hashlib.md5(text).hexdigest()  # noqa: S324
    assert program.imports == [
        Import("KERNEL32.dll", ["VirtualAlloc", "CreateThread"], delayed=False),
        Import("WS2_32.dll", ["connect"], delayed=False),
        Import("Other.Drv", ["ord7"], delayed=False),
    ]


def test_the_order_of_the_imports_changes_the_imphash():
    # So an attacker can change it too. The same imphash is a sign, another one says nothing.
    one = read(windows_program([CODE], imports={"a.dll": ["x", "y"]}))
    two = read(windows_program([CODE], imports={"a.dll": ["y", "x"]}))
    assert one.imphash != two.imphash


def test_a_program_without_imports():
    program = read(pe())
    # Not the hash of an empty text. All programs without imports would look like relatives.
    assert (program.imports, program.imphash) == ([], "")


def test_a_delayed_import_is_not_hidden():
    # Most tools show only the normal list, and the imphash does not change.
    normal = {"KERNEL32.dll": ["ExitProcess"]}
    program = read(windows_program([CODE], imports=normal, delayed={"WS2_32.dll": ["connect"]}))
    assert program.imports == [
        Import("KERNEL32.dll", ["ExitProcess"], delayed=False),
        Import("WS2_32.dll", ["connect"], delayed=True),
    ]
    assert program.imphash == read(windows_program([CODE], imports=normal)).imphash


def test_more_functions_than_pefile_normally_reads():
    # With the normal limit of pefile, only 8,192 of them would be there, and no error.
    names = [f"f{number}" for number in range(10_000)]
    program = read(windows_program([CODE], imports={"a.dll": names}))
    assert program.imports[0].functions == names
    text = ",".join(f"a.{name}" for name in names).encode()
    assert program.imphash == hashlib.md5(text).hexdigest()  # noqa: S324


def test_too_many_functions_are_a_problem():
    names = [f"f{number}" for number in range(101_000)]
    _, problems = read_program(windows_program([CODE], imports={"a.dll": names}))
    assert len(problems) == 1
    assert problems[0].startswith("the list of imports is not complete: Excessive number")


def test_a_damaged_import_table_is_a_problem():
    _, problems = read_program(pe(tables={1: (0x9000_0000, 40)}))
    assert problems == [
        "the list of imports is not complete: Error parsing the import directory at RVA: 0x90000000"
    ]


def test_few_imports_are_not_a_problem():
    # pefile writes a warning about this. But it is only an opinion, and everything was read.
    names = {"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress"]}
    assert len(read(windows_program([CODE], imports=names)).imports[0].functions) == 2


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("table", ["imports", "delayed"])
@pytest.mark.parametrize("count", [1, 17])  # another length than the first list, and the same
def test_a_second_list_with_harmless_functions(table, bits, count):
    """Windows uses the first list of a library. pefile takes the second if the first is strange."""
    harmless = [f"harmless{number}" for number in range(count)]
    libraries = {"KERNEL32.dll": ["VirtualAlloc"] * 17, "b.dll": harmless}
    data = bytearray(windows_program([CODE], bits=bits, **{table: libraries}))
    start = 1024  # of the table in the file: the headers and the code have 512 bytes each
    row, first, second = (20, 0, 16) if table == "imports" else (32, 16, 12)
    size = bits // 8

    # 17 times the same address is allowed, but it looks strange to pefile.
    functions = start + 3 * row
    address = data[functions : functions + size]
    data[functions : functions + 17 * size] = address * 17
    # The second list of KERNEL32 is now the list of b.dll.
    data[start + second : start + second + 4] = data[start + row + first : start + row + first + 4]

    program, problems = read_program(bytes(data))
    assert program.imports[0].functions == harmless  # this is what pefile says
    assert problems == [
        "the list of imports is not complete: pefile left out functions of KERNEL32.dll"
    ]


@pytest.mark.parametrize("table", ["imports", "delayed"])
@pytest.mark.parametrize("functions", [["a", "b\xe9", "c"], ["b\xe9", "a"], ["a", "b\xe9"]])
def test_a_function_that_pefile_leaves_out(functions, table):
    _, problems = read_program(windows_program([CODE], **{table: {"evil.dll": functions}}))
    assert problems == [
        "the list of imports is not complete: pefile left out functions of evil.dll"
    ]


@pytest.mark.parametrize("table", ["imports", "delayed"])
@pytest.mark.parametrize("names", [["evil.dll"], ["a.dll", "evil.dll"], ["evil.dll", "a.dll"]])
def test_a_library_that_pefile_leaves_out(names, table):
    libraries = {name: ["b\xe9" if name == "evil.dll" else "b"] for name in names}
    _, problems = read_program(windows_program([CODE], **{table: libraries}))
    assert problems == ["the list of imports is not complete: pefile left out a library"]


def test_a_library_with_a_strange_name():
    program = read(windows_program([CODE], imports={"b\xe9.dll": ["a"]}))
    assert program.imports == [Import("*invalid*", ["a"], delayed=False)]


def test_a_program_with_only_the_second_list():
    # Old compilers from Borland write it like this, and then Windows uses it.
    data = bytearray(windows_program([CODE], imports={"a.dll": ["x", "y"]}))
    struct.pack_into("<I", data, 1024, 0)
    assert read(bytes(data)).imports == [Import("a.dll", ["x", "y"], delayed=False)]


def test_a_list_that_ends_outside_of_the_file_is_not_whole():
    program = pefile.PE(data=pe(), fast_load=True)
    assert _is_whole(program, 0x9000_0000, 20, []) is False
