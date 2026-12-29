import struct

import pytest
from linux_samples import PAGE, QUIT, Form, changed, elf, linux_program, row_of

from peek.elf import read_elf
from peek.elffile import DYNAMIC, LOAD, ElfFile
from peek.symbols import NameReader, read_entries, read_symbols

FORMS = [(64, "<", 62), (64, ">", 21), (32, "<", 3), (32, ">", 8), (64, "<", 8)]


def read(data):
    """Read a program that is not damaged."""
    program, problems = read_elf(data)
    assert problems == []
    return program


def entry_at(data, number):
    """Return where the value of an entry for the loader is in the file."""
    place = struct.unpack_from("<Q", data, row_of(data, DYNAMIC) + 8)[0]
    while struct.unpack_from("<Q", data, place)[0] != number:
        place += 16
    return place + 8


@pytest.mark.parametrize(("bits", "order", "machine"), FORMS)
@pytest.mark.parametrize("hash_table", ["gnu", "old"])
@pytest.mark.parametrize("relocations", ["normal", "plt"])
def test_libraries_and_functions(bits, order, machine, hash_table, relocations):
    program = read(
        elf(
            bits=bits,
            order=order,
            machine=machine,
            libraries=["libc.so.6", "libm.so.6"],
            imports=["puts", "exit", "sin"],
            exports=["helper", "other"],
            hash_table=hash_table,
            relocations=relocations,
        )
    )
    assert program.libraries == ["libc.so.6", "libm.so.6"]
    assert program.imports == ["puts", "exit", "sin"]
    assert program.exports == ["helper", "other"]
    assert program.sections == "normal"


def test_a_program_that_needs_nothing():
    program = read(elf(libraries=["libc.so.6"]))
    assert (program.imports, program.exports) == ([], [])


@pytest.mark.parametrize("relocations", ["normal", "plt"])
@pytest.mark.parametrize("hash_table", ["gnu", "old", ""])
def test_a_hash_table_that_is_too_short_hides_nothing(hash_table, relocations):
    # Linux does not need this table for the functions of others, so an attacker can change it.
    data = elf(imports=["socket", "connect"], hash_table=hash_table, relocations=relocations)
    if hash_table:
        number, place = {"gnu": (0x6FFFFEF5, 4), "old": (4, 4)}[hash_table]
        table = struct.unpack_from("<Q", data, entry_at(data, number))[0]
        data = changed(data, table + place, "I", 1)
    assert read(data).imports == ["socket", "connect"]


@pytest.mark.parametrize("relocations", ["normal", "plt"])
def test_the_relocations_of_a_32_bit_program(relocations):
    # They have other sizes, and the number of the symbol is in another place.
    names = [f"function_{number}" for number in range(300)]
    data = elf(bits=32, machine=3, imports=names, hash_table="", relocations=relocations)
    assert read(data).imports == names


def test_only_mips_says_how_many_symbols_there_are():
    data = {"imports": ["puts", "exit"], "hash_table": "", "relocations": ""}
    assert read(elf(machine=8, **data)).imports == ["puts", "exit"]
    assert read(elf(machine=62, **data)).imports == []  # so nothing uses them


def test_the_newer_hash_table_wins():
    data = elf(imports=["puts"], hash_table="gnu", entries=[(4, 0)])  # the old one is the header
    assert read(data).imports == ["puts"]


@pytest.mark.parametrize(
    ("number", "loaded"),
    [
        (0x6FFFFEFC, True),  # AUDIT
        (0x6FFFFEFB, True),  # DEPAUDIT
        (0x7FFFFFFD, True),  # AUXILIARY
        (0x7FFFFFFF, True),  # FILTER
        (14, False),  # its own name
    ],
)
def test_other_entries_also_load_a_library(number, loaded):
    program = read(elf(named_entries=[(number, "./evil.so")]))
    assert program.libraries == ["libc.so.6"] + ["./evil.so"] * loaded


def test_the_folders_for_libraries():
    program = read(elf(named_entries=[(15, "/old"), (29, "$ORIGIN/lib:/tmp")]))
    assert program.search_paths == ["/old", "$ORIGIN/lib:/tmp"]
    assert read(elf()).search_paths == []


def test_a_false_place_in_the_file_changes_nothing():
    # Linux uses only the address of this table. readelf and pyelftools show no libraries here.
    data = elf(imports=["execve"])
    row = row_of(data, DYNAMIC)
    data = changed(data, row + 8, "Q", 0)
    data = changed(data, row + 32, "QQ", 16, 16)  # and the size is too small
    program = read(data)
    assert (program.libraries, program.imports) == (["libc.so.6"], ["execve"])


def test_the_loader_takes_the_last_table():
    data = elf(more_segments=[(2, 6, PAGE, PAGE, 16, 16)], code=bytes(16))
    assert read(data).libraries == []


def test_the_last_entry_wins():
    # The builder puts the right entries behind these.
    assert read(elf(imports=["puts"], entries=[(5, 1), (6, 1)])).imports == ["puts"]


def test_a_table_for_the_loader_without_an_end():
    data = linux_program([("rw-", struct.pack("<QQ", 21, 0) * 5)])
    data = changed(data, row_of(data, DYNAMIC) + 16, "Q", PAGE)
    _, problems = read_elf(data)
    assert problems == ["the list of entries for the loader is not complete"]


def test_a_table_for_the_loader_that_is_nowhere():
    data = changed(elf(), row_of(elf(), DYNAMIC) + 16, "Q", 2**60)
    program, problems = read_elf(data)
    assert problems == ["the list of entries for the loader is not complete"]
    assert program.libraries == []


@pytest.mark.parametrize(("count", "expected"), [(9_999, []), (10_000, ["not complete"])])
def test_too_many_entries_for_the_loader(count, expected):
    table = struct.pack("<QQ", 21, 0) * count + bytes(16)
    data = linux_program([("rw-", table)])
    file = ElfFile(changed(data, row_of(data, DYNAMIC) + 16, "Q", PAGE))
    assert len(read_entries(file)) == count
    assert [text[-12:] for text in file.problems] == expected


def test_a_name_that_goes_on_in_the_next_segment():
    # The names begin at the end of the tables. The rest is somewhere else in the file.
    long = "lib" + "x" * 6000 + ".so"
    data = elf(libraries=[long, "libc.so.6"])
    row = row_of(data, LOAD)
    size = struct.unpack_from("<Q", data, row + 32)[0]
    moved = data[PAGE:size]
    data = data[:PAGE] + bytes(size - PAGE) + data[size:]
    data += bytes(-len(data) % PAGE)
    data = changed(data + moved, row + 32, "QQ", PAGE, PAGE)
    other = row_of(data, 0x6474E551)  # this one is not important here
    data = changed(
        data, other, "IIQQQQQ", 1, 6, len(data) - len(moved), PAGE, PAGE, len(moved), len(moved)
    )
    assert read(data).libraries == [long, "libc.so.6"]


def reader(table):
    file = ElfFile(elf())
    return file, NameReader(file, table)


def test_reading_names():
    file, names = reader(b"\0one\0two\xff\x1b\0end")
    assert names.read_all([1, 5, 1, 2, 0]) == ["one", "two\\xff\x1b", "ne"]
    assert file.problems == []


@pytest.mark.parametrize("start", [11, 14, 15, 2**32 - 1])
def test_a_name_without_an_end(start):
    file, names = reader(b"\0one\0two\xff\x1b\0end")
    assert names.read_all([start, 1]) == ["one"]
    assert file.problems == ["some names cannot be read"]


def test_a_million_names_that_are_all_the_same_long_one():
    file, names = reader(b"x" * 3000 + b"\0")
    assert len(file.data) < 5000
    # Together they can only be as long as the file.
    assert [len(name) for name in names.read_all([0, 1, 2, 3])] == [3000, 2999]
    assert file.problems == ["some names cannot be read"]


def test_which_symbols_other_programs_can_use():
    file, names = reader(b"\0".join([b"", b"a", b"b", b"c", b"d", b"e", b"f", b"g", b""]))
    form = Form(64, "<")
    table = b"".join(
        [
            form.symbol(1, 1, info=0x02),  # only for this file
            form.symbol(3, 1, info=0x12),  # a normal function
            form.symbol(5, 1, info=0x22),  # another one can replace it
            form.symbol(7, 1, info=0xA1),  # there is only one of it
            form.symbol(9, 0xFFF1, info=0x11),  # the name of a version, like GLIBC_2.34
            form.symbol(11, 0xFFF1, info=0x12),  # a function with a fixed address
            form.symbol(0, 1, info=0x12),  # no name
            form.symbol(13, 0, info=0x02),
        ]
    )
    assert read_symbols(file, table, 8, names) == (["g"], ["b", "c", "d", "f"])


def test_the_symbols_are_missing():
    data = elf(imports=["puts", "exit"])
    for value in (2**60, PAGE):  # nowhere, and then too near at the end of a segment
        _, problems = read_elf(changed(data, entry_at(data, 6), "Q", value))
        assert "the list of symbols is not complete" in problems


def test_there_is_no_table_of_symbols():
    # The program needs functions, but it does not say which ones. This must not look harmless.
    data = elf(imports=["puts"])
    _, problems = read_elf(changed(data, entry_at(data, 6) - 8, "Q", 0x6FFF_0000))
    assert problems == ["the list of symbols is not complete"]


def test_there_is_no_table_of_names():
    data = elf(imports=["puts"])
    _, problems = read_elf(changed(data, entry_at(data, 5) - 8, "Q", 0x6FFF_0000))
    assert problems == ["some names cannot be read"]


@pytest.mark.parametrize("size", [48, 24 * 10**9, 2**64 - 1])
def test_more_relocations_than_the_file_has(size):
    data = elf(imports=["puts"])
    start, place = entry_at(data, 7), entry_at(data, 8)
    end = struct.unpack_from("<Q", data, row_of(data, LOAD) + 32)[0]
    data = changed(data, start, "Q", end - 24)
    _, problems = read_elf(changed(data, place, "Q", size))
    assert "the list of relocations is not complete" in problems


def gnu_hash(*numbers):
    """A program with only this hash table, without relocations."""
    table = struct.pack(f"<{len(numbers)}I", *numbers)
    return linux_program(
        [("r--", table)], libraries=["a", "b"], hash_table="", entries=[(0x6FFFFEF5, PAGE)]
    )


@pytest.mark.parametrize(
    ("numbers", "complete"),
    [
        ((1, 1, 1, 0, 0, 0, 0), True),  # one chain, and it is empty
        ((0, 1, 1, 0, 0, 0), True),  # no chain
        ((0, 1, 0, 0), True),  # and no filter
        ((1, 1, 0, 0, 1, 1), True),  # one symbol, and its hash is the last one
        ((1, 1, 0, 0, 1, 2), False),  # there is no end
        ((1, 1, 0, 0, 5000, 1), False),  # the chain is somewhere else
        ((2, 1, 0, 0, 0), False),  # one of the two chains is missing
        ((2**32 - 1, 1, 0, 0, 0), False),
        ((1, 1, 2**32 - 1, 0, 0), False),  # the filter has 32 GB
        ((1, 1, 0), False),
        ((), False),
    ],
)
def test_a_damaged_hash_table(numbers, complete):
    _, problems = read_elf(gnu_hash(*numbers))
    assert ("the list of hashes is not complete" in problems) is not complete


def test_the_old_hash_table_is_missing():
    _, problems = read_elf(elf(hash_table="", entries=[(4, 2**60)]))
    assert problems == ["the list of hashes is not complete"]


@pytest.mark.parametrize("order", [">", "<"])
def test_the_old_hash_table_of_ibm_z_has_larger_numbers(order):
    # Here, the first two numbers have 8 bytes. On other machines it would be 5 symbols.
    table = struct.pack(order + "QQ", 5, 3)
    data = linux_program(
        [("r--", table), ("r-x", QUIT)],
        machine=22,
        order=order,
        imports=["a", "b"],
        relocations="",
        hash_table="",
        entries=[(4, PAGE)],
    )
    assert read(data).imports == ["a", "b"]
