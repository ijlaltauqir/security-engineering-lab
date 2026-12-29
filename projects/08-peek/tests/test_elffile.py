import struct

import pytest
from linux_samples import PAGE, QUIT, changed, elf, linux_program, row_of, static_elf

from peek.elffile import LOAD, ElfError, ElfFile, Section

FORMS = [(64, "<", 62), (64, ">", 21), (32, "<", 3), (32, ">", 8)]


def whole(data):
    """Read a file that is not damaged."""
    file = ElfFile(data)
    assert file.problems == []
    return file


@pytest.mark.parametrize(("bits", "order", "machine"), FORMS)
def test_all_forms_of_the_header(bits, order, machine):
    file = whole(static_elf(bits=bits, order=order, machine=machine))
    assert (file.bits, file.order, file.honest) == (bits, order, True)
    assert (file.header.kind, file.header.machine, file.header.entry) == (2, machine, 0x40_1000)
    assert [(s.kind, s.flags, s.offset, s.address, s.size, s.memory) for s in file.loaded] == [
        (LOAD, 4, 0, 0x40_0000, file.loaded[0].size, file.loaded[0].size),
        (LOAD, 5, PAGE, 0x40_1000, len(QUIT), len(QUIT)),
    ]
    assert file.at(0x40_1000) == QUIT


@pytest.mark.parametrize(("bits", "order", "machine"), FORMS)
@pytest.mark.parametrize("lie", [b"\1\1", b"\1\2", b"\2\1", b"\2\2", b"\0\0", b"\xff\xff"])
def test_a_false_header_does_not_change_the_result(bits, order, machine, lie):
    # Linux starts such a program, and many debuggers cannot open it.
    data = elf(bits=bits, order=order, machine=machine)
    truth = data[4:6]
    file = whole(data[:4] + lie + data[6:])
    assert (file.bits, file.order) == (bits, order)
    assert file.honest is (lie == truth)
    assert file.at(PAGE) == QUIT


def test_a_machine_that_peek_does_not_know():
    data = static_elf(machine=258)
    assert whole(data).bits == 64
    # Now nothing else says how to read it.
    with pytest.raises(ElfError, match="its header is false or not complete"):
        ElfFile(changed(data, 4, "BB", 0, 0))


@pytest.mark.parametrize("length", [4, 5, 6, 20, 51])
def test_a_file_without_a_header(length):
    with pytest.raises(ElfError, match="its header is not complete"):
        ElfFile(elf()[:length])


def test_a_64_bit_file_that_ends_in_its_header():
    # 52 bytes are enough for a 32-bit header, but this is none.
    for length in range(52, 64):
        with pytest.raises(ElfError):
            ElfFile(elf()[:length])


def test_a_file_that_is_only_a_header():
    data = changed(static_elf()[:64], 56, "H", 0)
    assert whole(data).segments == []


@pytest.mark.parametrize("size", [0, 55, 57, 32])
def test_a_list_of_segments_with_a_wrong_size_of_the_rows(size):
    with pytest.raises(ElfError, match="its list of segments has rows of a wrong size"):
        ElfFile(changed(elf(), 54, "H", size))


@pytest.mark.parametrize("place", [100_000, 2**63, 2**64 - 1])
def test_a_list_of_segments_that_is_not_there(place):
    file = ElfFile(changed(static_elf(), 32, "Q", place))
    assert file.segments == []
    assert file.problems == ["the list of segments is not complete"]


def test_more_segments_than_the_file_has():
    file = ElfFile(changed(static_elf(), 56, "H", 60_000))
    assert "the list of segments is not complete" in file.problems


def test_what_is_at_an_address():
    code = bytes(range(1, 101))
    file = whole(linux_program([("r-x", code, 5000), ("rw-", b"data")]))
    assert file.at(PAGE) == code
    assert file.at(PAGE + 99) == b"\x64"
    assert file.at(PAGE + 100) == b""  # only zeros in the memory, and nothing in the file
    assert file.at(PAGE - 1) == b""  # between two segments
    assert file.at(3 * PAGE) == b"data"  # 5,000 bytes need two pages
    assert file.at(2**64 - 1) == b""


def test_a_table_can_go_on_in_the_next_segment():
    # An honest Python from Google has this. In the file, the second part is far away.
    first, second = b"a" * PAGE, b"b" * 10
    data = linux_program([("r--", first), ("rw-", b"other"), ("r-x", second)])
    row = row_of(data, LOAD, 3)
    data = changed(data, row + 16, "Q", 2 * PAGE)  # the third one begins where the first one ends
    data = changed(data, row_of(data, LOAD, 2) + 16, "Q", 9 * PAGE)
    assert whole(data).at(PAGE + 1) == first[1:] + second


def test_the_order_of_the_segments_does_not_matter():
    data = linux_program([("r--", b"a" * PAGE), ("r-x", b"b")])
    one, two = row_of(data, LOAD, 1), row_of(data, LOAD, 2)
    swapped = bytearray(data)
    swapped[one : one + 56], swapped[two : two + 56] = data[two : two + 56], data[one : one + 56]
    assert whole(bytes(swapped)).at(PAGE) == b"a" * PAGE + b"b"


@pytest.mark.parametrize(
    ("address", "size", "found"),
    [
        (PAGE, 10, True),  # the same place. Linux takes the second one
        (PAGE + 0x800, 10, True),  # the same page, and Linux only loads whole pages
        (PAGE - 1, 1, True),
        (2 * PAGE, 10, False),
        (9 * PAGE, 10, False),
    ],
)
def test_two_segments_at_the_same_place(address, size, found):
    data = linux_program([("r-x", QUIT)], more_segments=[(1, 5, 0, address, size, size)])
    problems = ["two segments want the same place in the memory"] if found else []
    assert ElfFile(data).problems == problems


def test_empty_memory_can_also_overlap():
    more = [(1, 6, 0, 3 * PAGE, 1, 1)]
    assert whole(linux_program([("rw-", b"x", PAGE)], more_segments=more))
    file = ElfFile(linux_program([("rw-", b"x", 2 * PAGE + 1)], more_segments=more))
    assert file.problems == ["two segments want the same place in the memory"]


def test_the_end_of_the_file_is_missing():
    data = linux_program([("r-x", QUIT * 1000)], sections=False)
    end = PAGE + len(QUIT) * 1000
    assert whole(data[:end])
    file = ElfFile(data[: end - 1])
    assert file.problems == ["the end of the file is missing"]
    assert file.at(PAGE) == (QUIT * 1000)[:-1]


def test_segments_that_are_all_the_same_part_of_the_file():
    # In a file of 100 MB, 1,000 of them would be 100 GB.
    size = 500_000
    more = [(1, 4, PAGE, (n + 1) * 0x10_0000, size, size) for n in range(1000)]
    file = ElfFile(linux_program([("r-x", bytes(size))], more_segments=more))
    assert file.problems == ["the segments overlap in the file, so not all of them were read"]
    assert len(file.segments) > 1000
    assert len(file.loaded) == 2


def test_one_segment_can_be_the_whole_file():
    data = static_elf()
    data = changed(data, row_of(data, LOAD, 1), "I", 0)
    data = changed(data, row_of(data, LOAD) + 32, "QQ", len(data), len(data))
    assert whole(data).at(0x40_0000) == data


def test_the_rights_at_an_address():
    file = whole(linux_program([("r-x", b"a", 10), ("rw-", b"b")]))
    assert [file.flags_at(PAGE + n) for n in (-1, 0, 9, 10)] == [0, 5, 5, 0]
    assert file.flags_at(2 * PAGE) == 6


@pytest.mark.parametrize(("bits", "order", "machine"), FORMS)
def test_the_sections(bits, order, machine):
    file = whole(elf(bits=bits, order=order, machine=machine, symbols=3))
    sections = file.sections()
    assert [section.kind for section in sections] == [0, 3, 11, 6, 2, 3]
    assert sections[2].link == 1
    assert file.content(sections[1]).startswith(b"\0libc.so.6\0")
    assert isinstance(sections[0], Section)


@pytest.mark.parametrize(
    ("place", "form", "value"),
    [
        (40, "Q", 0),  # there is none
        (40, "Q", 2**63),  # not in the file
        (58, "H", 63),  # a wrong size of the rows
        (60, "H", 60_000),  # too many
        (60, "H", 0),  # then the number is in the first row, and there it is 0
    ],
)
def test_no_sections_or_a_damaged_list(place, form, value):
    file = whole(changed(elf(), place, form, value))
    assert file.sections() == []


def test_a_large_number_of_sections_is_in_the_first_row():
    # An object file can have more than 65,535 sections, and the header has only two bytes.
    data = elf()
    start, count = struct.unpack_from("<Q", data, 40)[0], struct.unpack_from("<H", data, 60)[0]
    data = changed(changed(data, 60, "H", 0), start + 32, "Q", count)
    assert len(whole(data).sections()) == count == 5
    assert whole(changed(data, start + 32, "Q", 2**40)).sections() == []


def test_a_problem_comes_only_once():
    file = whole(elf())
    file.problem("a")
    file.problem("b")
    file.problem("a")
    assert file.problems == ["a", "b"]
