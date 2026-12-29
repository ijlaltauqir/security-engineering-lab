"""Find the libraries and functions that a Linux program needs, and what it offers to others.

Linux starts another program for this, the loader (ld.so). It reads a table of numbered entries,
and here the numbers have the names of the documentation, for example NEEDED for DT_NEEDED.
"""

from __future__ import annotations

from collections.abc import Iterable
from itertools import islice
from struct import calcsize, unpack_from

from peek.elffile import ElfFile

END, NEEDED, PLT_SIZE, HASH, NAMES, SYMBOLS = 0, 1, 2, 4, 5, 6
RELA, RELA_SIZE, SEARCH_PATH, REL, REL_SIZE = 7, 8, 15, 17, 18
PLT_KIND, DEBUG, PLT, BIND_NOW, SEARCH_PATH_2, FLAGS = 20, 21, 23, 24, 29, 30
GNU_HASH, FLAGS_1, MIPS_COUNT = 0x6FFFFEF5, 0x6FFFFFFB, 0x70000011

# The loader opens all of these, and not only the usual NEEDED. The others are AUDIT, DEPAUDIT,
# AUXILIARY and FILTER. I tried it with AUDIT and FILTER.
LIBRARIES = (NEEDED, 0x6FFFFEFC, 0x6FFFFEFB, 0x7FFFFFFD, 0x7FFFFFFF)

MOST_ENTRIES = 10_000  # honest files have less than 100
SYMBOL = {64: "IBxH16x", 32: "I8xBxH"}
MIPS, IBM_Z = 8, 22
GLOBAL, WEAK, UNIQUE = 1, 2, 10  # other programs can use these
VERSION = (0x11, 0xFFF1)  # the name of a version, for example "GLIBC_2.34", and no function


def read_entries(file: ElfFile) -> list[tuple[int, int]]:
    """Read the table for the loader. A program that has all its libraries inside has none."""
    if not file.dynamic:
        return []
    # The loader looks only at the address. The place in the file and the size are not used, so they
    # can be false. The table ends at the first entry with the number 0.
    table = file.at(file.dynamic.address)
    form = "QQ" if file.bits == 64 else "II"
    entries: list[tuple[int, int]] = []
    for number, value in islice(
        file.rows("entries for the loader", form, table, len(table) // calcsize("<" + form)),
        MOST_ENTRIES,
    ):
        if number == END:
            return entries
        entries.append((number, value))
    file.problem("the list of entries for the loader is not complete")
    return entries


class NameReader:
    """Read names from a table of names. In the file, each one ends with a zero byte."""

    def __init__(self, file: ElfFile, table: bytes) -> None:
        self.file = file
        self.table = table
        # In an attack, a million symbols could all have the same name of 50 MB.
        self.left = len(file.data)

    def read(self, start: int) -> str:
        end = self.table.find(b"\0", start) if self.left >= 0 else -1
        if end == -1:
            self.file.problem("some names cannot be read")
            return ""
        self.left -= end - start
        return self.table[start:end].decode("ascii", "backslashreplace")

    def read_all(self, starts: Iterable[int]) -> list[str]:
        # A function can be there twice, in an old and in a new version.
        return [name for name in dict.fromkeys(map(self.read, starts)) if name]


def read_symbols(
    file: ElfFile, table: bytes, count: int, names: NameReader
) -> tuple[list[str], list[str]]:
    """Return the names that come from somewhere else, and the names that others can use."""
    needed, offered = [], []
    for name, info, place in file.rows("symbols", SYMBOL[file.bits], table, count):
        if place == 0:
            needed.append(name)
        elif info >> 4 in (GLOBAL, WEAK, UNIQUE) and (info, place) != VERSION:
            offered.append(name)
    return names.read_all(needed), names.read_all(offered)


def count_symbols(file: ElfFile, entries: dict[int, int]) -> int:
    """Find out how many symbols there are for the loader. No entry says it.

    The loader finds the functions that it must offer in a hash table, and the ones that it must
    bring in the relocations. These are the places where it writes an address. If only the hash
    table is read, an attacker can make it too short, and then the program seems to need nothing.
    """
    if file.header.machine == MIPS:
        return entries.get(MIPS_COUNT, 0)
    # With the newer hash table, the loader ignores the old one.
    count_hash = _count_gnu_hash if GNU_HASH in entries else _count_hash
    return max(count_hash(file, entries), _count_relocations(file, entries))


def _count_hash(file: ElfFile, entries: dict[int, int]) -> int:
    if HASH not in entries:
        return 0
    # The first number is the count of chains, and the second one is the count of symbols.
    form = "8xQ" if file.header.machine == IBM_Z and file.bits == 64 else "4xI"
    sizes = list(file.rows("hashes", form, file.at(entries[HASH]), 1))
    return sizes[0][0] if sizes else 0


def _count_gnu_hash(file: ElfFile, entries: dict[int, int]) -> int:
    """The newer table has a header, a filter, the first symbol of each chain, and the hashes."""
    table = file.at(entries[GNU_HASH])
    if len(table) < 16:
        file.problem("the list of hashes is not complete")
        return 0
    chains, first, words = unpack_from(file.order + "III", table)
    table = table[16 + words * file.bits // 8 :]
    symbol = max((start for (start,) in file.rows("hashes", "I", table, chains)), default=0)
    if symbol < first:
        return first
    # This is where the last chain begins. It ends at the first hash with 1 as its lowest bit.
    table = table[4 * (chains + symbol - first) :]
    for (value,) in file.rows("hashes", "I", table, len(table) // 4):
        symbol += 1
        if value & 1:
            return symbol
    file.problem("the list of hashes is not complete")
    return symbol


def _count_relocations(file: ElfFile, entries: dict[int, int]) -> int:
    highest = 0
    for start, size, has_addend in (
        (RELA, RELA_SIZE, True),
        (REL, REL_SIZE, False),
        (PLT, PLT_SIZE, entries.get(PLT_KIND) == RELA),
    ):
        if start not in entries:
            continue
        # Each row has an address, a number, and sometimes an addend. The number of the symbol is
        # in the upper bits of the second one.
        form, shift, addend = ("8xQ", 32, "8x") if file.bits == 64 else ("4xI", 8, "4x")
        if has_addend:
            form += addend
        count = entries.get(size, 0) // calcsize("<" + form)
        rows = file.rows("relocations", form, file.at(entries[start]), count)
        highest = max(highest, max((info for (info,) in rows), default=0) >> shift)
    return highest + 1 if highest else 0
