"""Read the raw tables of an ELF file, in the same way as Linux does.

The file has two lists of its parts. Linux starts a program with the list of segments. The list of
sections is for compilers and debuggers, and Linux never looks at it. But many tools do. So an
attacker can remove it, or write lies there, and the program still runs.

Every number in the file can be false. A table that is not completely there is a problem, and never
just a shorter table.
"""

from __future__ import annotations

from collections.abc import Iterator
from itertools import accumulate, pairwise
from struct import calcsize, iter_unpack, unpack_from
from typing import NamedTuple

OBJECT, PROGRAM, SHARED, CORE = 1, 2, 3, 4  # kinds of files
LOAD, DYNAMIC, INTERPRETER = 1, 2, 3  # kinds of segments
STACK, RELRO = 0x6474E551, 0x6474E552

# The same table has two forms. In the second one, addresses have 4 bytes instead of 8.
HEADER = {64: "16xHH4xQQQ6xHHHH2x", 32: "16xHH4xIII6xHHHH2x"}
SEGMENT = {64: "IIQQ8xQQ8x", 32: "IIIIIIII"}
SECTION = {64: "4xI16xQQI20x", 32: "4xI8xIII12x"}

PAGE = 4096  # Linux can only put whole pages into the memory

MACHINES = {
    (3, 32): "x86",
    (62, 64): "x86",
    (62, 32): "x86",
    (40, 32): "ARM",
    (183, 64): "ARM",
    (243, 32): "RISC-V",
    (243, 64): "RISC-V",
    # Malware for routers and cameras is often made for these.
    (8, 32): "MIPS",
    (8, 64): "MIPS",
    (20, 32): "PowerPC",
    (21, 64): "PowerPC",
    (2, 32): "SPARC",
    (43, 64): "SPARC",
    (4, 32): "Motorola 68000",
    (42, 32): "SuperH",
    (22, 64): "IBM Z",
}


class ElfError(Exception):
    """Without a complete header, nothing else can be found."""


class Header(NamedTuple):
    kind: int
    machine: int
    entry: int
    segments_at: int
    sections_at: int
    segment_size: int  # of one row in the list
    segment_count: int
    section_size: int
    section_count: int


class Segment(NamedTuple):
    kind: int
    flags: int
    offset: int  # in the file
    address: int  # in the memory
    size: int  # in the file
    memory: int  # in the memory


class Section(NamedTuple):
    kind: int
    offset: int
    size: int
    link: int  # the number of the section with the names for this one


class ElfFile:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.problems: list[str] = []
        self.bits, self.order, self.header = _read_header(data)
        # Bytes 4 and 5 say the same. Linux does not care if they lie, but debuggers do.
        self.honest = data[4:6] == bytes([self.bits // 32, 1 if self.order == "<" else 2])

        rows = self.rows(
            "segments",
            SEGMENT[self.bits],
            data[self.header.segments_at :],
            self.header.segment_count,
        )
        if self.bits == 32:  # here, the flags are not in the second place
            rows = ((kind, row[5], *row[:2], *row[3:5]) for kind, *row in rows)
        self.segments = [Segment(*row) for row in rows]
        # If there are two tables for the loader, it takes the last one.
        self.dynamic = next((s for s in reversed(self.segments) if s.kind == DYNAMIC), None)
        self.loaded = self._find_loaded()

    def rows(self, what: str, form: str, table: bytes, count: int) -> Iterator[tuple[int, ...]]:
        """Read a table, but only the rows that are really there."""
        size = calcsize(self.order + form)
        if count > len(table) // size:
            self.problem(f"the list of {what} is not complete")
            count = len(table) // size
        return iter_unpack(self.order + form, table[: count * size])

    def problem(self, text: str) -> None:
        if text not in self.problems:
            self.problems.append(text)

    def at(self, address: int) -> bytes:
        """Return what Linux puts into the memory from this address on, up to the first gap.

        A table can begin in one segment and go on in the next one. In the file, these two can be
        far away from each other.
        """
        found = []
        for segment in self.loaded:
            if segment.address <= address < segment.address + segment.size:
                content = self.content(segment)
                found.append(content[address - segment.address :])
                address = segment.address + segment.size
        return b"".join(found)

    def content(self, part: Segment | Section) -> bytes:
        return self.data[part.offset : part.offset + part.size]

    def flags_at(self, address: int) -> int:
        for segment in self.loaded:
            if 0 <= address - segment.address < segment.memory:
                return segment.flags
        return 0

    def sections(self) -> list[Section]:
        """Read the list that Linux ignores. It is empty if there is none, or if it is damaged."""
        size = calcsize(self.order + SECTION[self.bits])
        table = self.data[self.header.sections_at :]
        if not self.header.sections_at or self.header.section_size != size or len(table) < size:
            return []
        first = Section(*unpack_from(self.order + SECTION[self.bits], table))
        # The header has only two bytes for the count. A larger number is in the first row.
        count = self.header.section_count or first.size
        if count > len(table) // size:
            return []
        rows = iter_unpack(self.order + SECTION[self.bits], table[: count * size])
        return [Section(*row) for row in rows]

    def _find_loaded(self) -> list[Segment]:
        """Return the segments that Linux puts into the memory, in the order of their addresses."""
        loaded = sorted((s for s in self.segments if s.kind == LOAD), key=lambda s: s.address)
        if any(s.offset + s.size > len(self.data) for s in loaded):
            self.problem("the end of the file is missing")
        # If two segments want the same page, Linux takes the one that is later in the list. Other
        # programs do not know this and show the wrong one. No compiler does this, so peek does
        # not guess.
        for first, second in pairwise(loaded):
            if second.address // PAGE * PAGE < first.address + first.memory:
                self.problem("two segments want the same place in the memory")
        # In an attack, 1,000 segments can all be the same 100 MB of the file. So this only counts
        # the bytes that are there, and does not copy them.
        total = list(accumulate(max(0, min(s.size, len(self.data) - s.offset)) for s in loaded))
        if total and total[-1] > len(self.data):
            self.problem("the segments overlap in the file, so not all of them were read")
        return [s for s, size in zip(loaded, total, strict=True) if size <= len(self.data)]


def _read_header(data: bytes) -> tuple[int, str, Header]:
    """Find out if the file has 32 or 64 bits, and the order of its bytes.

    Linux looks at the machine, and at the size of a row in the list of segments.
    """
    readable = {
        (bits, order): Header(*unpack_from(order + HEADER[bits], data))
        for bits in (64, 32)
        for order in "<>"
        if len(data) >= calcsize(order + HEADER[bits])
    }
    if not readable:
        raise ElfError("its header is not complete")
    for (bits, order), header in readable.items():
        if (header.machine, bits) in MACHINES and _has_right_size(bits, header):
            return bits, order, header

    # An object file has no segments, and there are machines that peek does not know. Here, only
    # bytes 4 and 5 can say it.
    bits, order = {1: 32, 2: 64}.get(data[4], 0), {1: "<", 2: ">"}.get(data[5], "")
    if (bits, order) not in readable:
        raise ElfError("its header is false or not complete")
    header = readable[bits, order]
    if header.segment_count and not _has_right_size(bits, header):
        raise ElfError("its list of segments has rows of a wrong size")
    return bits, order, header


def _has_right_size(bits: int, header: Header) -> bool:
    return header.segment_size == calcsize("<" + SEGMENT[bits])
