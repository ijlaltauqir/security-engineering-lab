"""Say what a Linux program (an ELF file) is made of, without running it."""

from __future__ import annotations

from dataclasses import dataclass
from struct import calcsize

from peek import symbols as tag
from peek.elffile import (
    CORE,
    INTERPRETER,
    MACHINES,
    OBJECT,
    PROGRAM,
    RELRO,
    STACK,
    ElfError,
    ElfFile,
    Section,
)
from peek.entropy import HIGH, measure
from peek.symbols import SYMBOL, NameReader, count_symbols, read_entries, read_symbols

READ, WRITE, RUN = 4, 2, 1  # the rights of a segment
ALL_SYMBOLS, ENTRIES, NEEDED_SYMBOLS = 2, 6, 11  # kinds of sections
X86_64 = 62

DEBUG_FILE = "names for a debugger, without the program"


@dataclass(frozen=True, slots=True)
class LoadedSegment:
    address: int
    rights: str  # like "r-x": read, write, execute
    size: int  # in the file
    memory: int  # when the program runs
    entropy: float
    high: float  # how much of it is compressed, encrypted or random. 1 is everything


@dataclass(frozen=True, slots=True)
class Hardening:
    """Things that make a bug in this program harder to use for an attack. None is unknown."""

    pie: bool  # Linux can put it at a random address
    nx: bool | None  # nobody can run code on the stack
    relro: str  # "full", "partial" or "none": the addresses of functions become read-only
    canary: bool | None  # it can notice that a function wrote too much on the stack


@dataclass(frozen=True, slots=True)
class LinuxProgram:
    machine: str
    role: str
    honest_header: bool
    loader: str  # the program that Linux starts first. Empty if there is none
    entry_point: int  # 0 is none
    entry_rights: str
    segments: list[LoadedSegment]
    libraries: list[str]
    search_paths: list[str]  # folders where the loader looks for libraries first
    imports: list[str]
    exports: list[str]
    sections: str  # "normal", "missing" or "false"
    symbols: int  # names for debuggers. 0 is "stripped"
    hardening: Hardening | None  # None if this is no program and no library


def read_elf(data: bytes) -> tuple[LinuxProgram | None, list[str]]:
    """Return the program, and what could not be read. An empty list means that all was read."""
    try:
        file = ElfFile(data)
    except ElfError as error:
        return None, [f"this Linux program is damaged: {error}"]

    debug = _is_debug_file(file)
    entries = [] if debug else read_entries(file)
    # If an entry is there twice, the loader takes the last one, and so does dict().
    last = dict(entries)
    names = NameReader(file, file.at(last[tag.NAMES]) if tag.NAMES in last else b"")
    sections = file.sections()
    count = count_symbols(file, last)
    if file.header.kind == OBJECT:
        imports, exports = _read_object(file, sections)
    else:
        table = file.at(last[tag.SYMBOLS]) if tag.SYMBOLS in last else b""
        imports, exports = read_symbols(file, table, count, names)

    loader = "" if debug else _read_loader(file)
    libraries = names.read_all(value for number, value in entries if number in tag.LIBRARIES)
    paths = [last[number] for number in (tag.SEARCH_PATH, tag.SEARCH_PATH_2) if number in last]
    program = LinuxProgram(
        machine=_name_machine(file),
        role=DEBUG_FILE if debug else _find_role(file, last, loader),
        honest_header=file.honest,
        loader=loader,
        entry_point=file.header.entry,
        entry_rights=_rights(file.flags_at(file.header.entry)),
        segments=_read_segments(file),
        libraries=libraries,
        search_paths=names.read_all(paths),
        imports=imports,
        exports=exports,
        sections=_check_sections(file, sections, last, count),
        symbols=sum(s.size // _symbol_size(file) for s in sections if s.kind == ALL_SYMBOLS),
        hardening=None if debug else _read_hardening(file, last, {*imports, *exports}),
    )
    return program, file.problems


def _is_debug_file(file: ElfFile) -> bool:
    """Linux systems keep the names for a debugger in extra files, to make the programs smaller.

    Such a file has the segments of the program, but the ones with the code are empty.
    """
    code = [segment for segment in file.loaded if segment.flags & RUN]
    entry = file.header.entry
    return bool(code) and not any(s.size for s in code) and not (entry and file.at(entry))


def _name_machine(file: ElfFile) -> str:
    number = file.header.machine
    name = MACHINES.get((number, file.bits), f"machine {number}")
    return f"{file.bits}-bit {name}" + (", big-endian" if file.order == ">" else "")


def _find_role(file: ElfFile, entries: dict[int, int], loader: str) -> str:
    if file.header.kind == OBJECT:
        return "object file or kernel module"
    if file.header.kind == CORE:
        return "memory of a crashed program"
    # Modern programs and libraries are the same kind of file. The mark for a program (DF_1_PIE) is
    # from 2015, and older programs have only the entry for debuggers.
    is_pie = entries.get(tag.FLAGS_1, 0) & 0x0800_0000 or tag.DEBUG in entries
    if file.header.kind == PROGRAM or is_pie:
        return "program" if loader else "program with all libraries inside"
    return "library that is also a program" if loader else "library"


def _read_loader(file: ElfFile) -> str:
    # Linux reads this before the segments are in the memory, so here the place in the file counts.
    for segment in file.segments:
        if segment.kind == INTERPRETER:
            path = file.data[segment.offset : segment.offset + segment.size]
            if len(path) < segment.size or not path.endswith(b"\0"):
                file.problem("the name of the loader cannot be read")
            return path.split(b"\0")[0].decode("ascii", "backslashreplace")
    return ""


def _read_segments(file: ElfFile) -> list[LoadedSegment]:
    segments = []
    for segment in file.loaded:
        entropy, parts = measure(file.content(segment))
        segments.append(
            LoadedSegment(
                address=segment.address,
                rights=_rights(segment.flags),
                size=segment.size,
                memory=segment.memory,
                entropy=round(entropy, 4),
                high=round(sum(part >= HIGH for part in parts) / len(parts), 4),
            )
        )
    return segments


def _read_object(file: ElfFile, sections: list[Section]) -> tuple[list[str], list[str]]:
    """An object file has no segments. Only here, Linux uses the sections, for kernel modules."""
    if not sections:
        file.problem("the list of sections is not complete")
    for section in sections:
        if section.kind == ALL_SYMBOLS:
            # Without a table of names, the first name is already a problem.
            known = section.link < len(sections)
            names = NameReader(file, file.content(sections[section.link]) if known else b"")
            count = section.size // _symbol_size(file)
            return read_symbols(file, file.content(section), count, names)
    return [], []


def _check_sections(
    file: ElfFile, sections: list[Section], entries: dict[int, int], count: int
) -> str:
    """Compare what the sections show with what Linux uses.

    Linux does not need sections, but every compiler writes them, and many tools believe them.
    """
    if not sections:
        return "missing"
    if not file.dynamic or tag.SYMBOLS not in entries or tag.NAMES not in entries:
        return "normal"  # then there is nothing to compare
    pairs = []
    for section in sections:
        if section.kind == ENTRIES:
            pairs.append((section, file.dynamic.address))
        elif section.kind == NEEDED_SYMBOLS:
            if section.size // _symbol_size(file) < count or section.link >= len(sections):
                return "false"
            pairs.append((section, entries[tag.SYMBOLS]))
            pairs.append((sections[section.link], entries[tag.NAMES]))
    same = all(file.content(s) == file.at(address)[: s.size] for s, address in pairs)
    return "normal" if len(pairs) == 3 and same else "false"


def _read_hardening(file: ElfFile, entries: dict[int, int], names: set[str]) -> Hardening | None:
    if file.header.kind in (OBJECT, CORE):
        return None
    kinds = {segment.kind: segment for segment in file.segments}  # Linux takes the last one too
    if STACK in kinds:
        nx = not kinds[STACK].flags & RUN
    else:
        # Then it depends on the machine. For this one, I tried it with Linux 6.18.
        nx = True if file.header.machine == X86_64 else None

    # The loader can only protect the addresses if it finds all functions before the start.
    now = (
        tag.BIND_NOW in entries
        or entries.get(tag.FLAGS, 0) & 0x8
        or entries.get(tag.FLAGS_1, 0) & 0x1
    )
    return Hardening(
        pie=file.header.kind != PROGRAM,
        nx=nx,
        relro="none" if RELRO not in kinds else "full" if now else "partial",
        # If the libraries are inside, their canaries are too. This says nothing about the program.
        canary="__stack_chk_fail" in names if tag.NEEDED in entries else None,
    )


def _symbol_size(file: ElfFile) -> int:
    return calcsize("<" + SYMBOL[file.bits])


def _rights(flags: int) -> str:
    return (
        ("r" if flags & READ else "-")
        + ("w" if flags & WRITE else "-")
        + ("x" if flags & RUN else "-")
    )
