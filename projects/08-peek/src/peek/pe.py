"""Read the structure of a Windows program (a PE file) without running it."""

from __future__ import annotations

from dataclasses import dataclass
from struct import iter_unpack

import pefile

from peek.entropy import measure
from peek.identify import identify
from peek.imports import Import, read_imports
from peek.signature import Signature, read_signature
from peek.tables import DEBUG, DOTNET, SIGNATURE, find_table, to_text

DEBUG_ENTRY = "<12xI12x"  # 28 bytes. Only the type is interesting
REPRODUCIBLE = 16

MACHINES = {
    0x014C: "32-bit x86",
    0x01C4: "32-bit ARM",
    0x8664: "64-bit x86",
    0xAA64: "64-bit ARM",
}
SUBSYSTEMS = {
    1: "driver or system program",
    2: "program with windows",
    3: "program for the terminal",
    10: "program that starts before Windows (EFI)",
}


@dataclass(frozen=True, slots=True)
class Section:
    name: str
    rights: str  # like "r-x": read, write, execute
    size: int  # in the file
    memory: int  # when the program runs
    entropy: float
    highest: float  # the entropy of its most random part


@dataclass(frozen=True, slots=True)
class Overlay:
    offset: int
    size: int
    kinds: list[str]
    entropy: float


@dataclass(frozen=True, slots=True)
class Program:
    machine: str
    role: str
    dotnet: bool
    timestamp: int
    reproducible: bool  # then the timestamp is a checksum and not a time
    entry_point: int  # 0 is none
    entry_section: str | None
    entry_rights: str
    sections: list[Section]
    imports: list[Import]
    imphash: str  # empty if there are no imports
    overlay: Overlay | None
    signature: Signature | None


def read_program(data: bytes) -> tuple[Program | None, list[str]]:
    """Return the program, and what could not be read. An empty list means that all was read."""
    try:
        pe = pefile.PE(data=data, fast_load=True)  # only the headers and the sections
        imports, imphash, problems = read_imports(pe)
    except pefile.PEFormatError as error:
        return None, [f"this Windows program is damaged: {error.value}"]

    problems += _check_sections(pe, len(data))
    entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    start = pe.get_section_by_rva(entry)  # None if it is in no section
    library = pe.FILE_HEADER.Characteristics & 0x2000
    program = Program(
        machine=MACHINES.get(pe.FILE_HEADER.Machine, f"machine 0x{pe.FILE_HEADER.Machine:04x}"),
        role="library" if library else SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, "program"),
        dotnet=find_table(pe, DOTNET)[0] != 0,
        timestamp=pe.FILE_HEADER.TimeDateStamp,
        reproducible=_is_reproducible(pe),
        entry_point=entry,
        entry_section=to_text(start.Name.rstrip(b"\0")) if start else None,
        entry_rights=_rights(start) if start else "---",
        sections=_read_sections(pe, len(data), problems),
        imports=imports,
        imphash=imphash,
        overlay=_read_overlay(pe, data),
        signature=read_signature(pe, data),
    )
    return program, problems


def _check_sections(pe: pefile.PE, size: int) -> list[str]:
    problems = []
    promised = pe.FILE_HEADER.NumberOfSections
    if len(pe.sections) < promised:
        problems.append(f"only {len(pe.sections):,} of {promised:,} sections could be read")
    cut = [raw for raw in pe.sections if raw.PointerToRawData + raw.SizeOfRawData > size]
    if cut:
        name = to_text(cut[0].Name.rstrip(b"\0"))
        problems.append(f"the end of the file is missing, for example of section {name}")
    return problems


def _read_sections(pe: pefile.PE, size: int, problems: list[str]) -> list[Section]:
    sections = []
    for raw in pe.sections:
        content = raw.get_data()
        # In an attack, 2,000 sections can all be the same 100 MB. Then this would need hours.
        size -= len(content)
        if size < 0:
            problems.append("the sections overlap, so not all of them were read")
            break
        entropy, parts = measure(content)
        sections.append(
            Section(
                name=to_text(raw.Name.rstrip(b"\0")),
                rights=_rights(raw),
                size=raw.SizeOfRawData,
                memory=raw.Misc_VirtualSize,
                entropy=round(entropy, 4),
                highest=round(max(parts), 4),
            )
        )
    return sections


def _read_overlay(pe: pefile.PE, data: bytes) -> Overlay | None:
    """Look at the bytes behind the last section. Windows does not load them, but the program can.

    pefile has a function for this too. But it believes the size of every table, also of one that
    Windows ignores. With a false size there, the overlay would be invisible.
    """
    end = max(
        [pe.OPTIONAL_HEADER.SizeOfHeaders]
        + [raw.PointerToRawData + raw.SizeOfRawData for raw in pe.sections if raw.SizeOfRawData]
    )
    # The signature is also behind the last section, but it is no overlay.
    start, size = find_table(pe, SIGNATURE)
    content = data[end : max(end, start)] + data[max(end, start + size) :]
    if not content:
        return None
    return Overlay(
        offset=end,
        size=len(content),
        kinds=[kind.name for kind in identify(content)],
        entropy=round(measure(content)[0], 4),
    )


def _is_reproducible(pe: pefile.PE) -> bool:
    start, size = find_table(pe, DEBUG)
    try:
        # Normal are up to 5 entries. The size is only a number that the author wrote.
        entries = pe.get_data(start, min(size, 28 * 32))
    except pefile.PEFormatError:
        return False
    entries = entries[: len(entries) // 28 * 28]
    return any(kind == REPRODUCIBLE for (kind,) in iter_unpack(DEBUG_ENTRY, entries))


def _rights(raw: pefile.SectionStructure) -> str:
    return (
        ("r" if raw.IMAGE_SCN_MEM_READ else "-")
        + ("w" if raw.IMAGE_SCN_MEM_WRITE else "-")
        + ("x" if raw.IMAGE_SCN_MEM_EXECUTE else "-")
    )
