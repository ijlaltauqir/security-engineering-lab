"""List the functions that a Windows program takes from other libraries.

pefile reads them, and the imphash is by definition what it calculates. But it was made for people:
where it stops or leaves something out, there is only a warning, or nothing. Here, this is a
problem in the report. A list that is too short looks like a harmless program.
"""

from __future__ import annotations

from dataclasses import dataclass

import pefile

from peek.tables import DELAYED_IMPORTS, IMPORTS, find_table, to_text

# pefile stops at 8,192, and then the imphash is wrong. An honest library in the README has 13,599
# functions, and pefile counts each one twice. More than this would need too much memory.
pefile.MAX_IMPORT_SYMBOLS = 100_000


@dataclass(frozen=True, slots=True)
class Import:
    library: str
    functions: list[str]
    delayed: bool  # loaded when it is used for the first time, and not in the imphash


def read_imports(pe: pefile.PE) -> tuple[list[Import], str, list[str]]:
    """Return the imports, the imphash, and why the list is perhaps not complete."""
    known = len(pe.get_warnings())
    pe.parse_data_directories([IMPORTS, DELAYED_IMPORTS])
    warnings = pe.get_warnings()[known:]

    normal = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    delayed = getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])
    imports = [_read_entry(entry, delayed=False) for entry in normal]
    imports += [_read_entry(entry, delayed=True) for entry in delayed]

    # This one is an opinion of pefile about the program. All others say that something is missing.
    missing = [text for text in warnings if not text.startswith("Imported symbols contain")]
    missing += _find_gaps(pe, normal, find_table(pe, IMPORTS)[0], 20)
    missing += _find_gaps(pe, delayed, find_table(pe, DELAYED_IMPORTS)[0], 32)
    problems = [f"the list of imports is not complete: {text}" for text in missing[:1]]
    return imports, pe.get_imphash(), problems


def _read_entry(entry: pefile.ImportDescData, *, delayed: bool) -> Import:
    return Import(
        library=to_text(entry.dll),
        # A function can have only a number. pefile knows the names of a few of them.
        functions=[
            to_text(function.name) if function.name else f"ord{function.ordinal}"
            for function in entry.imports
        ],
        delayed=delayed,
    )


def _find_gaps(
    pe: pefile.PE, entries: list[pefile.ImportDescData], start: int, size: int
) -> list[str]:
    """Find what pefile leaves out without a warning.

    It ignores names with unusual letters. And if the list of a library looks strange, it takes a
    second list, which Windows does not use. An attacker can write harmless functions there.
    """
    if start == 0:
        return []
    places = [pe.get_rva_from_offset(entry.struct.get_file_offset()) for entry in entries]
    if not _is_whole(pe, start, size, places):
        return ["pefile left out a library"]

    pointer = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
    for entry in entries:
        row = entry.struct
        # The names of the two addresses are different in the two tables.
        if hasattr(row, "OriginalFirstThunk"):
            start = row.OriginalFirstThunk or row.FirstThunk
        else:
            start = row.pINT or row.pIAT
        places = [function.thunk_rva for function in entry.imports]
        if not _is_whole(pe, start, pointer, places):
            return [f"pefile left out functions of {to_text(entry.dll)}"]
    return []


def _is_whole(pe: pefile.PE, start: int, size: int, places: list[int]) -> bool:
    """A list is whole if each row follows the one before, and at the end there is an empty row."""
    end = start + size * len(places)
    try:
        return places == list(range(start, end, size)) and not any(pe.get_data(end, size))
    except pefile.PEFormatError:
        return False  # it ends outside of the file
