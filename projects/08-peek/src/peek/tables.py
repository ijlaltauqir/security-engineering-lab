"""A Windows program has up to 16 numbered tables. The header has the address and size of each."""

from __future__ import annotations

import pefile

IMPORTS, SIGNATURE, DEBUG, DELAYED_IMPORTS, DOTNET = 1, 4, 6, 13, 14


def find_table(pe: pefile.PE, number: int) -> tuple[int, int]:
    """Return the address and the size, or two zeros. Not every file has all tables."""
    tables = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if number >= len(tables):
        return 0, 0
    return tables[number].VirtualAddress, tables[number].Size


def to_text(name: bytes) -> str:
    return name.decode("ascii", "backslashreplace")
