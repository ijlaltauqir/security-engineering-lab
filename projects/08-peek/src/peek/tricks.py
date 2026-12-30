"""Find signs that a Windows program hides its code, or that its signature is not honest.

Each rule was measured on honest programs, see the README. A finding is still not a proof.
"""

from __future__ import annotations

from peek.disguise import Finding
from peek.entropy import HIGH
from peek.pe import Program

# An honest program that asks for functions later has 29 or more in its list.
FEW = 20


def find_tricks(program: Program) -> list[Finding]:
    return (
        _find_hidden_code(program)
        + _find_few_imports(program)
        + _find_strange_start(program)
        + _find_bad_signature(program)
    )


def _find_hidden_code(program: Program) -> list[Finding]:
    """A packer stores the program compressed or encrypted, and unpacks it in the memory."""
    code = [section for section in program.sections if "x" in section.rights]
    writable = [section.name for section in code if "w" in section.rights]
    empty = [section.name for section in code if section.size == 0 and section.memory > 0]
    # .NET programs keep pictures and other data in the same section as the code.
    random = [s.name for s in code if s.highest >= HIGH and not program.dotnet]

    findings = []
    if writable:
        evidence = f"the program can write new code into {shorten(writable)} and run it"
        findings.append(Finding("writable_code", "T1027.002", evidence))
    if empty:
        evidence = f"{shorten(empty)} is for code, but it is empty in the file"
        findings.append(Finding("packed", "T1027.002", evidence))
    if random:
        evidence = f"{shorten(random)} is for code, but parts of it are compressed or encrypted"
        findings.append(Finding("packed", "T1027.002", evidence))
    return findings


def _find_few_imports(program: Program) -> list[Finding]:
    """With GetProcAddress, a program can get every function later. Then the list is worthless."""
    functions = [name for entry in program.imports for name in entry.functions]
    if "GetProcAddress" not in functions or len(functions) >= FEW:
        return []
    count = f"{len(functions)} function" + ("s" if len(functions) > 1 else "")
    evidence = f"it imports only {count}, but GetProcAddress can find all others when it runs"
    return [Finding("few_imports", "T1027.007", evidence)]


def _find_strange_start(program: Program) -> list[Finding]:
    if "x" in program.entry_rights:
        return []
    if program.entry_point == 0 and (program.role == "library" or program.dotnet):
        return []  # a library does not need a start, and Windows knows where .NET begins
    where = f"in section {program.entry_section}" if program.entry_section else "in no section"
    evidence = f"it starts at 0x{program.entry_point:x}, {where}, and this is not a place for code"
    return [Finding("strange_start", "T1027", evidence)]


def _find_bad_signature(program: Program) -> list[Finding]:
    signature = program.signature
    findings = []
    if signature and signature.state != "fits this file":
        evidence = {
            "damaged": "it says that it has a signature, but there is none that can be read",
            "does not fit this file": "the signature is from another file, or somebody changed "
            "this file later",
        }[signature.state]
        findings.append(Finding("bad_signature", "T1036.001", evidence))
    if signature and signature.hidden:
        evidence = f"{signature.hidden:,} bytes hide behind the signature, and it does not break"
        findings.append(Finding("hidden_in_signature", "T1027.009", evidence))
    return findings


def shorten(names: list[str], limit: int = 4) -> str:
    """Name only the first few. A hostile file can have thousands."""
    more = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {more:,} more" if more > 0 else "")
