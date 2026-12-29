"""Find signs that a Linux program hides its code, or that it lies to the tools that look at it.

Each rule was measured on honest programs, see the README. A finding is still not a proof.
"""

from __future__ import annotations

from peek.disguise import Finding
from peek.elf import DEBUG_FILE, LinuxProgram
from peek.tricks import shorten

# Honest code has up to 16%, because many compilers put other data into the same segment. The report
# also shows a smaller part, but this is no finding.
PACKED = 0.25


def find_elf_tricks(program: LinuxProgram) -> list[Finding]:
    if program.role == DEBUG_FILE:
        return []  # its code is empty, and this is normal
    return _find_hidden_code(program) + _find_strange_start(program) + _find_lies(program)


def _find_hidden_code(program: LinuxProgram) -> list[Finding]:
    code = [segment for segment in program.segments if "x" in segment.rights]
    writable = [f"0x{s.address:x}" for s in code if "w" in s.rights]
    empty = [f"0x{s.address:x}" for s in code if s.size == 0 and s.memory > 0]
    most = max(code, key=lambda segment: segment.high, default=None)

    findings = []
    if writable:
        evidence = f"the program can write new code into {_name(writable)} and run it"
        findings.append(Finding("writable_code", "T1027.002", evidence))
    if empty:
        evidence = f"{_name(empty)} is for code, but it is empty in the file"
        findings.append(Finding("packed", "T1027.002", evidence))
    if most and most.high >= PACKED:
        evidence = f"{most.high:.0%} of the code at 0x{most.address:x} is compressed or encrypted"
        findings.append(Finding("packed", "T1027.002", evidence))
    return findings


def _name(addresses: list[str]) -> str:
    return "the segment at " + shorten(addresses)


def _find_strange_start(program: LinuxProgram) -> list[Finding]:
    # An object file has no segments, and most libraries have no start.
    if "x" in program.entry_rights or not program.segments:
        return []
    if program.entry_point == 0 and program.role == "library":
        return []
    evidence = f"it starts at 0x{program.entry_point:x}, and this is not a place for code"
    return [Finding("strange_start", "T1027", evidence)]


def _find_lies(program: LinuxProgram) -> list[Finding]:
    """Linux does not look at these places, but debuggers and other tools do."""
    findings = []
    if not program.honest_header:
        evidence = f"the header is false for debuggers. For Linux, this is {program.machine}"
        findings.append(Finding("false_header", "T1027", evidence))
    if program.sections == "missing":
        evidence = "the list of sections is missing or damaged. Linux ignores it, debuggers do not"
        findings.append(Finding("no_sections", "T1027.008", evidence))
    if program.sections == "false":
        evidence = "the sections show other libraries or functions than the ones that Linux uses"
        findings.append(Finding("false_sections", "T1027", evidence))
    return findings
