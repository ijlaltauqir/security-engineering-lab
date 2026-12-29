"""Put everything about one file together, and write it as text or JSON."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass

from peek.disguise import Finding, find_disguises
from peek.entropy import HIGH, SMALLEST_PART, measure
from peek.identify import identify
from peek.kinds import KINDS, Kind
from peek.pe import Program, read_program
from peek.tricks import find_tricks, shorten

# SHA-256 is the name of a file. MD5 and SHA-1 are broken: two different files can have the same
# one. But old lists and search engines for malware still use them.
HASHES = ("md5", "sha1", "sha256")
BEGINNING = 16  # as many bytes as one line of a hex editor
MOST_ROWS = 20  # of sections or libraries in the text. The JSON has all of them


@dataclass(frozen=True, slots=True)
class Report:
    file: str
    size: int
    hashes: dict[str, str]
    kinds: list[Kind]
    begins: bytes
    entropy: float
    parts: list[float]  # the entropy of up to 64 equal parts
    pe: Program | None
    findings: list[Finding]
    problems: list[str]  # what could not be read. Then the report is not complete


def examine(file: str, name: str | None, data: bytes) -> Report:
    kinds = identify(data)
    entropy, parts = measure(data)
    findings = find_disguises(name, kinds)
    program, problems = read_program(data) if KINDS["pe"] in kinds else (None, [])
    if program:
        findings += find_tricks(program)
    return Report(
        file=file,
        size=len(data),
        hashes={
            algorithm: hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()
            for algorithm in HASHES
        },
        kinds=kinds,
        begins=data[:BEGINNING],
        entropy=entropy,
        parts=parts,
        pe=program,
        findings=findings,
        problems=problems,
    )


def as_text(report: Report) -> str:
    rows = [("type", _describe(report.kinds[0]))]
    rows += [("also", _describe(kind)) for kind in report.kinds[1:]]
    rows.append(("size", f"{report.size:,} bytes"))
    rows += report.hashes.items()
    if report.begins:
        rows.append(("begins", _hex_line(report.begins)))
    rows.append(("entropy", f"{report.entropy:.2f} of 8{_explain_entropy(report)}"))
    # One digit for each part. 8 is like random, and 0 is always the same byte.
    rows.append(("parts", "".join(str(round(part)) for part in report.parts)))
    if report.pe:
        rows += _describe_program(report.pe)
    rows += [(found.rule, f"{found.evidence} ({found.technique})") for found in report.findings]
    rows += [("problem", problem) for problem in report.problems]
    lines = [report.file, *(f"  {label:<16}  {value}" for label, value in rows)]
    return "\n".join(printable(line) for line in lines) + "\n"


def as_json(report: Report) -> str:
    return to_json_line(
        {
            "file": report.file,
            "size": report.size,
            **report.hashes,
            "kinds": [kind.name for kind in report.kinds],
            "begins": report.begins.hex(),
            "entropy": round(report.entropy, 4),
            "parts": [round(part, 2) for part in report.parts],
            "pe": asdict(report.pe) if report.pe else None,
            "findings": [asdict(found) for found in report.findings],
            "problems": report.problems,
        }
    )


def to_json_line(value: dict[str, object]) -> str:
    # The default writes every character outside ASCII as \uXXXX, so no terminal code gets through.
    return json.dumps(value) + "\n"


def printable(text: str) -> str:
    """Make the text of somebody else safe for a terminal and for one line.

    The sender chose the file name. A line break in it could fake a line of this report.
    """
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def _describe(kind: Kind) -> str:
    return f"{kind.description} ({kind.name})"


def _describe_program(program: Program) -> list[tuple[str, str]]:
    dotnet = ", .NET" if program.dotnet else ""
    where = f", section {program.entry_section}" if program.entry_section else ""
    rows = [
        ("program", f"{program.role}, {program.machine}{dotnet}"),
        ("compiled", _describe_time(program)),
        ("starts at", f"0x{program.entry_point:x}{where}" if program.entry_point else "nowhere"),
    ]
    rows += _cut(
        [
            (
                "section",
                f"{section.name:<8}  {section.rights}  entropy {section.entropy:.2f}  "
                f"{section.size:>11,} bytes, {section.memory:,} in the memory",
            )
            for section in program.sections
        ]
    )
    rows += _cut(
        [
            (
                "delayed import" if entry.delayed else "import",
                f"{entry.library}: {shorten(entry.functions)}",
            )
            for entry in program.imports
        ]
    )
    rows.append(("imphash", program.imphash or "none, because there are no imports"))
    if overlay := program.overlay:
        kinds = ", ".join(KINDS[kind].description for kind in overlay.kinds)
        size = f"{overlay.size:,} bytes behind the program, from byte {overlay.offset:,}"
        rows.append(("overlay", f"{size}: {kinds}, entropy {overlay.entropy:.2f}"))
    signature = program.signature.state if program.signature else "none"
    if signature == "fits this file":
        signature += ". Who signed it was not checked"
    rows.append(("signature", signature))
    return rows


def _describe_time(program: Program) -> str:
    if program.reproducible:
        return "unknown. There is a checksum in the place of the time (reproducible build)"
    if program.timestamp == 0:
        return "unknown, the time is 0"
    moment = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(program.timestamp))
    if program.timestamp > time.time():
        return f"{moment}. This is in the future, so it is false"
    return f"{moment}, but the author can write any time here"


def _cut(rows: list[tuple[str, str]]) -> list[tuple[str, str]]:
    more = len(rows) - MOST_ROWS
    if more <= 0:
        return rows
    return [*rows[:MOST_ROWS], (rows[0][0], f"and {more:,} more, see --format json")]


def _hex_line(data: bytes) -> str:
    letters = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)
    return f"{data.hex(' ')}  {letters}"


def _explain_entropy(report: Report) -> str:
    high = sum(part >= HIGH for part in report.parts)
    if high:
        # Nothing more for a program. One in five honest ones has such a part, see the README.
        normal = ", normal for this type" if report.kinds[0].compressed else ""
        return f". Compressed, encrypted or random parts: {high} of {len(report.parts)}{normal}"
    if report.size < SMALLEST_PART:
        return ". Too small to say more"
    return ""
