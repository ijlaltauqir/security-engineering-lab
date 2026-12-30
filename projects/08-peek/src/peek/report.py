"""Put everything about one file together, and write it as text or JSON."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass

from peek.capabilities import LINUX, WINDOWS, Capability, find_capabilities
from peek.disguise import Finding, find_disguises
from peek.elf import LinuxProgram, read_elf
from peek.elftricks import find_elf_tricks
from peek.entropy import HIGH, SMALLEST_PART, measure
from peek.identify import identify
from peek.indicators import Indicator, defang, find_indicators
from peek.kinds import KINDS, Kind
from peek.pe import Program, read_program
from peek.rules import find_rules
from peek.score import MAXIMUM, Score, rate
from peek.strings import MOST as MOST_STRINGS
from peek.strings import Text, find_strings
from peek.tricks import find_tricks, shorten

# SHA-256 is the name of a file. MD5 and SHA-1 are broken: two different files can have the same
# one. But old lists and search engines for malware still use them.
HASHES = ("md5", "sha1", "sha256")
BEGINNING = 16  # as many bytes as one line of a hex editor
MOST_ROWS = 20  # of sections or libraries in the text. The JSON has all of them
LONGEST_ROW = 1000  # a hostile file can have a function with a name of 40 MB
# The order in the text, and how many rows. Signed programs have many addresses in certificates.
INDICATOR_ROWS = {"url": 10, "ip": 10, "registry": 10, "path": 10, "certificate_url": 3}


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
    elf: LinuxProgram | None
    capabilities: list[Capability]
    indicators: list[Indicator]
    strings: list[Text] | None  # None if nobody asked for them
    findings: list[Finding]
    problems: list[str]  # what could not be read. Then the report is not complete

    @property
    def score(self) -> Score:
        return rate(self.findings, self.capabilities, complete=not self.problems)


def examine(file: str, name: str | None, data: bytes, shortest: int | None = None) -> Report:
    """Look at everything. With ``shortest``, the report also has all texts of this length."""
    kinds = identify(data)
    entropy, parts = measure(data)
    findings = find_disguises(name, kinds)
    capabilities = []
    program, problems = read_program(data) if KINDS["pe"] in kinds else (None, [])
    if program:
        findings += find_tricks(program)
        functions = [name for entry in program.imports for name in entry.functions]
        capabilities += find_capabilities(functions, WINDOWS)
    linux_program = None
    if KINDS["elf"] in kinds:
        linux_program, more_problems = read_elf(data)
        problems += more_problems
    if linux_program:
        findings += find_elf_tricks(linux_program)
        capabilities += find_capabilities(linux_program.imports, LINUX)
    more_findings, more_problems = find_rules(data)
    findings += more_findings
    problems += more_problems
    indicators, more_problems = find_indicators(data)
    problems += more_problems
    strings = None
    if shortest is not None:
        strings, more_problems = find_strings(data, shortest)
        problems += more_problems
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
        elf=linux_program,
        capabilities=capabilities,
        indicators=indicators,
        strings=strings,
        findings=findings,
        problems=problems,
    )


def as_text(report: Report) -> str:
    lines = [report.file, *(f"  {label:<16}  {value}" for label, value in describe(report))]
    return "\n".join(printable(line) for line in lines) + "\n"


def describe(report: Report, most_strings: int = MOST_STRINGS) -> list[tuple[str, str]]:
    """Return the report as rows for a person. No address in them can be opened with a click."""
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
    if report.elf:
        rows += _describe_linux_program(report.elf)
    for can in report.capabilities:
        rows.append(("can", f"{can.action}: {shorten(can.functions, 8)} ({can.technique})"))
    for kind, most in INDICATOR_ROWS.items():
        same = [found for found in report.indicators if found.kind == kind]
        rows += _cut([(kind.replace("_", " "), _place(it, it.value)) for it in same], most)
    strings = [("string", _place(found, found.text)) for found in report.strings or []]
    rows += _cut(strings, most_strings)
    rows += [(found.rule, f"{found.evidence} ({found.technique})") for found in report.findings]
    rows += [("problem", problem) for problem in report.problems]
    rows.append(("score", _explain_score(report.score)))
    # This is for all rows, because the name of a library can also be an address.
    return [(label, make_harmless(value)) for label, value in rows]


def make_harmless(text: str) -> str:
    """Somebody will copy the report into a chat or a mail. There, no click may open anything."""
    if len(text) > LONGEST_ROW:
        text = f"{text[:LONGEST_ROW]} ... too long, see --format json"
    return defang(text)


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
            "elf": asdict(report.elf) if report.elf else None,
            "capabilities": [asdict(can) for can in report.capabilities],
            # These are not defanged. A program that blocks addresses needs the real ones.
            "indicators": [asdict(found) for found in report.indicators],
            "strings": report.strings and [asdict(found) for found in report.strings],
            "findings": [asdict(found) for found in report.findings],
            "problems": report.problems,
            "score": asdict(report.score),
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


def _explain_score(score: Score) -> str:
    reasons = ", ".join(f"{reason.points} {reason.name}" for reason in score.reasons)
    if not score.complete:
        text = f"at least {score.points} of {MAXIMUM}, {score.level}"
        return text + (f": {reasons}" if reasons else ". A part of the file was not read")
    if not reasons:
        return f"0 of {MAXIMUM}, nothing found. This does not mean that the file is harmless"
    return f"{score.points} of {MAXIMUM}, {score.level}: {reasons}"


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


def _describe_linux_program(program: LinuxProgram) -> list[tuple[str, str]]:
    rows = [("program", f"{program.role}, {program.machine}")]
    if program.loader:
        rows.append(("loader", program.loader))
    where = f"0x{program.entry_point:x}, rights {program.entry_rights}"
    rows.append(("starts at", where if program.entry_point else "nowhere"))
    rows += _cut(
        [
            (
                "segment",
                f"0x{segment.address:<12x}  {segment.rights}  entropy {segment.entropy:.2f}  "
                f"{segment.size:>11,} bytes, {segment.memory:,} in the memory"
                + (f", {segment.high:.0%} random" if segment.high else ""),
            )
            for segment in program.segments
        ]
    )
    rows += _cut([("library", name) for name in program.libraries])
    rows += _cut([("library folder", path) for path in program.search_paths])
    for label, names in (("imports", program.imports), ("exports", program.exports)):
        if names:
            rows.append((label, f"{len(names):,}: {shorten(names, 8)}"))
    rows.append(("symbols", f"{program.symbols:,}" if program.symbols else "none (stripped)"))
    if hardening := program.hardening:
        answers = {True: "yes", False: "no", None: "unknown"}
        # Not "no": small programs do not need one, and Go and Rust normally do not use it.
        canary = {True: "yes", False: "not found", None: "unknown"}[hardening.canary]
        rows.append(
            (
                "hardening",
                f"PIE {answers[hardening.pie]}, NX {answers[hardening.nx]}, "
                f"RELRO {hardening.relro}, canary {canary}",
            )
        )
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


def _place(found: Indicator | Text, text: str) -> str:
    return f"0x{found.offset:<9x} {found.encoding:<6}  {text}"


def _cut(rows: list[tuple[str, str]], most: int = MOST_ROWS) -> list[tuple[str, str]]:
    more = len(rows) - most
    if more <= 0:
        return rows
    return [*rows[:most], (rows[0][0], f"and {more:,} more, see --format json")]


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
