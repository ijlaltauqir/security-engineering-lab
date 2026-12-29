"""Put everything about one file together, and write it as text or JSON."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from peek.disguise import Finding, find_disguises
from peek.entropy import HIGH, SMALLEST_PART, measure
from peek.identify import identify
from peek.kinds import Kind

# SHA-256 is the name of a file. MD5 and SHA-1 are broken: two different files can have the same
# one. But old lists and search engines for malware still use them.
HASHES = ("md5", "sha1", "sha256")
BEGINNING = 16  # as many bytes as one line of a hex editor


@dataclass(frozen=True, slots=True)
class Report:
    file: str
    size: int
    hashes: dict[str, str]
    kinds: list[Kind]
    begins: bytes
    entropy: float
    parts: list[float]  # the entropy of up to 64 equal parts
    findings: list[Finding]


def examine(file: str, name: str | None, data: bytes) -> Report:
    kinds = identify(data)
    entropy, parts = measure(data)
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
        findings=find_disguises(name, kinds),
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
    rows += [(found.rule, f"{found.evidence} ({found.technique})") for found in report.findings]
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
            "findings": [asdict(found) for found in report.findings],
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
