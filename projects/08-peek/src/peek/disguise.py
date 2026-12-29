"""Find signs that a file pretends to be something else.

Each finding says what is there, and not that the file is evil. Some honest files do this too.
"""

from __future__ import annotations

from dataclasses import dataclass

from peek.kinds import KINDS, Kind

# These characters change the direction of the text after them, for Arabic, Hebrew or Urdu.
# "photo\u202egnp.exe" is an .exe, but the screen shows "photoexe.png".
DIRECTION = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])

# Windows can run these.
RUNNABLE = {
    *("exe", "scr", "com", "pif", "cpl", "msi", "lnk", "chm", "jar"),
    *("bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1"),
}
# And these are the harmless names that people expect.
HARMLESS = {
    *("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv", "htm", "html"),
    *("jpg", "jpeg", "png", "gif", "svg", "mp3", "mp4", "zip"),
}


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    technique: str  # the number in MITRE ATT&CK
    evidence: str


def find_disguises(name: str | None, kinds: list[Kind]) -> list[Finding]:
    """Compare the name with the content. The name is None for standard input."""
    findings = []
    if len(kinds) > 1:
        what = ", and it is also: ".join(kind.description for kind in kinds)
        findings.append(Finding("two_formats", "T1036.008", f"this is: {what}"))
    if name is None:
        return findings

    logical = name.translate(DIRECTION)
    if logical != name:
        evidence = f"hidden characters change the order of the letters. Without them: {logical}"
        findings.append(Finding("reversed_name", "T1036.002", evidence))

    stem, extension = _split(logical.lower())
    if extension in RUNNABLE and (looks_like := _split(stem)[1]) in HARMLESS:
        evidence = f"Windows hides .{extension}, so the name seems to end in .{looks_like}"
        findings.append(Finding("hidden_extension", "T1036.007", evidence))

    promised = [kind for kind in KINDS.values() if extension in kind.extensions]
    # An empty file is not a disguise. It is often there only for its name, like __init__.py.
    if promised and KINDS["empty"] not in kinds and not set(promised) & set(kinds):
        what = " or ".join(kind.description for kind in promised)
        evidence = f".{extension} means {what}, but this is: {kinds[0].description}"
        findings.append(Finding("wrong_extension", "T1036.008", evidence))
    return findings


def _split(name: str) -> tuple[str, str]:
    """Return the name without its ending, and the ending without the dot."""
    # Windows ignores dots and spaces at the end. And in "a.pdf          .exe", the spaces push the
    # real ending out of the window.
    stem, dot, extension = name.rstrip(" .").rpartition(".")
    return (stem, extension) if dot else (extension, "")
