"""Say what a file is. Only the content counts here, because the sender chose the name."""

from __future__ import annotations

import re
from collections.abc import Iterator
from struct import unpack_from

from peek.kinds import KINDS, SIGNATURES, Kind

ZIP_FILE, ZIP_ENTRY, ZIP_END = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"
ZIP64_END = b"PK\x06\x06"
LONGEST_ZIP_END = 22 + 65_535  # with the longest comment

# Many formats are a ZIP archive with special names in it.
ZIP_FORMATS = {
    b"[content_types].xml": "ooxml",
    b"androidmanifest.xml": "apk",
    b"meta-inf/manifest.mf": "jar",
}

BYTE_ORDER_MARK = rb"(?:\xef\xbb\xbf)?"
MARKUP = re.compile(
    BYTE_ORDER_MARK + rb"\s*<(?:!doctype|!--|\?xml|html|head|body|script|svg)", re.IGNORECASE
)
SCRIPT = re.compile(rb"#![ \t]*/")

# Rare in a text. The others are for line ends, tabs, and colours in a terminal.
CONTROL = bytes([*range(1, 7), *range(14, 27), *range(28, 32), 127])


def identify(data: bytes) -> list[Kind]:
    """Return every format that this file has. The list is never empty.

    One file can be two things at once: a picture is read from its beginning and a ZIP archive
    from its end. A mail filter sees the picture, and Java starts the program behind it.
    """
    names = _find_program(data) + _find_script(data)
    names += [name for start, magic, name in SIGNATURES if data.startswith(magic, start)]
    names += _find_zip(data) + _find_pdf(data)
    if "ole" in names:
        # Old Office files keep their colours in a small package of the new format. This is normal.
        names = [name for name in names if name != "ooxml"]
    if not names:
        names = ["empty" if not data else "text" if _is_text(data) else "unknown"]
    return [KINDS[name] for name in dict.fromkeys(names)]


def _find_program(data: bytes) -> list[str]:
    if data.startswith(b"MZ"):
        # A Windows program begins with a small DOS program, and byte 60 says where the real one is.
        if len(data) >= 64 and data.startswith(b"PE\0\0", unpack_from("<I", data, 60)[0]):
            return ["pe"]
        return ["dos"]
    if data.startswith(b"\xca\xfe\xba\xbe") and len(data) >= 8:
        # Java and Apple use the same magic number. Then comes the Java version, 45 or more, or
        # the number of programs in the file, which is never so large.
        return ["class" if unpack_from(">I", data, 4)[0] >= 45 else "macho"]
    return []


def _find_script(data: bytes) -> list[str]:
    if SCRIPT.match(data):
        return ["script"]
    return ["markup"] if MARKUP.match(data) else []


def _find_zip(data: bytes) -> list[str]:
    """Find a ZIP archive from its end, as other programs do. So anything can be in front of it."""
    end = len(data)
    while (end := data.rfind(ZIP_END, max(0, len(data) - LONGEST_ZIP_END), end)) != -1:
        start = _zip_list(data, end)
        # Anybody can write these four letters. There must also be a list of files where it says.
        if start >= 0 and data.startswith(ZIP_ENTRY, start):
            special = {ZIP_FORMATS.get(name.lower()) for name in _zip_names(data, start)} - {None}
            if "apk" in special:
                special.discard("jar")  # an Android app always has this file too
            return sorted(special) or ["zip"]
    # An empty archive, or its end is cut off. Some programs repair this, so it is still a ZIP.
    return ["zip"] if data.startswith((ZIP_FILE, ZIP_END)) else []


def _zip_list(data: bytes, end: int) -> int:
    """Return where the list of all files begins. It ends where the record at ``end`` begins."""
    # More than 65,535 files need a second record of 56 bytes, and 20 bytes that point to it.
    end64 = end - 76
    if end64 >= 0 and data.startswith(ZIP64_END, end64):
        return end64 - unpack_from("<Q", data, end64 + 40)[0]
    return end - unpack_from("<I", data, end + 12)[0] if end + 22 <= len(data) else -1


def _zip_names(data: bytes, start: int) -> Iterator[bytes]:
    # The module zipfile keeps all entries in memory. A hostile file can have millions of them.
    while data.startswith(ZIP_ENTRY, start) and start + 46 <= len(data):
        name, extra, comment = unpack_from("<HHH", data, start + 28)
        yield data[start + 46 : start + 46 + name]
        start += 46 + name + extra + comment


def _find_pdf(data: bytes) -> list[str]:
    # Readers also open a PDF with up to 1,024 other bytes in front of it.
    start = data.find(b"%PDF-", 0, 1024 + 5)
    # A tar archive with a PDF in it looks the same. But there, the PDF does not end at the end.
    if start == 0 or (start > 0 and b"%%EOF" in data[-1024:]):
        return ["pdf"]
    return []


def _is_text(data: bytes) -> bool:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16, for example from PowerShell
        try:
            data = data.decode("utf-16").encode()
        except UnicodeError:
            return False
    if b"\0" in data:
        return False
    # Not only UTF-8, because old Windows files have other encodings. And JavaScript for browsers
    # often has a few control characters. In random data, every tenth byte is one.
    return (len(data) - len(data.translate(None, CONTROL))) * 100 <= len(data)
