"""The formats that peek knows: their first bytes and the usual endings of their names.

The list has what attackers send, and what they pretend to send.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Kind:
    name: str
    description: str
    # Only endings with one clear meaning. A name that ends in ".bin" promises nothing.
    extensions: frozenset[str]
    compressed: bool  # a high entropy is normal


def _kind(name: str, description: str, extensions: str = "", *, compressed: bool = False) -> Kind:
    return Kind(name, description, frozenset(extensions.split()), compressed)


# The content of a script for Windows is only text. So here, only the name says what it is.
_TEXT = (
    "txt log csv tsv json md ini cfg conf yml yaml toml html htm hta xhtml svg xml css php "
    "sh bash py pl rb js jse vbs vbe wsf ps1 psm1 bat cmd"
)

_ALL = (
    _kind("pe", "Windows program or library", "exe dll sys scr cpl ocx com drv efi mui pyd xll"),
    _kind("dos", "DOS program, or a damaged Windows program", "exe com sys"),
    _kind("elf", "Linux program or library", "elf so o ko axf appimage"),
    _kind("macho", "macOS program or library", "dylib so o"),
    _kind("class", "Java class", "class"),
    _kind("dex", "Android code", "dex"),
    _kind("wasm", "WebAssembly module", "wasm"),
    _kind("lnk", "Windows shortcut, which can start any program", "lnk"),
    _kind("chm", "Windows help file, which can have scripts", "chm", compressed=True),
    _kind("onenote", "OneNote notebook, which can have files in it", "one"),
    _kind("ole", "old Office document or Windows installer", "doc dot xls xlt ppt pps msi msp msg"),
    _kind(
        "ooxml",
        "Office document, or another package of the same format",
        "docx docm dotx dotm xlsx xlsm xlsb xltx xltm xlam pptx pptm ppsx ppsm potx "
        "nupkg vsix msix appx zip",
        compressed=True,
    ),
    _kind("rtf", "RTF document", "rtf doc"),
    _kind("pdf", "PDF document", "pdf", compressed=True),
    _kind("jar", "Java program", "jar war ear zip", compressed=True),
    _kind("apk", "Android app", "apk zip", compressed=True),
    _kind("zip", "ZIP archive", "zip jar whl odt ods odp epub xpi", compressed=True),
    _kind("gzip", "gzip archive", "gz tgz svgz", compressed=True),
    _kind("bzip2", "bzip2 archive", "bz2 tbz tbz2", compressed=True),
    _kind("xz", "xz archive", "xz txz", compressed=True),
    _kind("zstd", "Zstandard archive", "zst", compressed=True),
    _kind("7z", "7-Zip archive", "7z", compressed=True),
    _kind("rar", "RAR archive", "rar", compressed=True),
    _kind("cab", "Windows cabinet archive", "cab", compressed=True),
    _kind("rpm", "RPM package", "rpm", compressed=True),
    _kind("ar", "Debian package or static library", "deb udeb a lib", compressed=True),
    _kind("tar", "tar archive", "tar"),
    _kind("iso", "CD image, which Windows opens like a folder", "iso"),
    _kind("png", "PNG picture", "png", compressed=True),
    _kind("jpeg", "JPEG picture", "jpg jpeg jpe jfif", compressed=True),
    _kind("gif", "GIF picture", "gif", compressed=True),
    _kind("riff", "sound, video or WebP picture", "wav avi webp", compressed=True),
    _kind("mp4", "MP4 video, sound or HEIC picture", "mp4 m4a m4v heic avif", compressed=True),
    _kind("sqlite", "SQLite database", "sqlite sqlite3"),
    _kind("script", "script with a #! line", _TEXT),
    _kind("markup", "web page, SVG picture or XML", _TEXT),
    _kind("text", "text", _TEXT),
    _kind("empty", "empty file"),
    _kind("unknown", "unknown data"),
)
KINDS = {kind.name: kind for kind in _ALL}

# Position, the bytes that must be there, and the kind. Formats that need more than this are in
# identify.py.
SIGNATURES = (
    (0, b"\x7fELF", "elf"),
    (0, b"\xfe\xed\xfa\xce", "macho"),  # 32 bit. The next line is the same for 64 bit
    (0, b"\xfe\xed\xfa\xcf", "macho"),
    (0, b"\xce\xfa\xed\xfe", "macho"),  # both again in the other byte order
    (0, b"\xcf\xfa\xed\xfe", "macho"),
    (0, b"dex\n0", "dex"),
    (0, b"\0asm", "wasm"),
    (0, bytes.fromhex("4c000000 01140200 00000000 c0000000 00000046"), "lnk"),
    (0, b"ITSF", "chm"),
    (0, bytes.fromhex("e4525c7b 8cd8a74d aeb15378 d02996d3"), "onenote"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (0, rb"{\rt", "rtf"),  # not {\rtf1: Word also opens "{\rtxyz", and malware uses this
    (0, b"\x1f\x8b\x08", "gzip"),
    (0, b"\xfd7zXZ\0", "xz"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"MSCF\0\0\0\0", "cab"),
    (0, b"\xed\xab\xee\xdb", "rpm"),
    (0, b"!<arch>\n", "ar"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"RIFF", "riff"),
    (0, b"SQLite format 3\0", "sqlite"),
    (4, b"1AY&SY", "bzip2"),
    (4, b"ftyp", "mp4"),
    (257, b"ustar", "tar"),
    (32_769, b"CD001", "iso"),
)
