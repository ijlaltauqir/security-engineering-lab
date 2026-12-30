"""Build harmless files in code. All that the programs in them can do is to end at once.

python tests/samples.py FOLDER     writes the files of the README
"""

import hashlib
import io
import random
import struct
import sys
import zipfile
from pathlib import Path

from linux_samples import elf

RETURN = b"\xc3"  # the machine code for "go back". It ends the program at once
RIGHTS = {"r": 0x4000_0000, "w": 0x8000_0000, "x": 0x2000_0000}


def pe(code=RETURN, **options):
    """A Windows program with one section, or with the sections in the options."""
    return windows_program([(".text", "r-x", code)], **options)


def windows_program(
    sections,
    *,
    imports=None,
    delayed=None,
    bits=64,
    machine=None,
    library=False,
    subsystem=3,
    timestamp=1_700_000_000,
    entry=0x1000,
    tables=None,  # number: (address, size)
    promised=None,  # how many sections the header says that there are
    header_at=64,
):
    """Each section is (name, rights, content), or with a fourth value, its size in the memory.

    Windows puts the first section at 0x1000 in the memory, the next one at 0x2000, and so on.
    """
    tables = dict(tables or {})
    sections = list(sections)
    for number, wanted in ((1, imports), (13, delayed)):
        if wanted:
            address = _next_address(sections)
            content = _import_table(wanted, address, bits, delayed=number == 13)
            sections.append((".idata" if number == 1 else ".didat", "rw-", content))
            tables[number] = (address, len(content))

    headers, contents = b"", b""
    address = 0x1000
    start = _round(header_at + 24 + 240 + 40 * len(sections), 0x200)
    for name, rights, content, *memory in sections:
        memory = memory[0] if memory else len(content)
        content = content.ljust(_round(len(content), 0x200), b"\0")
        flags = sum(RIGHTS[right] for right in rights if right != "-")
        headers += struct.pack(
            "<8sIIIIIIHHI",
            *(name.encode("latin-1"), memory, address, len(content)),
            *(start + len(contents), 0, 0, 0, 0, flags),
        )
        contents += content
        address += _round(max(memory, len(content), 1), 0x1000)

    wide = bits == 64
    optional = struct.pack(
        "<HBBIIIII" + ("Q" if wide else "II"),
        *(0x20B if wide else 0x10B, 14, 0, 0, 0, 0, entry, 0x1000),
        *([0x1_4000_0000] if wide else [0, 0x40_0000]),
    )
    optional += struct.pack(
        "<IIHHHHHHIIIIHH" + ("QQQQ" if wide else "IIII") + "II",
        *(0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, address, start, 0, subsystem, 0x8160),
        *(0x10_0000, 0x1000, 0x10_0000, 0x1000, 0, 16),
    )
    for number in range(16):
        optional += struct.pack("<II", *tables.get(number, (0, 0)))

    dos = b"MZ".ljust(60, b"\0") + struct.pack("<I", header_at)
    coff = struct.pack(
        "<HHIIIHH",
        machine or (0x8664 if wide else 0x014C),
        len(sections) if promised is None else promised,
        *(timestamp, 0, 0, len(optional), 0x2022 if library else 0x0023),
    )
    start_of_file = dos.ljust(header_at, b"\0") + b"PE\0\0" + coff + optional + headers
    return start_of_file.ljust(start, b"\0") + contents


def signed(program, *, fingerprint=None, hidden=b""):
    """Put a block at the end that looks like a signature. There is no real certificate in it."""
    program += bytes(-len(program) % 8)
    header = struct.unpack_from("<I", program, 60)[0] + 24
    table = header + (112 if program[header : header + 2] == b"\x0b\x02" else 96) + 4 * 8
    # Windows leaves these three places out: the checksum, this table, and the signature itself.
    parts = program[: header + 64], program[header + 68 : table], program[table + 8 :]
    fingerprint = fingerprint or hashlib.sha256(b"".join(parts)).digest()

    # 0x30 is a list in the format of certificates, and 0x82: its length has two bytes.
    content = b"certificate of nobody" * 10 + fingerprint
    block = b"\x30\x82" + struct.pack(">H", len(content)) + content + hidden
    block += bytes(-len(block) % 8)
    block = struct.pack("<IHH", len(block) + 8, 0x0200, 2) + block
    where = struct.pack("<II", len(program), len(block))
    return program[:table] + where + program[table + 8 :] + block


def _import_table(libraries, address, bits, *, delayed):
    """Write three things: a list of libraries, for each one a list of functions, and all names."""
    size, first_bit = (8, 1 << 63) if bits == 64 else (4, 1 << 31)
    row = 32 if delayed else 20
    lists_at = row * (len(libraries) + 1)
    names_at = lists_at + sum(size * (len(names) + 1) for names in libraries.values())
    rows = lists = names = b""
    for library, functions in libraries.items():
        library_at = address + names_at + len(names)
        list_at = address + lists_at + len(lists)
        names += library.encode("latin-1") + b"\0"
        if delayed:
            rows += struct.pack("<8I", 1, library_at, 0, list_at, list_at, 0, 0, 0)
        else:
            rows += struct.pack("<5I", list_at, 0, 0, library_at, list_at)
        for function in functions:
            if isinstance(function, int):  # only a number, and no name
                value = first_bit | function
            else:
                value = address + names_at + len(names)
                names += b"\0\0" + function.encode("latin-1") + b"\0"
            lists += value.to_bytes(size, "little")
        lists += bytes(size)
    return rows + bytes(row) + lists + names


def _next_address(sections):
    sizes = [max(len(content), *memory, 1) for _, _, content, *memory in sections]
    return 0x1000 + sum(_round(size, 0x1000) for size in sizes)


def _round(size, step):
    return -(-size // step) * step


def zip_of(*names, comment=b"", content=b"x"):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.comment = comment
        for name in names:
            # ZipInfo without a time is always 1980, so the same names give the same hash.
            archive.writestr(zipfile.ZipInfo(name), content)
    return stream.getvalue()


def certificate(url, *, tag=b"\x86", size=None, behind=b"0C\x06\x08"):
    """The part of a certificate with a URL: a mark, the length, the URL, and then the next part."""
    size = len(url) if size is None else size
    return b"0\x25" + tag + bytes([size]) + url.encode() + behind


def dice(count):
    """Random bytes, but the same ones in every run."""
    return random.Random(8).randbytes(count)  # noqa: S311  this is not for a secret


GIF = b"GIF89a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x01D\0;"  # one pixel
PDF = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"

# What a program for a remote attacker often has in it. Here, nothing uses these texts. The first
# one is ASCII, and the others are UTF-16.
TEXTS = b"C:\\Users\\dev\\loader\\Release\\loader.pdb\0\0" + "\0".join(
    [
        "http://updates.example.com/gate.php?id=%s",
        "192.0.2.7:4444",
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"%APPDATA%\service.exe",
        "4.0.0.0",
    ]
).encode("utf-16-le")

COMMAND = "vssadmin.exe Delete Shadows /All /Quiet".encode("utf-16-le")

DEMO = {
    # It looks like a packed program: an empty place for code, random bytes, and few imports. Then
    # many zeros, to make the entropy of the whole file small.
    "invoice.pdf.exe": windows_program(
        [("CODE0", "rwx", b"", 90_000), ("CODE1", "rwx", RETURN + dice(20_000))],
        imports={"KERNEL32.dll": ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]},
        entry=0x17000,
    )
    + bytes(140_000),
    # The signature is for another program.
    "update.exe": signed(
        windows_program(
            [(".text", "r-x", RETURN), (".data", "rw-", b"harmless")],
            imports={"KERNEL32.dll": ["ExitProcess"], "WS2_32.dll": [4, 115]},
            bits=32,
            subsystem=2,
        ),
        fingerprint=bytes(32),
    ),
    # It has the functions and the texts of a trojan, but it uses none of them.
    "service.exe": windows_program(
        [(".text", "r-x", RETURN), (".rdata", "r--", TEXTS + b"\0\0" + COMMAND)],
        imports={
            "KERNEL32.dll": ["OpenProcess", "WriteProcessMemory", "CreateRemoteThread"],
            "USER32.dll": ["OpenClipboard", "GetClipboardData"],
            "ADVAPI32.dll": ["RegSetValueExW"],
            "WS2_32.dll": [4, 115],
        },
    ),
    "cat.gif": GIF + zip_of("META-INF/MANIFEST.MF", "Main.class"),
    "photo_\u202egnp.scr": pe(),
    # The list of sections shows one harmless function. Linux uses another list.
    "backup": elf(
        imports=["socket", "connect", "execve"],
        shown=(["libc.so.6"], ["puts"]),
        stack="rwx",
    ),
    "notes.txt": b"Nothing to see here.\n",
}

if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir()
    for name, content in DEMO.items():
        (folder / name).write_bytes(content)
