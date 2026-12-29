"""Build harmless files in code. None of them can run, because there is no program in them.

python tests/samples.py FOLDER     writes the files of the README
"""

import io
import random
import struct
import sys
import zipfile
from pathlib import Path


def pe(body=b"", header_at=64):
    """The first headers of a Windows program. It has no sections, so Windows refuses to run it."""
    dos = b"MZ".ljust(60, b"\0") + struct.pack("<I", header_at)
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0, 0x22)
    return dos.ljust(header_at, b"\0") + b"PE\0\0" + coff + body


def zip_of(*names, comment=b"", content=b"x"):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.comment = comment
        for name in names:
            # ZipInfo without a time is always 1980, so the same names give the same hash.
            archive.writestr(zipfile.ZipInfo(name), content)
    return stream.getvalue()


def dice(count):
    """Random bytes, but the same ones in every run."""
    return random.Random(8).randbytes(count)  # noqa: S311  this is not for a secret


GIF = b"GIF89a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x01D\0;"  # one pixel
PDF = b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"

DEMO = {
    # Encrypted data and then many zeros, to make the entropy of the whole file small.
    "invoice.pdf.exe": pe(dice(20_000) + bytes(140_000)),
    "cat.gif": GIF + zip_of("META-INF/MANIFEST.MF", "Main.class"),
    "photo_\u202egnp.scr": pe(),
    "notes.txt": b"Nothing to see here.\n",
}

if __name__ == "__main__":
    folder = Path(sys.argv[1])
    folder.mkdir()
    for name, content in DEMO.items():
        (folder / name).write_bytes(content)
