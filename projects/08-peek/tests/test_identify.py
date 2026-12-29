import bz2
import gzip
import io
import lzma
import random
import sqlite3
import struct
import tarfile
import zipfile

import pytest
from samples import GIF, PDF, dice, pe, zip_of

from peek.identify import identify
from peek.kinds import KINDS, SIGNATURES


def names(data):
    return [kind.name for kind in identify(data)]


def tar_of(name, content):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (pe(), "pe"),
        (b"\x7fELF\x02\x01\x01" + bytes(57), "elf"),
        (b"\xcf\xfa\xed\xfe\x07\0\0\x01", "macho"),
        (b"\xce\xfa\xed\xfe\x07\0\0\0", "macho"),
        (b"\xfe\xed\xfa\xce\0\0\0\x12", "macho"),
        (b"\xfe\xed\xfa\xcf\x01\0\0\x12", "macho"),
        (b"dex\n035\0", "dex"),
        (b"\0asm\x01\0\0\0", "wasm"),
        (bytes.fromhex("4c0000000114020000000000c000000000000046") + bytes(56), "lnk"),
        (b"ITSF\x03\0\0\0", "chm"),
        (bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3"), "onenote"),
        (bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504), "ole"),
        (b"{\\rtf1\\ansi hello}", "rtf"),
        (b"{\\rtxyz hello}", "rtf"),  # Word opens this too
        (PDF, "pdf"),
        (gzip.compress(b"hello"), "gzip"),
        (bz2.compress(b"hello"), "bzip2"),
        (lzma.compress(b"hello"), "xz"),
        (b"\x28\xb5\x2f\xfd\x04\0", "zstd"),
        (b"7z\xbc\xaf\x27\x1c\0\x04", "7z"),
        (b"Rar!\x1a\x07\x01\0", "rar"),
        (b"MSCF\0\0\0\0\x2c\0\0\0", "cab"),
        (b"\xed\xab\xee\xdb\x03\0", "rpm"),
        (b"!<arch>\ndebian-binary   ", "ar"),
        (tar_of("a", b"x"), "tar"),
        (bytes(32_769) + b"CD001\x01", "iso"),
        (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "png"),
        (b"\xff\xd8\xff\xe0\0\x10JFIF\0", "jpeg"),
        (GIF, "gif"),
        (GIF.replace(b"89a", b"87a"), "gif"),
        (b"RIFF\x24\0\0\0WAVEfmt ", "riff"),
        (b"\0\0\0\x18ftypmp42", "mp4"),
    ],
)
def test_one_file_of_every_format(data, expected):
    assert names(data) == [expected]


def test_a_real_database(tmp_path):
    connection = sqlite3.connect(tmp_path / "a")
    connection.execute("CREATE TABLE a (b)")
    connection.close()
    assert names((tmp_path / "a").read_bytes()) == ["sqlite"]


@pytest.mark.parametrize(("start", "magic", "name"), SIGNATURES)
def test_every_signature_must_be_complete_and_in_its_place(start, magic, name):
    content = bytes(start) + magic
    assert name in names(content)
    assert name not in names(content[:-1])
    assert name not in names(b"\0" + content)
    assert name in KINDS


def test_position_0_comes_first():
    # The report calls the first one "type" and the others "also".
    positions = [start for start, _, _ in SIGNATURES]
    assert positions == sorted(positions)


# Programs


def test_a_program_with_a_damaged_header_is_not_called_a_windows_program():
    outside = b"MZ".ljust(60, b"\0") + b"\xff\xff\xff\xff"
    assert names(outside) == ["dos"]
    assert names(pe().replace(b"PE\0\0", b"PF\0\0")) == ["dos"]


@pytest.mark.parametrize("length", [2, 59, 60, 63, 64, 67])
def test_a_program_that_is_cut_off(length):
    assert names(pe()[:length]) == ["dos"]


def test_the_windows_header_can_be_far_away():
    # Some malware puts it at the end, because a simple scanner looks only at the beginning.
    assert names(pe(header_at=1_000_000)) == ["pe"]


@pytest.mark.parametrize(
    ("number", "expected"), [(2, "macho"), (44, "macho"), (45, "class"), (65, "class")]
)
def test_java_and_apple_have_the_same_magic_number(number, expected):
    assert names(b"\xca\xfe\xba\xbe" + struct.pack(">I", number)) == [expected]
    assert names(b"\xca\xfe\xba\xbe" + struct.pack(">I", number)[:3]) == ["unknown"]


# ZIP


@pytest.mark.parametrize(
    ("inside", "expected"),
    [
        (["a.txt"], "zip"),
        (["[Content_Types].xml", "word/document.xml"], "ooxml"),
        (["word/document.xml", "[content_types].XML"], "ooxml"),
        (["META-INF/MANIFEST.MF", "Main.class"], "jar"),
        (["AndroidManifest.xml", "META-INF/MANIFEST.MF", "classes.dex"], "apk"),
        (["copy/[Content_Types].xml"], "zip"),
    ],
)
def test_the_names_in_a_zip_say_what_it_is(inside, expected):
    assert names(zip_of(*inside)) == [expected]


def test_the_last_of_many_names_counts_too():
    many = [f"{number}.txt" for number in range(3000)]
    assert names(zip_of(*many, "META-INF/MANIFEST.MF")) == ["jar"]


def test_a_zip_with_a_comment():
    assert names(zip_of("META-INF/MANIFEST.MF", comment=b"c" * 65_535)) == ["jar"]


def test_an_empty_zip():
    assert names(zip_of()) == ["zip"]


@pytest.mark.parametrize("length", [4, 40, -1, -22])
def test_a_zip_without_its_end_is_still_a_zip(length):
    # Word can repair such a document, so attackers send damaged ones to blind a scanner.
    assert names(zip_of("META-INF/MANIFEST.MF")[:length]) == ["zip"]


@pytest.mark.parametrize("front", [b"", b"\xff\xd8\xff" + bytes(5000)])
def test_the_long_format_for_many_files(monkeypatch, front):
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 0)
    archive = zip_of("META-INF/MANIFEST.MF")
    assert b"PK\x06\x06" in archive
    assert names(front + archive)[-1] == "jar"


@pytest.mark.parametrize("size", [0, 45, 2**32 - 1])
def test_a_wrong_size_in_a_zip(size):
    archive = bytearray(zip_of("META-INF/MANIFEST.MF"))
    archive[-10:-6] = struct.pack("<I", size)
    assert names(bytes(archive)) == ["zip"]


@pytest.mark.parametrize("size", [0, 2**64 - 1])
def test_a_wrong_size_in_the_long_format(monkeypatch, size):
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 0)
    archive = bytearray(zip_of("META-INF/MANIFEST.MF"))
    record = archive.rindex(b"PK\x06\x06")
    archive[record + 40 : record + 48] = struct.pack("<Q", size)
    assert names(bytes(archive)) == ["zip"]


def zip_end(size):
    return b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, size, 0, 0)


def test_a_list_of_files_that_is_cut_off():
    assert names(b"PK\x01\x02" + zip_end(4)) == ["zip"]


def test_a_list_of_files_that_would_begin_before_the_file():
    # In Python, -30 is a valid position: 30 bytes before the end.
    behind = zip_end(10 + 30) + b"PK\x01\x02".ljust(30, b"\0")
    assert names(bytes(10) + behind) == ["unknown"]


def test_a_long_record_that_would_begin_before_the_file():
    data = bytearray(60)
    data[31:53] = zip_end(0)
    data[60 - 45 : 60 - 41] = b"PK\x06\x06"  # 76 bytes in front of the end is position -45
    assert names(bytes(data)) == ["unknown"]


def test_entries_with_a_comment_and_extra_data():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        first = zipfile.ZipInfo("a.txt")
        first.comment, first.extra = b"a comment", struct.pack("<HH4s", 0xCAFE, 4, b"more")
        archive.writestr(first, b"")
        archive.writestr("META-INF/MANIFEST.MF", b"")
    assert names(stream.getvalue()) == ["jar"]


def test_only_the_list_of_files_counts():
    # What looks like an entry behind the list is not one.
    false = b"PK\x01\x02" + bytes(24) + struct.pack("<HHH", 20, 0, 0) + bytes(12)
    archive = zip_of("a.txt", comment=false + b"META-INF/MANIFEST.MF")
    assert names(archive) == ["zip"]


def test_a_false_end_does_not_hide_the_real_one():
    archive = zip_of("META-INF/MANIFEST.MF")
    assert names(archive + b"PK\x05\x06" + bytes(18)) == ["jar"]
    assert names(archive + b"PK\x05\x06") == ["jar"]


def test_the_letters_of_a_zip_alone_are_not_a_zip():
    # peek itself has them in its code. A text about ZIP has them too.
    assert names(b"A ZIP ends with PK\x05\x06.".ljust(300, b" ")) == ["text"]
    assert names(b"\0PK\x05\x06" + bytes(18)) == ["unknown"]


# Two things at once


@pytest.mark.parametrize(
    ("front", "first"),
    [
        (GIF, "gif"),
        (pe(), "pe"),
        (b"#!/bin/sh\nexit\n", "script"),
        (b"<html></html>", "markup"),
        (bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504), "ole"),
    ],
)
def test_a_program_behind_another_file(front, first):
    assert names(front + zip_of("META-INF/MANIFEST.MF")) == [first, "jar"]


def test_a_zip_that_is_two_kinds_of_zip():
    assert names(zip_of("[Content_Types].xml", "META-INF/MANIFEST.MF")) == ["jar", "ooxml"]


def test_old_office_files_have_a_small_package_inside():
    old = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504)
    package = zip_of("[Content_Types].xml", "theme/theme1.xml")
    assert names(old + package + bytes(512)) == ["ole"]
    # But this must not hide a program.
    both = zip_of("[Content_Types].xml", "META-INF/MANIFEST.MF")
    assert names(old + both) == ["ole", "jar"]


def test_an_empty_line_before_a_pdf():
    assert names(b"\n" + PDF) == ["pdf"]


@pytest.mark.parametrize(("more", "expected"), [(1018, ["gif", "pdf"]), (1019, ["gif"])])
def test_the_end_of_a_pdf_must_be_near_the_end(more, expected):
    assert names(GIF + PDF + bytes(more)) == expected


@pytest.mark.parametrize(("distance", "expected"), [(1024, ["gif", "pdf"]), (1025, ["gif"])])
def test_a_pdf_can_begin_a_little_later(distance, expected):
    assert names(GIF.ljust(distance, b"\0") + PDF) == expected


def test_an_archive_with_a_pdf_in_it_is_not_a_pdf():
    assert names(tar_of("a.pdf", PDF)) == ["tar"]


def test_a_pdf_without_its_end():
    assert names(PDF[:20]) == ["pdf"]


# Text


@pytest.mark.parametrize(
    "data",
    [
        b"a",
        b"\n",
        "سلام دنیا\r\n".encode(),
        "Grüße".encode("cp1252"),
        "Привет".encode("cp1251"),
        b"\x1b[31mred\x1b[0m\n\tfine\f",
        "Get-Date # 🙂".encode("utf-16"),
        b"\xfe\xff" + "Get-Date".encode("utf-16-be"),
        b"x" * 99 + b"\x01",  # JavaScript for browsers has a few of them
        b"# not a script\n",
        b"#! not a script either\n",
        b"a <html> in the middle",
        b"MZ"[:1],
    ],
)
def test_text(data):
    assert names(data) == ["text"]


@pytest.mark.parametrize(
    "data",
    [
        b"\0",
        b"x" * 10_000 + b"\0",
        b"x" * 98 + b"\x01",
        "no mark at the beginning".encode("utf-16-le"),
        b"\xff\xfe\0\xd8a\0",  # half of a pair
        b"\xff\xfea",  # half of a letter
        b"\xff\xfe" + bytes(10),
        b"\xff\xfe\x01\0\x02\0",
    ],
)
def test_not_text(data):
    assert names(data) == ["unknown"]


@pytest.mark.parametrize("control", [*range(1, 7), *range(14, 27), *range(28, 32), 127])
def test_many_control_characters_are_not_text(control):
    assert names(b"abc" + bytes([control])) == ["unknown"]


@pytest.mark.parametrize("control", [*range(7, 14), 27])
def test_these_control_characters_are_normal_in_a_text(control):
    assert names(b"abc" + bytes([control])) == ["text"]


def test_random_data_is_not_text():
    source = random.Random(1)  # noqa: S311  this is not for a secret
    # Without this, encrypted data would be called harmless text.
    assert [names(source.randbytes(200)) for _ in range(500)] == [["unknown"]] * 500


@pytest.mark.parametrize("data", [b"#!/bin/sh\n", b"#! /usr/bin/env python3\n", b"#!\t/bin/sh"])
def test_scripts(data):
    assert names(data) == ["script"]


@pytest.mark.parametrize(
    "data",
    [
        b"<!DOCTYPE html>",
        b"<HTML>",
        b"\xef\xbb\xbf<?xml version='1.0'?>",
        b" " * 5000 + b"\r\n<script>alert(1)</script>",
        b"<svg onload=alert(1)>",
        b"<!-- hello --><p>",
        b"<head>",
        b"<body>",
    ],
)
def test_markup(data):
    assert names(data) == ["markup"]


def test_an_empty_file():
    assert names(b"") == ["empty"]


# Anything


def test_damaged_files_never_raise():
    source = random.Random(2)  # noqa: S311  this is not for a secret
    good = [pe(), GIF + zip_of("a", "META-INF/MANIFEST.MF"), PDF, tar_of("a", b"x"), dice(100)]
    for _ in range(3000):
        data = bytearray(source.choice(good))
        for _ in range(source.randint(1, 8)):
            data[source.randrange(len(data))] = source.randrange(256)
        assert names(bytes(data[: source.randint(0, len(data))]))
