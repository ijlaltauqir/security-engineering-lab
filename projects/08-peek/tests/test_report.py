import json
from dataclasses import replace

import pytest
from samples import GIF, PDF, dice, pe, zip_of

from peek.kinds import KINDS
from peek.report import as_json, as_text, examine, printable


def rows(name, data):
    """The text report as a list of (label, value), without the first line."""
    first, *lines = as_text(examine(name, name, data)).splitlines()
    assert first == printable(name)
    return [tuple(line.split(maxsplit=1)) for line in lines]


def test_the_hashes_of_a_known_text():
    # From the official test vectors of MD5 (RFC 1321) and SHA (FIPS 180).
    report = examine("a", "a", b"abc")
    assert report.hashes == {
        "md5": "900150983cd24fb0d6963f7d28e17f72",
        "sha1": "a9993e364706816aba3e25717850c26c9cd0d89d",
        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    }


def test_text_report():
    assert as_text(examine("folder/a.txt", "a.txt", b"abc\n")) == (
        "folder/a.txt\n"
        "  type              text (text)\n"
        "  size              4 bytes\n"
        "  md5               0bee89b07a248e27c83fc3d5951213c1\n"
        "  sha1              03cfd743661f07975fa2f1220c5194cbaff48451\n"
        "  sha256            edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb\n"
        "  begins            61 62 63 0a  abc.\n"
        "  entropy           2.00 of 8. Too small to say more\n"
        "  parts             2\n"
    )


def test_two_formats_are_both_in_the_text():
    report = rows("cat.gif", GIF + zip_of("META-INF/MANIFEST.MF"))
    assert report[:2] == [("type", "GIF picture (gif)"), ("also", "Java program (jar)")]
    assert report[-1] == (
        "two_formats",
        "this is: GIF picture, and it is also: Java program (T1036.008)",
    )


def test_an_empty_file():
    report = dict(rows("a", b""))
    assert report["type"] == "empty file (empty)"
    assert report["entropy"] == "0.00 of 8. Too small to say more"
    assert report["parts"] == "0"


@pytest.mark.parametrize(
    ("data", "entropy", "parts"),
    [
        (bytes(1023), "0.00 of 8. Too small to say more", "0"),
        (bytes(1024), "0.00 of 8", "0"),
        (pe(dice(10_000)), "7.97 of 8. Compressed, encrypted or random parts: 9 of 9", "8" * 9),
        (
            pe(dice(20_000) + bytes(300_000)),
            "0.83 of 8. Compressed, encrypted or random parts: 4 of 64",
            "8888" + "0" * 60,
        ),
        (
            PDF[:20] + dice(4000),
            "7.94 of 8. Compressed, encrypted or random parts: 3 of 3, normal for this type",
            "888",
        ),
    ],
)
def test_the_entropy_is_explained(data, entropy, parts):
    report = dict(rows("a", data))
    assert (report["entropy"], report["parts"]) == (entropy, parts)


def test_only_for_archives_and_pictures_a_high_entropy_is_normal():
    normal = {
        name
        for name, kind in KINDS.items()
        if "normal for this type"
        in as_text(replace(examine("a", "a", dice(5000)), kinds=[kind, KINDS["zip"]]))
    }
    assert normal == {
        *("chm", "ooxml", "pdf", "jar", "apk", "zip", "gzip", "bzip2", "xz", "zstd", "7z"),
        *("rar", "cab", "rpm", "ar", "png", "jpeg", "gif", "riff", "mp4"),
    }


def test_the_beginning_has_no_character_that_can_control_a_terminal():
    line = dict(rows("a", b"\x1b[2J\x7f\x80\x9b\x1f ~hello and more"))["begins"]
    assert line == "1b 5b 32 4a 7f 80 9b 1f 20 7e 68 65 6c 6c 6f 20  .[2J.... ~hello "


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("a\n  type  harmless", r"a\n  type  harmless"),
        ("a\x1b[2Jb", r"a\x1b[2Jb"),
        ("a\x9b2Jb", r"a\x9b2Jb"),
        ("a\r", r"a\r"),
        ("photo_\u202egnp.txt", r"photo_\u202egnp.txt"),
        ("a\u2028b", r"a\u2028b"),
        ("\udcff", r"\udcff"),  # a byte that is no text at all
        ("تصویر.txt", "تصویر.txt"),
        ("a b", "a b"),
    ],
)
def test_the_name_of_a_file_cannot_change_the_report(name, shown):
    text = as_text(examine(name, name, b"abc"))
    assert text.splitlines()[0] == shown
    assert text.count("\n") == len(text.splitlines()) == 9 + ("\u202e" in name)


def test_the_evidence_cannot_change_the_report():
    # The name comes again in the evidence of a finding.
    name = "a\x1b[2J\n\u202egnp.scr"
    text = as_text(examine(name, name, pe()))
    assert not {"\x1b", "\u202e"} & set(text)
    assert text.splitlines()[-1].endswith(r"Without them: a\x1b[2J\ngnp.scr (T1036.002)")


def test_json_report():
    line = as_json(examine("in/a.pdf.exe", "a.pdf.exe", pe(dice(2000))))
    assert line.count("\n") == 1
    report = json.loads(line)
    assert report.pop("md5") and report.pop("sha1") and len(report.pop("sha256")) == 64
    assert report == {
        "file": "in/a.pdf.exe",
        "size": 2088,
        "kinds": ["pe"],
        "begins": "4d5a" + "00" * 14,
        "entropy": 7.8095,
        "parts": [7.55, 7.78],
        "findings": [
            {
                "rule": "hidden_extension",
                "technique": "T1036.007",
                "evidence": "Windows hides .exe, so the name seems to end in .pdf",
            }
        ],
    }


def test_json_is_only_ascii():
    name = "تصویر\x1b\x9b\u202e\n\udcff.txt"
    line = as_json(examine(name, name, b"abc"))
    assert line.isascii()
    assert line[:-1].isprintable()
    assert json.loads(line)["file"] == name
