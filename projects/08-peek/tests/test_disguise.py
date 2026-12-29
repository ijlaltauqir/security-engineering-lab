import pytest

from peek.disguise import find_disguises
from peek.kinds import KINDS

RLO = "\u202e"


def rules(name, *kinds):
    return [found.rule for found in find_disguises(name, [KINDS[kind] for kind in kinds])]


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("setup.exe", "pe"),
        ("SETUP.EXE", "pe"),
        ("report.pdf", "pdf"),
        ("report.docx", "ooxml"),
        ("report.zip", "ooxml"),  # a document is a ZIP archive too
        ("old.doc", "rtf"),
        ("page.html", "text"),
        ("run.py", "script"),
        ("README", "text"),
        ("README", "pe"),  # the name promises nothing
        ("sample.bin", "pe"),
        ("backup.tar.gz", "gzip"),
        ("jquery.min.js", "text"),
        ("libc.so.6", "elf"),
        ("zip", "elf"),  # programs in /usr/bin
        ("tar", "elf"),
        ("zip.js", "text"),  # there is no .zip in this name
        (".html", "text"),
        ("", "unknown"),
        ("...", "text"),
        ("__init__.py", "empty"),
        ("photo.png", "empty"),
    ],
)
def test_honest_names(name, kind):
    assert rules(name, kind) == []


@pytest.mark.parametrize(
    ("kind", "names"),
    [
        ("pe", "a.exe a.dll a.scr a.cpl a.xll"),
        ("dos", "a.exe a.com a.sys"),
        ("elf", "a.so a.o a.ko a.appimage"),
        ("macho", "a.dylib a.o a.so"),
        ("class", "A.class"),
        ("dex", "classes.dex"),
        ("wasm", "a.wasm"),
        ("lnk", "a.lnk"),
        ("chm", "a.chm"),
        ("onenote", "a.one"),
        ("ole", "a.doc a.xls a.ppt a.msi a.msg"),
        ("ooxml", "a.docx a.docm a.xlsx a.xlsm a.pptx a.zip"),
        ("rtf", "a.rtf a.doc"),
        ("pdf", "a.pdf"),
        ("jar", "a.jar a.war a.zip"),
        ("apk", "a.apk a.zip"),
        ("zip", "a.zip a.jar a.odt a.xpi"),
        ("gzip", "a.gz a.tgz a.svgz"),
        ("bzip2", "a.bz2 a.tbz2"),
        ("xz", "a.xz a.txz"),
        ("zstd", "a.zst"),
        ("7z", "a.7z"),
        ("rar", "a.rar"),
        ("cab", "a.cab"),
        ("rpm", "a.rpm"),
        ("ar", "a.deb a.a a.lib"),
        ("tar", "a.tar"),
        ("iso", "a.iso"),
        ("png", "a.png"),
        ("jpeg", "a.jpg a.jpeg a.jfif"),
        ("gif", "a.gif"),
        ("riff", "a.wav a.avi a.webp"),
        ("mp4", "a.mp4 a.m4a a.heic a.avif"),
        ("sqlite", "a.sqlite a.sqlite3"),
        ("text", "a.txt a.csv a.js a.vbs a.ps1 a.bat a.cmd"),
    ],
)
def test_the_usual_names_of_every_format(kind, names):
    for name in names.split():
        assert rules(name, kind) == []
        # And under the same name, encrypted data is a disguise. So peek does know this ending.
        assert rules(name, "unknown") == ["wrong_extension"]


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("invoice.pdf", "pe"),
        ("invoice.PDF", "pe"),
        ("invoice.pdf ", "pe"),  # Windows ignores the space
        ("invoice.pdf.", "pe"),
        ("photo.png", "unknown"),  # for example encrypted commands
        ("photo.jpg", "png"),
        ("notes.txt", "pe"),
        ("report.docx", "zip"),
        ("setup.exe", "text"),
        (".pdf", "pe"),
    ],
)
def test_the_name_promises_something_else(name, kind):
    assert rules(name, kind) == ["wrong_extension"]


def test_the_evidence_for_a_wrong_name():
    (found,) = find_disguises("a.doc", [KINDS["pe"]])
    assert found.technique == "T1036.008"
    assert found.evidence == (
        ".doc means old Office document or Windows installer or RTF document, "
        "but this is: Windows program or library"
    )


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("invoice.pdf.exe", "pe"),
        ("INVOICE.PDF.EXE", "pe"),
        ("invoice.pdf" + " " * 100 + ".exe", "pe"),
        ("invoice.pdf...exe", "pe"),
        ("invoice.pdf.exe.", "pe"),
        ("photo.jpg.scr", "pe"),
        ("photo.jpg.lnk", "lnk"),
        ("page.html.js", "text"),
        ("my.first.invoice.pdf.js", "text"),
    ],
)
def test_the_real_ending_is_hidden(name, kind):
    assert rules(name, kind) == ["hidden_extension"]


def test_everything_that_windows_can_run():
    endings = "exe scr com pif cpl msi lnk chm jar bat cmd js jse vbs vbe wsf hta ps1"
    for ending in endings.split():
        assert "hidden_extension" in rules(f"a.pdf.{ending}", "unknown")


def test_everything_that_looks_harmless():
    endings = "pdf doc docx xls xlsx ppt pptx rtf txt csv htm html jpg jpeg png gif svg mp3 mp4 zip"
    for ending in endings.split():
        assert rules(f"a.{ending}.exe", "pe") == ["hidden_extension"]


def test_the_evidence_for_a_hidden_ending():
    (found,) = find_disguises("Invoice.PDF.exe", [KINDS["pe"]])
    assert found.technique == "T1036.007"
    assert found.evidence == "Windows hides .exe, so the name seems to end in .pdf"


@pytest.mark.parametrize("character", [*range(0x202A, 0x202F), *range(0x2066, 0x206A)])
def test_characters_that_change_the_direction(character):
    (found,) = find_disguises(f"photo_{chr(character)}gnp.scr", [KINDS["pe"]])
    assert (found.rule, found.technique) == ("reversed_name", "T1036.002")
    assert found.evidence.endswith("Without them: photo_gnp.scr")


@pytest.mark.parametrize("character", [0x2029, 0x202F, 0x2065, 0x206A])
def test_the_characters_next_to_them_are_not_meant(character):
    assert rules(f"a{chr(character)}.txt", "text") == []


def test_the_characters_do_not_break_the_other_rules():
    assert rules(f"a.pdf.e{RLO}xe", "pe") == ["reversed_name", "hidden_extension"]
    assert rules(f"a.p{RLO}df", "pe") == ["reversed_name", "wrong_extension"]


@pytest.mark.parametrize(
    "name",
    [
        "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.txt",  # Persian, with a zero-width letter
        "\u200f\u0633\u0644\u0627\u0645.txt",  # Urdu, with a mark for "right to left"
        "👨\u200d👩\u200d👧.txt",  # a family is three emoji and two invisible letters
    ],
)
def test_other_languages_and_emoji_are_not_a_trick(name):
    # These need invisible characters too, but none that turns the text around.
    assert rules(name, "text") == []


def test_two_formats():
    found, *others = find_disguises("cat.gif", [KINDS["gif"], KINDS["jar"]])
    assert others == []
    assert (found.rule, found.technique) == ("two_formats", "T1036.008")
    assert found.evidence == "this is: GIF picture, and it is also: Java program"


def test_a_name_is_right_if_it_fits_one_of_the_formats():
    assert rules("app.jar", "gif", "jar") == ["two_formats"]
    assert rules("app.pdf", "gif", "jar") == ["two_formats", "wrong_extension"]
    evidence = find_disguises("app.pdf", [KINDS["gif"], KINDS["jar"]])[1].evidence
    assert evidence == ".pdf means PDF document, but this is: GIF picture"


def test_standard_input_has_no_name():
    assert rules(None, "pe") == []
    assert rules(None, "gif", "jar") == ["two_formats"]
