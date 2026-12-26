import errno
import io
import os
import sqlite3
from py_compile import compile as compile_python
from time import perf_counter

import pytest
from fakes import CASE_IDS, CASES, FAKES, generic_value, seeded

from secretsniff.engine import find_secrets
from secretsniff.files import read_limited, read_listed, to_text
from secretsniff.rules import builtin_rules

RULES = builtin_rules()
VALUE = generic_value(seeded(1))
LINE = f'$password = "{VALUE}"\r\n'


def found_in(content):
    return [(found.rule.id, found.line, found.column) for found in find_secrets(content, RULES)]


# --- read_limited and read_listed ---


@pytest.mark.parametrize("size", [0, 1, 9, 10])
def test_everything_up_to_the_limit_is_read(size, tmp_path):
    content = b"a" * size
    assert read_limited(io.BytesIO(content), 10) == content
    (tmp_path / "file").write_bytes(content)
    assert read_listed(str(tmp_path / "file"), 10) == content


@pytest.mark.parametrize("size", [11, 1000])
def test_a_larger_file_is_an_error_and_not_a_shorter_text(size, tmp_path):
    (tmp_path / "file").write_bytes(b"a" * size)
    with pytest.raises(OSError, match="more than 10 bytes, see --max-size") as error:
        read_listed(str(tmp_path / "file"), 10)
    assert error.value.errno == errno.EFBIG


def test_an_endless_stream_is_not_read_to_the_end():
    with open("/dev/zero", "rb") as endless, pytest.raises(OSError, match="more than 1,000"):
        read_limited(endless, 1000)


def test_a_file_that_was_swapped_for_a_link_is_not_read(tmp_path):
    (tmp_path / "outside").write_text(VALUE)
    (tmp_path / "file").symlink_to("outside")
    with pytest.raises(OSError, match=os.strerror(errno.ELOOP)):
        read_listed(str(tmp_path / "file"), 1000)


def test_a_file_that_was_swapped_for_a_pipe_does_not_stop_the_program(tmp_path):
    os.mkfifo(tmp_path / "file")
    assert read_listed(str(tmp_path / "file"), 1000) == b""


# --- to_text ---


def test_normal_text_stays_the_same():
    text = "# é ë \N{GRINNING FACE}\r\n\tpassword = 1\n"
    assert to_text(text.encode()) == text
    assert to_text(text.encode("utf-8-sig")) == text
    assert to_text(b"") == ""


WIDE = ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]


@pytest.mark.parametrize("mark", ["", "\N{BYTE ORDER MARK}"])
@pytest.mark.parametrize("encoding", WIDE)
def test_utf16_and_utf32_become_normal_text(encoding, mark):
    # PowerShell 5 writes UTF-16 with a mark. Other programs write no mark.
    text = f"debug = 1\r\n{LINE}\tlast"
    assert to_text((mark + text).encode(encoding)) == text


@pytest.mark.parametrize("encoding", WIDE)
def test_letters_that_are_not_ascii_do_not_hide_a_secret(encoding):
    text = f"# Zoë, \N{CYRILLIC SMALL LETTER ZHE}, \N{GRINNING FACE}\r\nключ {LINE}"
    ((rule_id, line, _),) = found_in(to_text(text.encode(encoding)))
    assert (rule_id, line) == ("generic-secret", 2)


@pytest.mark.parametrize("encoding", WIDE)
def test_a_file_in_two_encodings(encoding):
    # PowerShell 5: "..." >> .env adds UTF-16 to a normal file.
    before = "# a normal file\n" * 9
    assert found_in(to_text(before.encode() + LINE.encode(encoding))) == [
        ("generic-secret", 10, 14)
    ]
    # Git Bash: echo ... >> settings.ps1 adds normal text to a file in UTF-16.
    before = ("\N{BYTE ORDER MARK}" + "# a wide file\n" * 9).encode(encoding)
    assert found_in(to_text(before + LINE.encode())) == [("generic-secret", 10, 14)]


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_every_kind_of_secret_is_found_in_utf16(rule_id, number, fake):
    text = "".join(fake(seeded(number)))
    assert found_in(to_text(text.encode("utf-16"))) == found_in(text)
    assert found_in(text)[0][0] == rule_id


def test_a_secret_in_a_compiled_python_file(tmp_path):
    # In 2024 this was the way a token of a PyPI administrator got out. The source was clean.
    token = "".join(FAKES["github-token"][0](seeded(1))[1])
    source = tmp_path / "build.py"
    source.write_text(f"TOKEN = '{token}'\n")
    compiled = compile_python(str(source), str(tmp_path / "build.pyc"))
    content = (tmp_path / "build.pyc").read_bytes()
    assert compiled
    assert b"\0" in content
    assert [rule_id for rule_id, _, _ in found_in(to_text(content))] == ["github-token"]


def test_a_secret_in_a_database(tmp_path):
    token = FAKES["gitlab-token"][0](seeded(1))[1]
    database = sqlite3.connect(tmp_path / "app.db")
    database.execute("create table login (name, token)")
    database.execute("insert into login values ('me', ?)", (token,))
    database.commit()
    database.close()
    text = to_text((tmp_path / "app.db").read_bytes())
    assert [rule_id for rule_id, _, _ in found_in(text)] == ["gitlab-token"]


def test_short_pieces_of_a_binary_file_do_not_grow_together():
    # Three letters with zero bytes are no text yet. In a program they are often numbers.
    assert to_text(b"-\0a\0b\0\xff") == "-\0a\0b\0\N{REPLACEMENT CHARACTER}"
    assert to_text(b"-\0a\0b\0c\0\xff") == "-abc\N{REPLACEMENT CHARACTER}"
    assert (
        to_text(b"a\0\0\0\0b\0\0\0\0c\0\0\0\0d\0\0\0\0") == "a\0\0\0\0b\0\0\0\0c\0\0\0\0d\0\0\0\0"
    )


@pytest.mark.parametrize("piece", [b"\0", b"a\0", b"a\0\0\0\0", b"a\0b\0c\0\xff", b"a\0a", b"\xff"])
def test_no_content_keeps_the_program_busy(piece):
    content = (piece * 2_000_000)[:2_000_000]
    start = perf_counter()
    to_text(content + b"\0")
    assert perf_counter() - start < 5


def test_random_bytes_never_crash():
    rng = seeded(6)
    for _ in range(500):
        found_in(to_text(rng.randbytes(rng.randrange(300)).replace(b"\x7f", b"\0")))
