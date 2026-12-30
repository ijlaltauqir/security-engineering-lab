import random
import shutil
import string
import subprocess

import pytest

from peek import strings
from peek.strings import Text, find_strings, find_utf16


def little(text):
    return text.encode("utf-16-le")


def big(text):
    return text.encode("utf-16-be")


def test_ascii_texts_have_four_letters_or_more():
    data = b"\0abc\0abcd\0\x7fa b\tc~\x80\xffno\nyes!\r"
    assert find_strings(data, 4) == (
        [Text(5, "ascii", "abcd"), Text(11, "ascii", "a b\tc~"), Text(22, "ascii", "yes!")],
        [],
    )


@pytest.mark.parametrize(
    "data", [b"", b"abc", b"\0" * 50, little("abc"), big("abc"), bytes(range(128, 256))]
)
def test_nothing_to_read(data):
    assert find_strings(data, 4) == ([], [])


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (little("http"), [(0, b"http")]),
        # An odd place is normal in .NET programs. A search in steps of two bytes does not see it.
        (b"\7" + little("http\0"), [(1, b"http")]),
        (b"\0\0\0" + little("http\0"), [(3, b"http")]),
        # The other order of the bytes. The zeros are between the letters too.
        (big("http\0"), [(1, b"http")]),
        (little("abcd") + b"\1\1" + little("a\tb~"), [(0, b"abcd"), (10, b"a\tb~")]),
        # The low byte of \u0131 is a 1. It must not be a part of the text.
        (little("http\u0131"), [(0, b"http")]),
        (little("abc\x7f"), []),
        (little("ab\u0101cd"), []),
    ],
)
def test_utf16_texts(data, expected):
    assert list(find_utf16(data)) == expected


def test_both_encodings_are_in_the_order_of_the_file():
    data = b"first\0\0" + little("second\0") + b"third"
    assert [(found.offset, found.encoding, found.text) for found in find_strings(data, 4)[0]] == [
        (0, "ascii", "first"),
        (7, "utf-16", "second"),
        (21, "ascii", "third"),
    ]


def test_the_shortest_length():
    data = b"12345\0" + b"123456\0\0" + little("12345\0") + little("123456\0")
    assert [found.text for found in find_strings(data, 6)[0]] == ["123456", "123456"]
    assert [found.text for found in find_strings(data, 5)[0]] == ["12345", "123456"] * 2


def test_too_many_strings_are_a_problem(monkeypatch):
    monkeypatch.setattr(strings, "MOST", 3)
    assert find_strings(b"abcd\0" * 3, 4)[1] == []
    found, problems = find_strings(b"abcd\0" * 4, 4)
    assert len(found) == 3
    assert problems == ["there are more than 3 strings, and the others are missing"]
    # Shorter ones do not count.
    assert find_strings(b"abcdef\0" * 3 + b"abcd\0" * 9, 6)[1] == []


@pytest.mark.skipif(not shutil.which("strings"), reason="needs the program strings from binutils")
def test_the_same_result_as_the_program_strings(tmp_path):
    chance = random.Random(8)  # noqa: S311  this is not for a secret
    letters = string.ascii_letters + string.digits + " \t./:\\"
    data = b""
    for _ in range(3000):
        text = "".join(chance.choices(letters, k=chance.randrange(1, 12)))
        encode = chance.choice([str.encode, little, big])
        data += encode(text) + bytes(chance.choices([0, 0, 0, 1, 200, 255], k=chance.randrange(5)))
    (tmp_path / "file").write_bytes(data)

    def ask(encoding):
        command = ["strings", "-a", "-n4", "-td", f"-e{encoding}", tmp_path / "file"]
        out = subprocess.run(command, capture_output=True, check=True, text=True).stdout  # noqa: S603
        rows = [line.lstrip(" ").split(" ", 1) for line in out.splitlines()]
        return {(int(offset), text) for offset, text in rows}

    found = find_strings(data, 4)[0]
    for encoding, short in (("ascii", "s"), ("utf-16", "l")):
        texts = {(text.offset, text.text) for text in found if text.encoding == encoding}
        assert len(texts) > 500
        assert texts == ask(short)
