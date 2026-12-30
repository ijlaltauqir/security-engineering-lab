from contextlib import suppress
from random import Random

import pytest

from minisiem import frames
from minisiem.frames import BadCount, Lines, SyslogStream


def cut(cutter, *chunks):
    lines = [line for chunk in chunks for line, _ in cutter.feed(chunk)]
    return lines, cutter.finish()[0]


def counted(*messages):
    return b"".join(b"%d %s" % (len(each), each) for each in messages)


@pytest.mark.parametrize("cutter", [Lines, SyslogStream])
def test_lines(cutter):
    assert cut(cutter(), b"<1>a\n<1>b\n\n<1>c") == ([b"<1>a", b"<1>b", b""], b"<1>c")
    assert cut(cutter(), b"<1>a\n") == ([b"<1>a"], b"")
    assert cut(cutter()) == ([], b"")


def test_every_byte_of_the_stream_is_counted():
    # The place in a file depends on it.
    lines = Lines()
    assert list(lines.feed(b"abc\n\nde")) == [(b"abc", 4), (b"", 1)]
    assert list(lines.feed(b"f\r\n")) == [(b"def\r", 5)]
    assert lines.finish() == (b"", 0)


@pytest.mark.parametrize("cutter", [Lines, SyslogStream])
def test_a_long_line_is_cut_and_the_next_one_is_not(monkeypatch, cutter):
    monkeypatch.setattr(frames, "LONGEST", 10)
    lines = list(cutter().feed(b"<" * 10 + b"\n" + b"<" * 500 + b"\nnext\n"))
    # One byte more than allowed. So everybody can see that it was too long.
    assert lines == [(b"<" * 10, 11), (b"<" * 11, 501), (b"next", 5)]


def test_a_line_without_an_end_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(frames, "LONGEST", 1000)
    for cutter, start in (
        (Lines(), b"x"),
        (SyslogStream(), b"<1>"),
        (SyslogStream(), b"9999999 <"),
    ):
        list(cutter.feed(start))
        for _ in range(100):
            assert list(cutter.feed(b"x" * 1000)) == []
            assert len(cutter._kept) <= 1001
        assert not getattr(cutter, "_data", b"")
        assert len(cutter.finish()[0]) == 1001


def test_messages_with_their_length():
    data = counted(b"<1>one", b"<1>two\n<1>forged", b"<1>3")
    assert cut(SyslogStream(), data) == ([b"<1>one", b"<1>two\n<1>forged", b"<1>3"], b"")


def test_a_message_that_is_not_complete():
    assert cut(SyslogStream(), b"100 <1>half") == ([], b"<1>half")
    assert cut(SyslogStream(), b"4 <1>a10") == ([b"<1>a"], b"")


@pytest.mark.parametrize(
    "data", [b"4 <1>aX", b"4 <1>a<1>b\n", b"4 <1>a0 <1>", b"4 <1>a12345678 <1>"]
)
def test_a_wrong_length(data):
    cutter = SyslogStream()
    lines = cutter.feed(data)
    assert next(lines) == (b"<1>a", 4)
    with pytest.raises(BadCount):
        next(lines)


@pytest.mark.parametrize(
    "line", [b"2026-12-30T08:14:01Z web01 app: x", b"12 monkeys", b"12345678 <1>", b"0 <1>a", b"7"]
)
def test_a_line_can_begin_with_a_number(line):
    assert cut(SyslogStream(), line + b"\nnext\n") == ([line, b"next"], b"")


def test_the_first_message_decides():
    # An attacker writes a line break, and then something that looks like the other way.
    data = b"<1>hello\n14 <1>forged one\n<1>next\n"
    assert cut(SyslogStream(), data)[0] == [b"<1>hello", b"14 <1>forged one", b"<1>next"]


@pytest.mark.parametrize("start", [b"1", b"12", b"1234567", b"1234567 "])
def test_a_connection_that_ends_too_early_to_know(start):
    assert cut(SyslogStream(), start) == ([], start)


@pytest.mark.parametrize(
    ("cutter", "data"),
    [
        (Lines, b"one\n\ntwo\r\n" + b"x" * 40 + b"\nthree"),
        (SyslogStream, b"2026-12-30 one\n<1>two\n12 <1>three\n" + b"x" * 40 + b"\nend"),
        (SyslogStream, counted(b"<1>one\n", b"x" * 40, b"<1>two") + b"9 <1>"),
    ],
)
def test_how_the_bytes_arrive_makes_no_difference(monkeypatch, cutter, data):
    monkeypatch.setattr(frames, "LONGEST", 20)
    expected = cut(cutter(), data)
    assert len(expected[0]) >= 3
    assert cut(cutter(), *(data[i : i + 1] for i in range(len(data)))) == expected
    random = Random(3)  # noqa: S311
    for _ in range(300):
        places = sorted(random.choices(range(len(data)), k=4))
        chunks = [data[i:j] for i, j in zip([0, *places], [*places, len(data)], strict=True)]
        assert cut(cutter(), *chunks) == expected


def test_random_bytes_do_not_crash_it():
    random = Random(4)  # noqa: S311
    pieces = [b"1", b"9", b" ", b"<", b"\n", b"x", b"\0", b"4 <1>a", b"30"]
    for _ in range(20_000):
        with suppress(BadCount):
            cut(SyslogStream(), *random.choices(pieces, k=random.randint(1, 12)))
