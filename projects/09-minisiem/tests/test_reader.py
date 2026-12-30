import io
import json

import pytest
from samples import NOON, NOON_TEXT

from minisiem import reader
from minisiem.reader import MOST_PROBLEMS, Summary, read_events


def line(message):
    return json.dumps({"@timestamp": NOON_TEXT, "message": message}).encode() + b"\n"


def read(data):
    summary = Summary()
    events = list(read_events(io.BytesIO(data), summary, lambda: NOON))
    return [event.get("message") for event in events], summary


def test_one_event_in_each_line():
    messages, summary = read(line("a") + b"\n  \r\n" + line("b") + line("c")[:-1])
    assert messages == ["a", "b", "c"]
    assert (summary.bad, summary.problems) == (0, [])


def test_an_empty_file():
    assert read(b"") == ([], Summary())


@pytest.mark.parametrize(
    ("bad", "why"),
    [
        (b"hello", "not valid JSON"),
        (line("cut off")[:-10], "not valid JSON"),
        (line("a")[:-1] + line("b")[:-1], "not valid JSON"),
        (b"[" * 100_000, "not valid JSON"),
        (b'{"a":' * 100_000, "not valid JSON"),
        (b'{"source.port": ' + b"9" * 5000 + b"}", "not valid JSON"),
        (b"\xef\xbb\xbf" + line("a")[:-1], "not valid JSON"),
        (line("a")[:-1].decode().encode("utf-16"), "not valid JSON"),
        (b'{"source.port": NaN}', "whole number"),
        (b'{"source.port": 1e2}', "whole number"),
        (b"[]", "not a JSON object"),
        (b"null", "not a JSON object"),
        (b"{}", "@timestamp is missing"),
    ],
)
def test_a_bad_line_is_reported_and_the_others_are_stored(bad, why):
    messages, summary = read(line("before") + bad + b"\n" + line("after"))
    assert messages == ["before", "after"]
    [(number, reason)] = summary.problems
    assert number == 2
    assert why in reason


@pytest.mark.parametrize(
    "bad",
    [
        b'{"user.name": "root", "user.name": "bob"}',
        b'{"user": {"name": "root", "name": "bob"}}',
        b'{"user": {"name": "root"}, "user": {"name": "bob"}}',
        b'{"user.name": "root", "user.n\\u0061me": "bob"}',
    ],
)
def test_a_name_that_is_there_twice(bad):
    # Python takes the last value. Other programs take the first one.
    messages, summary = read(bad + b"\n")
    assert messages == []
    assert "twice" in summary.problems[0][1]


def test_one_wrong_byte_does_not_hide_an_event():
    messages, summary = read(line("user r--t").replace(b"--", b"\xff\xfe"))
    assert messages == ["user r\ufffd\ufffdt"]
    assert summary.bad == 0


def test_a_line_that_is_too_long(monkeypatch):
    monkeypatch.setattr(reader, "LONGEST_LINE", 100)
    just_fits = line("x" * (100 - len(line(""))))
    assert len(just_fits) == 100
    too_long = line("x" * 1000)
    messages, summary = read(just_fits + too_long + line("after"))
    assert [message[:5] for message in messages] == ["xxxxx", "after"]
    assert summary.problems == [(2, "a line with more than 100 bytes")]


@pytest.mark.parametrize("spaces", [100, 101, 250])
def test_an_event_behind_many_spaces_does_not_disappear(monkeypatch, spaces):
    monkeypatch.setattr(reader, "LONGEST_LINE", 100)
    messages, summary = read(b" " * spaces + line("hidden") + line("after"))
    assert messages == ["after"]
    assert summary.problems == [(1, "a line with more than 100 bytes")]


def test_all_bad_lines_are_counted_but_only_some_are_kept():
    messages, summary = read(b"bad\n" * 1000 + line("a"))
    assert messages == ["a"]
    assert summary.bad == 1000
    assert [number for number, _ in summary.problems] == list(range(1, MOST_PROBLEMS + 1))
