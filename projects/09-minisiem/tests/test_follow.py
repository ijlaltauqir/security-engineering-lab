import os
import shutil
from pathlib import Path

import pytest

from minisiem import follow
from minisiem.follow import Follower


class Log:
    """The program that writes the log. Like a real one, it keeps the file open."""

    def __init__(self, path):
        self.path = path
        self.file = None

    def write(self, text):
        if self.file is None:
            self.file = open(self.path, "a")  # noqa: SIM115
        self.file.write(text)
        self.file.flush()
        return self

    def reopen(self):
        """What a program does when logrotate tells it to."""
        self.file.close()
        self.file = None


@pytest.fixture
def log(tmp_path):
    log = Log(tmp_path / "app.log")
    yield log
    if log.file:
        log.file.close()


class Reader:
    def __init__(self, log, place=None):
        self.warnings = []
        self.place = place
        self.follower = Follower(log.path, place, self.warnings.append)

    def read(self):
        lines = []
        for line, place in self.follower.new_lines():
            self.place = place
            if line:
                lines.append(line.decode())
        return lines


@pytest.fixture
def reader(log):
    readers = []

    def make(place=None):
        readers.append(Reader(log, place))
        return readers[-1]

    yield make
    for each in readers:
        each.follower.close()


def rotate(log, create=True):
    """Do what logrotate does: app.log.1 becomes app.log.2, and app.log becomes app.log.1."""
    for number in range(9, 0, -1):
        old = Path(f"{log.path}.{number}")
        if old.exists():
            old.rename(f"{log.path}.{number + 1}")
    log.path.rename(f"{log.path}.1")
    if create:
        log.path.touch()


def later(path, seconds):
    """Say that the file was written at another time."""
    time = path.stat().st_mtime + seconds
    os.utime(path, (time, time))


# --- one file


def test_only_new_lines(log, reader):
    one = reader()
    log.write("a\nb\n")
    assert one.read() == ["a", "b"]
    assert one.read() == []
    log.write("c\n")
    assert one.read() == ["c"]
    assert one.warnings == []


def test_half_a_line_waits_for_its_end(log, reader):
    one = reader()
    log.write("a\nhal")
    assert one.read() == ["a"]
    log.write("f")
    assert one.read() == []
    place = one.place
    log.write(" a line\n")
    assert one.read() == ["half a line"]
    # Also after a restart, the beginning of the line is there.
    assert reader(place).read() == ["half a line"]


@pytest.mark.parametrize("chunk", [1, 3, 64, 1000])
def test_after_a_restart_at_any_line(log, reader, monkeypatch, chunk):
    monkeypatch.setattr(follow, "CHUNK", chunk)
    lines = [f"line {number} " + "x" * (number * 7 % 90) for number in range(60)]
    log.write("\n".join(lines) + "\n")
    places = [place for _, place in reader().follower.new_lines()]
    assert len(places) == 60
    for number, place in enumerate(places, start=1):
        again = reader(place)
        assert again.read() == lines[number:]
        assert again.warnings == []


def test_a_long_line(log, reader, monkeypatch):
    monkeypatch.setattr("minisiem.frames.LONGEST", 100)
    log.write("x" * 5000 + "\nnext\n")
    one = reader()
    assert one.read() == ["x" * 101, "next"]
    assert one.place.position == 5006
    log.write("more\n")
    assert reader(one.place).read() == ["more"]


# --- rotation


def test_the_file_gets_another_name(log, reader):
    one = reader()
    log.write("a\n")
    assert one.read() == ["a"]
    rotate(log)
    # The program does not know it yet, and still writes into the old file.
    log.write("b\n")
    assert one.read() == ["b"]
    log.write("c\nno end")
    log.reopen()
    log.write("d\n")
    assert one.read() == ["c", "no end", "d"]
    assert reader(one.place).read() == []
    assert one.warnings == []


def test_the_new_file_is_not_there_yet(log, reader):
    one = reader()
    log.write("a\n")
    one.read()
    rotate(log, create=False)
    log.write("b\n")
    lines = one.follower.new_lines()
    assert next(lines)[0] == b"b"
    with pytest.raises(FileNotFoundError):
        next(lines)
    log.reopen()
    log.write("c\n")
    assert one.read() == ["c"]
    assert one.warnings == []


@pytest.mark.parametrize("restart", [True, False])
@pytest.mark.parametrize("name", ["app.log.{}", "app.log-2026123{}"])
def test_many_rotations_before_we_look_again(log, reader, restart, name):
    # This happens when the database is slow, or when an attacker floods the log.
    one = reader()
    log.write("0\n")
    assert one.read() == ["0"]
    log.write("0 end\n")
    for number in range(1, 5):
        log.path.rename(log.path.with_name(name.format(number)))
        later(log.path.with_name(name.format(number)), number - 10)
        log.reopen()
        log.write(f"{number}\n{number} end\n")
    if restart:
        one = reader(one.place)
    expected = ["0 end"] + [text for n in range(1, 5) for text in (f"{n}", f"{n} end")]
    assert one.read() == expected
    assert one.warnings == []


def test_a_rotation_while_we_wait_for_the_database(log, reader):
    one = reader()
    log.write("a\nb\n")
    lines = one.follower.new_lines()
    assert next(lines)[0] == b"a"
    rotate(log)
    later(Path(f"{log.path}.1"), -20)
    log.reopen()
    log.write("c\nd\n")
    assert next(lines)[0] == b"b"
    rotate(log)
    later(Path(f"{log.path}.1"), -10)
    log.reopen()
    log.write("e\n")
    assert [line for line, _ in lines if line] == [b"c", b"d", b"e"]


def test_a_file_that_was_compressed_too_early(log, reader):
    one = reader()
    log.write("a\n")
    one.read()
    rotate(log)
    later(Path(f"{log.path}.1"), -20)
    log.reopen()
    log.write("b\n")
    rotate(log)
    Path(f"{log.path}.1").rename(f"{log.path}.1.gz")
    later(Path(f"{log.path}.1.gz"), -10)
    log.reopen()
    log.write("c\n")
    assert one.read() == ["c"]
    assert one.warnings == ["'app.log.1.gz' was compressed before we read it. Lines are missing"]


def test_a_copy_by_hand_is_not_a_rotation(log, reader):
    one = reader()
    log.write("a\n")
    one.read()
    for name in ("app.log.bak", "app.log~", "app.log.1.swp", "app.logger.1", "my-app.log.1"):
        copy = log.path.with_name(name)
        copy.write_text("wrong\n")
    rotate(log)
    later(Path(f"{log.path}.1"), -20)
    log.reopen()
    log.write("b\n")
    assert one.read() == ["b"]


@pytest.mark.parametrize("restart", [True, False])
def test_copytruncate(log, reader, restart):
    one = reader()
    log.write("a\nb\n")
    assert one.read() == ["a", "b"]
    log.write("c\n")
    shutil.copy2(log.path, f"{log.path}.1")
    later(Path(f"{log.path}.1"), -10)
    os.truncate(log.path, 0)
    log.write("something that is longer than what was there\n")
    if restart:
        one = reader(one.place)
    assert one.read() == ["c", "something that is longer than what was there"]
    assert one.warnings == []


def test_half_a_line_and_copytruncate(log, reader):
    one = reader()
    log.write("a\nhal")
    assert one.read() == ["a"]
    log.write("f\n")
    shutil.copy2(log.path, f"{log.path}.1")
    later(Path(f"{log.path}.1"), -10)
    os.truncate(log.path, 0)
    log.write("b\n")
    assert one.read() == ["half", "b"]


def test_a_line_between_our_last_look_and_the_new_file(log, reader, monkeypatch):
    one = reader()
    log.write("a\n")
    one.read()
    real = one.follower._has_successor
    late = ["last\n"]

    def has_successor():
        if late:
            log.write(late.pop())
            rotate(log)
            log.reopen()
            log.write("new\n")
        return real()

    monkeypatch.setattr(one.follower, "_has_successor", has_successor)
    assert one.read() == ["last", "new"]


# --- somebody changes the file


@pytest.mark.parametrize("restart", [True, False])
@pytest.mark.parametrize("new", ["", "x\n", "0123456789\n", "much longer than before\n" * 5])
def test_an_attacker_empties_the_log(log, reader, restart, new):
    one = reader()
    log.write("a\nlogin of the attacker\n")
    assert one.read() == ["a", "login of the attacker"]
    os.truncate(log.path, 0)
    log.write(new)
    if restart:
        one = reader(one.place)
    assert one.read() == new.splitlines()
    assert one.warnings == ["emptied, or replaced by another file. Lines can be missing"]


def test_it_is_emptied_while_we_wait_for_the_database(log, reader):
    # The place of "b" must not be the hash of bytes that somebody has written in the meantime.
    one = reader()
    log.write("a\nb\nc\n")
    lines = one.follower.new_lines()
    next(lines)
    os.truncate(log.path, 0)
    log.write("x\ny\nz\nnew\n")
    assert next(lines)[0] == b"b"
    _, place = next(lines)
    assert [line for line, _ in lines] == [b"x", b"y", b"z", b"new"]
    again = reader(place)
    assert again.read() == ["x", "y", "z", "new"]
    assert len(again.warnings) == 1


def test_the_place_is_searched_again_after_an_error(log, reader):
    one = reader()
    log.write("a\nb\n")
    one.read()
    log.write("c\n")
    log.path.rename(f"{log.path}.1")
    two = reader(one.place)
    for _ in range(3):
        with pytest.raises(FileNotFoundError):
            two.read()
    log.reopen()
    log.write("d\n")
    assert two.read() == ["c", "d"]


def test_the_place_has_no_text_of_the_log(log, reader):
    one = reader()
    log.write("secret\n")
    one.read()
    assert one.place.position == 7
    assert "secret" not in repr(one.place)
    assert len(one.place.mark) == 64


# --- things that are no log


def test_a_link_is_not_followed(log, reader, tmp_path):
    secret = tmp_path / "shadow"
    secret.write_text("root:hash\n")
    log.path.symlink_to(secret)
    with pytest.raises(OSError, match="symbolic links"):
        reader().read()


def test_a_link_instead_of_the_next_file(log, reader, tmp_path):
    secret = tmp_path / "shadow"
    secret.write_text("root:hash\n")
    one = reader()
    log.write("a\n")
    one.read()
    log.path.rename(f"{log.path}.1")
    log.path.symlink_to(secret)
    log.write("b\n")
    lines = one.follower.new_lines()
    assert next(lines)[0] == b"b"
    for _ in range(3):
        with pytest.raises(OSError, match="symbolic links"):
            list(lines)
        lines = one.follower.new_lines()


def test_a_link_among_the_old_files(log, reader, tmp_path):
    secret = tmp_path / "shadow"
    secret.write_text("a\nroot:hash\n")
    one = reader()
    log.write("a\n")
    one.read()
    Path(f"{log.path}.1").symlink_to(secret)
    os.truncate(log.path, 0)
    log.write("new\n")
    assert one.read() == ["new"]


@pytest.mark.parametrize("make", [os.mkfifo, os.mkdir])
def test_no_regular_file(log, reader, make):
    make(log.path)
    files = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        with pytest.raises(OSError, match=r"not a regular file"):
            reader().read()
    # Tried again twice in a second, for days. One file that stays open is too much.
    assert len(os.listdir("/proc/self/fd")) == files


def test_a_file_that_is_not_there(reader):
    with pytest.raises(FileNotFoundError):
        reader().read()
