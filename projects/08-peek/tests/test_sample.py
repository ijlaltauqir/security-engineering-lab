import io
import os
import socket
import time

import pytest

from peek.sample import SampleError, read_sample, read_stream


@pytest.fixture
def file(tmp_path):
    path = tmp_path / "sample"
    path.write_bytes(b"0123456789")
    return path


def test_the_whole_file(file):
    assert read_sample(str(file), 1000) == b"0123456789"


def test_the_limit_is_exact(file):
    assert read_sample(str(file), 10) == b"0123456789"
    with pytest.raises(SampleError, match="more than 9 bytes, see --max-size"):
        read_sample(str(file), 9)


def test_a_huge_file_is_not_read(tmp_path):
    # Attackers add gigabytes of zeros, because many scanners skip large files without a word.
    path = tmp_path / "huge"
    path.touch()
    os.truncate(path, 10**12)  # it needs no space on the disk
    with pytest.raises(SampleError, match="more than"):
        read_sample(str(path), 10**8)


def test_a_link_is_refused(file, tmp_path):
    # The archive of an attacker can have a link to ~/.ssh/id_rsa with the name invoice.pdf.
    link = tmp_path / "invoice.pdf"
    link.symlink_to(file)
    with pytest.raises(SampleError, match="a link"):
        read_sample(str(link), 1000)


def test_a_device_and_a_socket(tmp_path, monkeypatch):
    with pytest.raises(SampleError, match="not a normal file"):
        read_sample("/dev/zero", 1000)
    monkeypatch.chdir(tmp_path)  # the name of a socket must be short
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("socket")
        with pytest.raises(SampleError):
            read_sample("socket", 1000)


def test_a_folder_and_a_missing_file(tmp_path):
    with pytest.raises(SampleError, match="Is a directory"):
        read_sample(str(tmp_path), 1000)
    with pytest.raises(SampleError, match="No such file"):
        read_sample(str(tmp_path / "missing"), 1000)


@pytest.fixture
def during_the_read(monkeypatch):
    """Do something after the program has looked at the size, and before it reads."""

    def _during(action):
        real = os.fstat
        waiting = [action]

        def fstat(descriptor):
            info = real(descriptor)
            if waiting:
                waiting.pop()()
            return info

        monkeypatch.setattr("peek.sample.os.fstat", fstat)

    return _during


def test_a_file_that_grows(file, during_the_read):
    during_the_read(lambda: file.write_bytes(b"0123456789 and more"))
    with pytest.raises(SampleError, match="changed"):
        read_sample(str(file), 1000)


def test_a_file_that_shrinks(file, during_the_read):
    during_the_read(lambda: file.write_bytes(b"01234"))
    with pytest.raises(SampleError, match="changed"):
        read_sample(str(file), 1000)


def test_a_file_with_the_same_size_but_another_content(file, during_the_read):
    def change():
        before = file.stat()
        time.sleep(0.05)  # the clock of the file system makes small steps
        file.write_bytes(b"9876543210")
        os.utime(file, ns=(before.st_atime_ns, before.st_mtime_ns))  # and hide it

    os.utime(file, ns=(0, 0))
    during_the_read(change)
    with pytest.raises(SampleError, match="changed"):
        read_sample(str(file), 1000)


def test_a_stream():
    assert read_stream(io.BytesIO(b"0123456789"), 10) == b"0123456789"
    with pytest.raises(SampleError, match="more than 9 bytes"):
        read_stream(io.BytesIO(b"0123456789"), 9)
