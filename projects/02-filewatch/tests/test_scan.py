import hashlib
import os
import socket
import time

import pytest

from filewatch import scan as scan_module
from filewatch.scan import CHUNK_BYTES, MAX_DEPTH, scan


def by_path(result):
    return {entry.path: entry for entry in result.entries}


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    return root


@pytest.fixture
def outside(tmp_path):
    """A secret that is not in the watched folder and must never be hashed."""
    folder = tmp_path / "outside"
    folder.mkdir()
    (folder / "secret.txt").write_text("not yours")
    return folder


def swap_before_open(monkeypatch, name, swap):
    """Win the race on purpose: ``swap`` runs after the item was checked, before it is opened."""
    real_open = os.open

    def racing_open(path, *args, **kwargs):
        if path == name:
            swap()
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(scan_module.os, "open", racing_open)


def test_records_hash_size_mode_and_owner(folder):
    file = folder / "app.conf"
    file.write_bytes(b"debug = false\n")
    file.chmod(0o640)

    result = scan(str(folder))

    entry = by_path(result)["app.conf"]
    assert result.problems == []
    assert entry.kind == "file"
    assert entry.sha256 == hashlib.sha256(b"debug = false\n").hexdigest()
    assert entry.size == 14
    assert entry.mode == "0640"
    assert (entry.uid, entry.gid) == (file.stat().st_uid, file.stat().st_gid)


def test_setuid_bit_is_recorded(folder):
    # A setuid bit on the wrong program gives its owner's rights to everyone.
    file = folder / "tool"
    file.touch()
    file.chmod(0o4755)
    assert by_path(scan(str(folder)))["tool"].mode == "4755"


def test_finds_nested_and_hidden_files_in_a_stable_order(folder):
    (folder / "a" / "b").mkdir(parents=True)
    for name in ("a/b/deep.txt", "a-b", ".hidden", "z"):
        (folder / name).write_text(name)
    paths = [entry.path for entry in scan(str(folder)).entries]
    assert paths == [".hidden", "a-b", "a/b/deep.txt", "z"]


@pytest.mark.parametrize("size", [0, 1, CHUNK_BYTES, CHUNK_BYTES + 1, 3 * CHUNK_BYTES])
def test_hash_is_right_at_chunk_boundaries(folder, size):
    data = os.urandom(size)
    (folder / "data").write_bytes(data)
    entry = by_path(scan(str(folder)))["data"]
    assert (entry.size, entry.sha256) == (size, hashlib.sha256(data).hexdigest())


def test_files_are_read_in_chunks(folder, monkeypatch):
    (folder / "data").write_bytes(b"x" * (2 * CHUNK_BYTES + 5))
    asked = []
    real_read = os.read
    monkeypatch.setattr(
        scan_module.os, "read", lambda fd, size: asked.append(size) or real_read(fd, size)
    )
    scan(str(folder))
    assert len(asked) >= 3
    assert max(asked) == CHUNK_BYTES


def test_symlinks_are_recorded_but_not_followed(folder, outside):
    (folder / "file-link").symlink_to(outside / "secret.txt")
    (folder / "folder-link").symlink_to(outside)
    (folder / "broken-link").symlink_to("nowhere")
    (folder / "loop").symlink_to(folder)

    result = scan(str(folder))

    assert result.problems == []
    assert {entry.kind for entry in result.entries} == {"symlink"}
    assert {entry.path: entry.target for entry in result.entries} == {
        "broken-link": "nowhere",
        "file-link": str(outside / "secret.txt"),
        "folder-link": str(outside),
        "loop": str(folder),
    }
    assert all(entry.sha256 is None for entry in result.entries)


def test_pipes_and_sockets_are_recorded_without_opening_them(folder, monkeypatch):
    os.mkfifo(folder / "pipe")
    monkeypatch.chdir(folder)  # socket paths have a short length limit
    with socket.socket(socket.AF_UNIX) as server:
        server.bind("socket")
        result = scan(str(folder))
    assert {entry.path: entry.kind for entry in result.entries} == {
        "pipe": "special",
        "socket": "special",
    }


def test_file_swapped_for_a_symlink_is_a_problem(folder, outside, monkeypatch):
    victim = folder / "victim"
    victim.write_text("normal")

    def swap():
        victim.unlink()
        victim.symlink_to(outside / "secret.txt")

    swap_before_open(monkeypatch, "victim", swap)
    result = scan(str(folder))
    assert result.entries == []
    assert [problem.path for problem in result.problems] == ["victim"]


def test_file_swapped_for_a_pipe_does_not_hang(folder, monkeypatch):
    victim = folder / "victim"
    victim.write_text("normal")

    def swap():
        victim.unlink()
        os.mkfifo(victim)

    swap_before_open(monkeypatch, "victim", swap)
    result = scan(str(folder))
    assert result.entries == []
    assert "replaced" in result.problems[0].reason


def test_folder_swapped_for_a_symlink_is_a_problem(folder, outside, monkeypatch):
    victim = folder / "victim"
    victim.mkdir()

    def swap():
        victim.rmdir()
        victim.symlink_to(outside)

    swap_before_open(monkeypatch, "victim", swap)
    result = scan(str(folder))
    assert result.entries == []
    assert [problem.path for problem in result.problems] == ["victim"]


@pytest.mark.parametrize("new_content", [b"longer than before", b"SAME", b""])
def test_file_changed_while_reading_is_a_problem(folder, monkeypatch, new_content):
    file = folder / "busy.log"
    file.write_bytes(b"same")
    original = file.stat()
    time.sleep(0.05)  # file times tick every few milliseconds, so leave a visible gap
    real_read = os.read

    def racing_read(fd, size):
        data = real_read(fd, size)
        file.write_bytes(new_content)
        # An attacker can put the modification time back. The change time cannot be set.
        os.utime(file, ns=(original.st_atime_ns, original.st_mtime_ns))
        return data

    monkeypatch.setattr(scan_module.os, "read", racing_read)
    result = scan(str(folder))
    assert result.entries == []
    assert "changed" in result.problems[0].reason


def test_file_that_never_stops_growing_does_not_hang(folder, monkeypatch):
    (folder / "endless").write_bytes(b"x")
    monkeypatch.setattr(scan_module.os, "read", lambda fd, size: b"x" * 10)
    assert "changed" in scan(str(folder)).problems[0].reason


def test_unreadable_item_is_a_problem_and_the_rest_is_still_scanned(folder, monkeypatch):
    (folder / "good").write_text("ok")
    (folder / "locked").write_text("no")
    (folder / "vanished").write_text("gone")
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if path == "locked":
            raise PermissionError(13, "Permission denied", path)
        if path == "vanished":
            (folder / "vanished").unlink()
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(scan_module.os, "open", failing_open)
    result = scan(str(folder))
    assert list(by_path(result)) == ["good"]
    assert {p.path: p.reason for p in result.problems} == {
        "locked": "Permission denied",
        "vanished": "No such file or directory",
    }


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_real_permissions_are_reported(folder):
    (folder / "locked-file").touch(mode=0o000)
    (folder / "locked-folder").mkdir(mode=0o000)
    try:
        result = scan(str(folder))
    finally:
        (folder / "locked-folder").chmod(0o700)
    assert [problem.path for problem in result.problems] == ["locked-file", "locked-folder"]


def test_very_deep_folders_are_a_problem_not_a_crash(folder):
    folder.joinpath(*["d"] * (MAX_DEPTH + 5)).mkdir(parents=True)
    result = scan(str(folder))
    assert len(result.problems) == 1
    assert result.problems[0].path.count("d") == MAX_DEPTH + 1
    assert "deep" in result.problems[0].reason


def test_no_descriptors_are_leaked(folder, monkeypatch):
    (folder / "sub").mkdir()
    (folder / "sub" / "file").write_text("x")
    opened, closed = [], []
    real_open, real_close = os.open, os.close
    monkeypatch.setattr(
        scan_module.os, "open", lambda *a, **k: opened.append(real_open(*a, **k)) or opened[-1]
    )
    monkeypatch.setattr(scan_module.os, "close", lambda fd: closed.append(fd) or real_close(fd))
    scan(str(folder))
    assert len(opened) == 3
    assert sorted(opened) == sorted(closed)


def test_missing_root_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan(str(tmp_path / "nope"))
