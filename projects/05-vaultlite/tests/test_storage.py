import errno
import fcntl
import os
import stat
from pathlib import Path

import pytest

from vaultlite import storage
from vaultlite.errors import StorageError
from vaultlite.storage import (
    locked,
    read_file,
    refuse_bad_target,
    refuse_foreign_file,
    write_file,
)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "my.vault"


@pytest.fixture
def short_wait(monkeypatch):
    monkeypatch.setattr(storage, "LOCK_SECONDS", 0.1)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def fail_with(number):
    def fail(*_, **__):
        raise OSError(number, os.strerror(number))

    return fail


# --- Saving


@pytest.mark.parametrize("old_mode", [None, 0o644, 0o666])
def test_saved_file_is_only_for_the_owner(path, old_mode):
    if old_mode is not None:
        path.write_bytes(b"old")
        path.chmod(old_mode)
    before = os.umask(0)  # the worst case: the system takes no permission away
    try:
        write_file(path, b"new")
    finally:
        os.umask(before)
    assert mode(path) == 0o600
    assert read_file(path) == b"new"
    assert os.listdir(path.parent) == ["my.vault"]


@pytest.mark.parametrize("step", ["fsync", "replace"])
def test_failed_save_keeps_the_old_file_and_leaves_nothing_behind(path, monkeypatch, step):
    write_file(path, b"old")
    monkeypatch.setattr(os, step, fail_with(errno.ENOSPC))
    with pytest.raises(StorageError, match=r"cannot save '.*my.vault': No space left on device"):
        write_file(path, b"new")
    assert path.read_bytes() == b"old"
    assert os.listdir(path.parent) == ["my.vault"]


def test_ctrl_c_during_a_save_leaves_nothing_behind(path, monkeypatch):
    def interrupt(_):
        raise KeyboardInterrupt

    write_file(path, b"old")
    monkeypatch.setattr(os, "fsync", interrupt)
    with pytest.raises(KeyboardInterrupt):
        write_file(path, b"new")
    assert path.read_bytes() == b"old"
    assert os.listdir(path.parent) == ["my.vault"]


def test_content_is_on_the_disk_before_the_name_and_the_folder_after(path, monkeypatch):
    steps = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        is_folder = stat.S_ISDIR(os.fstat(fd).st_mode)
        steps.append("sync folder" if is_folder else f"sync {os.fstat(fd).st_size} bytes")
        real_fsync(fd)

    def replace(source, target):
        steps.append("rename")
        real_replace(source, target)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    write_file(path, b"12345")
    assert steps == ["sync 5 bytes", "rename", "sync folder"]


def test_an_error_after_the_rename_does_not_say_that_nothing_was_saved(path, monkeypatch):
    real_fsync = os.fsync

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EIO, "Input/output error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(StorageError, match="was saved, but a power cut could undo it"):
        write_file(path, b"new")
    assert path.read_bytes() == b"new"


def test_file_that_could_not_be_read_again_is_not_saved(path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_FILE_BYTES", 5)
    write_file(path, b"12345")
    with pytest.raises(StorageError, match="too large to be read again"):
        write_file(path, b"123456")
    assert read_file(path) == b"12345"


def test_nothing_stays_open(path):
    def next_free_number():
        fd = os.open(os.devnull, os.O_RDONLY)  # the system always takes the lowest one
        os.close(fd)
        return fd

    before = next_free_number()
    # One after the other. Inside of the lock, the number of the lock would be free again
    # at the end, and it would hide a file that is still open.
    write_file(path, b"new")
    read_file(path)
    with locked(path):
        pass
    assert next_free_number() == before


def test_folder_that_does_not_exist(tmp_path):
    with pytest.raises(StorageError, match=r"cannot save '.*my.vault': No such file"):
        write_file(tmp_path / "no" / "my.vault", b"new")


# --- Reading


def test_file_over_the_limit_is_refused(path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_FILE_BYTES", 5)
    path.write_bytes(b"123456")
    with pytest.raises(StorageError, match="too large"):
        read_file(path)


def test_endless_file_is_refused(monkeypatch):
    monkeypatch.setattr(stat, "S_ISREG", lambda _: True)  # so that only the limit is left
    with pytest.raises(StorageError, match="too large"):
        read_file(Path("/dev/zero"))


def test_missing_file(path):
    with pytest.raises(StorageError, match=r"cannot read '.*my.vault': No such file"):
        read_file(path)


def test_link_is_refused(path, tmp_path):
    real = tmp_path / "real.vault"
    real.write_bytes(b"content")
    path.symlink_to(real)
    with pytest.raises(StorageError, match=r"cannot read '.*my.vault'"):
        read_file(path)


def test_folder_and_named_pipe_are_refused_and_do_not_hang(path, tmp_path):
    os.mkfifo(path)
    with pytest.raises(StorageError, match="not a regular file"):
        read_file(path)
    with pytest.raises(StorageError, match="Is a directory"):
        read_file(tmp_path)


def test_file_of_another_user_is_refused(path, monkeypatch):
    path.write_bytes(b"")
    refuse_foreign_file(path)
    monkeypatch.setattr(os, "geteuid", lambda: path.stat().st_uid + 1)
    with pytest.raises(StorageError, match="belongs to another user"):
        refuse_foreign_file(path)


def test_name_of_the_file_cannot_play_with_the_terminal(tmp_path):
    with pytest.raises(StorageError) as caught:
        read_file(tmp_path / "x\x1b[2J\n\u202ey")
    assert r"x\x1b[2J\n\u202ey" in str(caught.value)


# --- A name for a new file


def test_free_name_is_accepted(path):
    refuse_bad_target(path)


def test_taken_name_is_refused(path, tmp_path):
    for taken in (tmp_path, path):
        path.write_bytes(b"")
        with pytest.raises(StorageError, match="is taken"):
            refuse_bad_target(taken)
    path.unlink()
    path.symlink_to(tmp_path / "unplugged-disk")
    with pytest.raises(StorageError, match="is taken"):
        refuse_bad_target(path)


def test_folder_that_is_missing_or_a_file_is_named(path, tmp_path):
    with pytest.raises(StorageError, match=r"cannot find the folder '.*usb'"):
        refuse_bad_target(tmp_path / "usb" / "my.vault")
    path.write_bytes(b"")
    with pytest.raises(StorageError, match=r"cannot find the folder '.*my.vault'"):
        refuse_bad_target(path / "my.vault")


def test_folder_that_we_may_not_look_into(path, monkeypatch):
    # The tests can run as root, who may look everywhere.
    monkeypatch.setattr(os, "stat", fail_with(errno.EACCES))
    monkeypatch.setattr(os, "lstat", fail_with(errno.EACCES))
    with pytest.raises(StorageError, match="cannot find the folder"):
        refuse_bad_target(path)


# --- The lock


def test_second_program_waits_and_then_gives_up(path, short_wait):
    with (
        locked(path),
        pytest.raises(StorageError, match="another program is changing"),
        locked(path),
    ):
        pytest.fail("two at the same time")
    with locked(path):
        pass


def test_lock_is_given_back_after_an_error(path, short_wait):
    with pytest.raises(ZeroDivisionError), locked(path):
        raise ZeroDivisionError
    with locked(path):
        pass


def test_lock_still_works_after_a_save(path, short_wait):
    # With a lock on the vault itself, this is where the second program gets in.
    with locked(path):
        write_file(path, b"new")
        with pytest.raises(StorageError, match="another program is changing"), locked(path):
            pytest.fail("two at the same time")


def test_lock_file_is_empty_private_and_stays(path):
    before = os.umask(0)
    try:
        with locked(path):
            pass
    finally:
        os.umask(before)
    lock = path.with_name("my.vault.lock")
    # Another user who can open this file could hold the lock forever.
    assert mode(lock) == 0o600
    assert lock.read_bytes() == b""


def test_two_vaults_in_one_folder_do_not_wait_for_each_other(path, short_wait):
    with locked(path), locked(path.with_name("other.vault")):
        pass


def test_lock_does_not_follow_a_link(path, tmp_path):
    path.with_name("my.vault.lock").symlink_to(tmp_path / "somewhere")
    with pytest.raises(StorageError, match=r"cannot lock '.*my.vault'"), locked(path):
        pytest.fail("followed the link")
    assert not (tmp_path / "somewhere").exists()


def test_drive_without_locks_is_an_error_and_not_a_lock(path, monkeypatch):
    monkeypatch.setattr(fcntl, "flock", fail_with(errno.ENOLCK))
    with (
        pytest.raises(StorageError, match="cannot lock the vault: No locks available"),
        locked(path),
    ):
        pytest.fail("went on without a lock")
