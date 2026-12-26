import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from vaultlite import Entry, add, create, delete, get, names, seal, storage
from vaultlite import vault as vault_module
from vaultlite.container import cost_of
from vaultlite.errors import BadVault, EntryError, StorageError, UnusablePassword, WrongPassword
from vaultlite.kdf import Cost

CHEAP = Cost(memory_kib=19 * 1024, passes=2, lanes=1)
MASTER = "correct horse \u00e9"
MAIL = Entry("tiger-lamp", "iji", "https://example.com", "pin 1234")


@pytest.fixture
def vault(tmp_path):
    path = tmp_path / "my.vault"
    create(path, MASTER, CHEAP)
    add(path, MASTER, "mail", MAIL)
    return path


@pytest.fixture
def unchanged(vault):
    """After the test, the vault must be the same file with the same bytes."""
    before = vault.stat().st_ino, vault.read_bytes()
    yield vault
    assert (vault.stat().st_ino, vault.read_bytes()) == before
    assert sorted(os.listdir(vault.parent)) == ["my.vault", "my.vault.lock"]


def run(code, *args):
    # A real second program. A thread would share too much with the test.
    return subprocess.Popen(  # noqa: S603
        [sys.executable, "-c", code, *map(str, args)], stdout=subprocess.PIPE, text=True
    )


# --- The operations


def test_a_whole_life(tmp_path):
    path = tmp_path / "my.vault"
    create(path, MASTER, CHEAP)
    assert names(path, MASTER) == []
    add(path, MASTER, "mail", MAIL)
    add(path, MASTER, "Zoo", Entry("lion"))
    add(path, MASTER, "bank", Entry("0000"))
    assert names(path, MASTER) == ["bank", "mail", "Zoo"]
    assert get(path, MASTER, "mail") == MAIL
    delete(path, MASTER, "mail")
    assert names(path, MASTER) == ["bank", "Zoo"]
    assert get(path, MASTER, "bank") == Entry("0000")


def test_name_is_found_in_every_spelling(vault):
    add(vault, MASTER, "cafe\u0301 ", Entry("x"))
    assert names(vault, MASTER) == ["caf\u00e9", "mail"]
    assert get(vault, MASTER, " caf\u00e9") == Entry("x")
    delete(vault, MASTER, "cafe\u0301")
    assert names(vault, MASTER) == ["mail"]


def test_vault_is_private_and_not_readable(vault):
    assert vault.stat().st_mode & 0o777 == 0o600
    for secret in (b"mail", b"tiger", b"iji", b"example", b"1234", b"entries"):
        assert secret not in vault.read_bytes()


def test_every_save_uses_new_random_values(vault):
    first = vault.read_bytes()
    add(vault, MASTER, "a", Entry("x"))
    second = vault.read_bytes()
    for start, end in ((22, 38), (38, 70), (70, 82)):  # salt, check, nonce
        assert first[start:end] != second[start:end]


def test_a_save_does_not_change_the_cost(tmp_path):
    cost = Cost(memory_kib=20 * 1024, passes=3, lanes=2)
    path = tmp_path / "my.vault"
    create(path, MASTER, cost)
    add(path, MASTER, "a", Entry("x"))
    delete(path, MASTER, "a")
    assert cost_of(path.read_bytes()) == cost


# --- Refused, and nothing is changed


def test_existing_file_is_never_replaced_by_create(unchanged):
    with pytest.raises(StorageError, match="already a file with this name"):
        create(unchanged, MASTER, CHEAP)


def test_create_does_not_replace_a_broken_link(tmp_path):
    path = tmp_path / "my.vault"
    path.symlink_to(tmp_path / "unplugged-disk")
    with pytest.raises(StorageError, match="already a file with this name"):
        create(path, MASTER, CHEAP)
    assert path.is_symlink()


def test_create_with_an_unusable_password_leaves_nothing_behind(tmp_path):
    with pytest.raises(UnusablePassword):
        create(tmp_path / "my.vault", "", CHEAP)
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize("name", ["mail", " mail\n"], ids=ascii)
def test_existing_entry_is_never_replaced(unchanged, name):
    with pytest.raises(EntryError, match="already an entry"):
        add(unchanged, MASTER, name, Entry("new"))
    assert get(unchanged, MASTER, "mail") == MAIL


@pytest.mark.parametrize("operation", [get, delete])
def test_unknown_name_is_an_error_and_is_not_repeated(unchanged, operation):
    with pytest.raises(EntryError, match="no entry with this name") as caught:
        operation(unchanged, MASTER, "Mail-secret")
    assert "secret" not in str(caught.value)


OPERATIONS = {
    "names": lambda path, master: names(path, master),
    "get": lambda path, master: get(path, master, "mail"),
    "add": lambda path, master: add(path, master, "a", Entry("x")),
    "delete": lambda path, master: delete(path, master, "mail"),
}
every_operation = pytest.mark.parametrize("operation", OPERATIONS.values(), ids=OPERATIONS)


@every_operation
def test_wrong_password(unchanged, operation):
    with pytest.raises(WrongPassword):
        operation(unchanged, "wrong")


@every_operation
def test_damaged_vault_is_not_saved_again(vault, operation):
    damaged = vault.read_bytes()[:-1]
    vault.write_bytes(damaged)
    with pytest.raises(BadVault):
        operation(vault, MASTER)
    assert vault.read_bytes() == damaged


@every_operation
def test_content_from_a_newer_version_is_not_saved_again(vault, operation):
    # To save it would delete everything that this version does not know.
    newer = seal(b'{"entries": {"mail": {"password": "x"}}, "folders": {}}', MASTER, CHEAP)
    vault.write_bytes(newer)
    with pytest.raises(BadVault, match="does not understand"):
        operation(vault, MASTER)
    assert vault.read_bytes() == newer


@every_operation
def test_wrong_path_leaves_nothing_behind(tmp_path, operation):
    with pytest.raises(StorageError, match="No such file"):
        operation(tmp_path / "typo.vault", MASTER)
    assert os.listdir(tmp_path) == []


@every_operation
def test_link_is_refused_and_stays_a_link(unchanged, tmp_path_factory, operation):
    link = tmp_path_factory.mktemp("other") / "link.vault"
    link.symlink_to(unchanged)
    with pytest.raises(StorageError):
        operation(link, MASTER)
    assert link.is_symlink()


def test_sudo_does_not_take_the_vault_away_from_its_owner(vault, monkeypatch):
    vault.with_name("my.vault.lock").unlink()
    monkeypatch.setattr(os, "geteuid", lambda: vault.stat().st_uid + 1)
    with pytest.raises(StorageError, match="another user"):
        add(vault, MASTER, "a", Entry("x"))
    # A lock file that belongs to root would lock the owner out as well.
    assert os.listdir(vault.parent) == ["my.vault"]
    assert get(vault, MASTER, "mail") == MAIL


# --- Several programs, and crashes


ADD_FIVE = """
import sys
from pathlib import Path
from vaultlite import Entry, add
for number in range(5):
    add(Path(sys.argv[1]), sys.argv[2], f"{sys.argv[3]}-{number}", Entry("x"))
"""


def test_no_entry_is_lost_if_many_programs_save_at_once(vault):
    programs = [run(ADD_FIVE, vault, MASTER, letter) for letter in "abcd"]
    assert [program.wait() for program in programs] == [0, 0, 0, 0]
    expected = [f"{letter}-{number}" for letter in "abcd" for number in range(5)]
    assert names(vault, MASTER) == [*expected, "mail"]


def test_two_programs_cannot_both_create(tmp_path, monkeypatch):
    path = tmp_path / "my.vault"

    def slow_write(path, data):
        # Between the question if the name is free and the write, there is almost no time.
        # Without this pause, the test is green even if there is no lock at all.
        time.sleep(0.1)
        storage.write_file(path, data)

    monkeypatch.setattr(vault_module, "write_file", slow_write)

    def attempt(master):
        try:
            create(path, master, CHEAP)
        except StorageError:
            return None
        return master

    with ThreadPoolExecutor(8) as pool:
        winners = [m for m in pool.map(attempt, "abcdefgh") if m]
    assert len(winners) == 1
    assert names(path, winners[0]) == []


def test_a_reader_never_sees_half_a_save(vault):
    done = threading.Event()

    def write():
        try:
            for number in range(20):
                add(vault, MASTER, f"n{number}", Entry("x" * 1000 * number + "x"))
        finally:
            done.set()

    writer = threading.Thread(target=write)
    writer.start()
    counts = []
    while not done.is_set():
        counts.append(len(names(vault, MASTER)))  # any damage would be an error here
    writer.join()
    assert counts == sorted(counts)
    assert len(names(vault, MASTER)) == 21


HOLD_THE_LOCK = """
import sys, time
from pathlib import Path
from vaultlite.storage import locked
with locked(Path(sys.argv[1])):
    print("locked", flush=True)
    time.sleep(60)
"""


def test_a_killed_program_does_not_lock_the_vault_forever(vault, monkeypatch):
    monkeypatch.setattr(storage, "LOCK_SECONDS", 0.2)
    program = run(HOLD_THE_LOCK, vault)
    try:
        assert program.stdout.readline() == "locked\n"
        with pytest.raises(StorageError, match="another program is changing"):
            add(vault, MASTER, "a", Entry("x"))
        assert get(vault, MASTER, "mail") == MAIL  # to read, nobody has to wait
    finally:
        program.kill()
        program.communicate()
    add(vault, MASTER, "a", Entry("x"))
    assert names(vault, MASTER) == ["a", "mail"]


DIE_DURING_A_SAVE = """
import os, signal, sys
from pathlib import Path
from vaultlite import Entry, add
setattr(os, sys.argv[3], lambda *_: os.kill(os.getpid(), signal.SIGKILL))
add(Path(sys.argv[1]), sys.argv[2], "new", Entry("tiger-new"))
"""


@pytest.mark.parametrize("step", ["fsync", "replace"])
def test_a_crash_during_a_save_keeps_the_old_vault(vault, step):
    before = vault.read_bytes()
    program = run(DIE_DURING_A_SAVE, vault, MASTER, step)
    program.communicate()
    assert program.returncode == -signal.SIGKILL
    assert vault.read_bytes() == before

    # Nobody could clean up, so the new file is still there. It is private and encrypted.
    (leftover,) = vault.parent.glob(".vaultlite-*")
    assert leftover.stat().st_mode & 0o777 == 0o600
    assert b"tiger" not in leftover.read_bytes()

    add(vault, MASTER, "new", Entry("x"))
    assert names(vault, MASTER) == ["mail", "new"]
