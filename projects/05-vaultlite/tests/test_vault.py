import errno
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from argon2.exceptions import HashingError

from vaultlite import (
    Entry,
    add,
    audit,
    change_master,
    copy,
    create,
    delete,
    get,
    kdf,
    names,
    seal,
    storage,
    upgrade,
)
from vaultlite import vault as vault_module
from vaultlite.container import cost_of
from vaultlite.errors import (
    BadVault,
    EntryError,
    StorageError,
    UnusablePassword,
    VaultError,
    WrongPassword,
)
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


# --- Another master password


def test_change_master(vault):
    change_master(vault, MASTER, "new master")
    with pytest.raises(WrongPassword):
        names(vault, MASTER)
    assert names(vault, "new master") == ["mail"]
    assert get(vault, "new master", "mail") == MAIL


def test_change_master_does_not_change_the_cost(tmp_path):
    cost = Cost(memory_kib=20 * 1024, passes=3, lanes=2)
    path = tmp_path / "my.vault"
    create(path, MASTER, cost)
    change_master(path, MASTER, "new master")
    assert cost_of(path.read_bytes()) == cost


@pytest.mark.parametrize("new", [MASTER, "correct horse e\u0301"], ids=ascii)
def test_change_to_the_same_password_is_refused(unchanged, new):
    # Whoever changes a password that somebody has seen must not only believe it is new.
    with pytest.raises(UnusablePassword, match="the same as the old one"):
        change_master(unchanged, MASTER, new)


@pytest.mark.parametrize("new", ["", "secret\udcff"], ids=ascii)
def test_change_to_an_unusable_password_is_refused(unchanged, new):
    with pytest.raises(UnusablePassword) as caught:
        change_master(unchanged, MASTER, new)
    assert "secret" not in str(caught.value)
    assert names(unchanged, MASTER) == ["mail"]


def test_wrong_old_password_is_the_error_even_if_both_are_the_same(unchanged):
    with pytest.raises(WrongPassword):
        change_master(unchanged, "wrong", "wrong")


# --- More expensive guesses


def test_upgrade(vault):
    after = Cost(memory_kib=21 * 1024, passes=3, lanes=1)
    assert upgrade(vault, MASTER, 21 * 1024, 3) == (CHEAP, after)
    assert cost_of(vault.read_bytes()) == after
    assert get(vault, MASTER, "mail") == MAIL


def test_upgrade_without_numbers_gives_the_default(vault):
    default = Cost()
    _, after = upgrade(vault, MASTER)
    assert (after.memory_kib, after.passes) == (default.memory_kib, default.passes)
    assert cost_of(vault.read_bytes()) == after


@pytest.mark.parametrize(
    ("memory_kib", "passes"), [(19 * 1024, 2), (0, 0), (22 * 1024, 2), (19 * 1024, 4)]
)
def test_upgrade_never_makes_a_guess_cheaper(tmp_path, memory_kib, passes):
    path = tmp_path / "my.vault"
    create(path, MASTER, Cost(21 * 1024, 3, 2))
    before, after = upgrade(path, MASTER, memory_kib, passes)
    assert before == Cost(21 * 1024, 3, 2)
    assert after == Cost(max(21 * 1024, memory_kib), max(3, passes), 2)
    assert cost_of(path.read_bytes()) == after


@pytest.mark.parametrize(("memory_kib", "passes"), [(1024 * 1024 + 1, 3), (20 * 1024, 11)])
def test_upgrade_over_the_limits_is_refused(unchanged, memory_kib, passes):
    # Such a vault would be saved, and then this program would refuse to open it.
    with pytest.raises(ValueError, match="allowed is"):
        upgrade(unchanged, MASTER, memory_kib, passes)


def test_upgrade_that_this_computer_cannot_do_keeps_the_old_vault(unchanged, monkeypatch):
    real = kdf.hash_secret_raw

    def small_computer(**options):
        if options["memory_cost"] > 19 * 1024:
            raise HashingError("Memory allocation error")
        return real(**options)

    monkeypatch.setattr(kdf, "hash_secret_raw", small_computer)
    with pytest.raises(VaultError, match="could not run: Memory allocation error"):
        upgrade(unchanged, MASTER, 20 * 1024, 2)
    assert get(unchanged, MASTER, "mail") == MAIL


# --- Backup and restore


@pytest.fixture
def usb(tmp_path):
    folder = tmp_path / "usb"
    folder.mkdir()
    return folder


def test_backup_and_restore(vault, usb):
    add(vault, MASTER, "bank", Entry("0000"))
    content = vault.read_bytes()
    vault.chmod(0o644)
    assert copy(vault, MASTER, usb / "backup.vault") == 2

    # The backup is encrypted, private and a normal vault.
    assert (usb / "backup.vault").read_bytes() == content
    assert (usb / "backup.vault").stat().st_mode & 0o777 == 0o600
    assert names(usb / "backup.vault", MASTER) == ["bank", "mail"]

    vault.unlink()
    assert copy(usb / "backup.vault", MASTER, vault) == 2
    assert vault.read_bytes() == content
    add(vault, MASTER, "new", Entry("x"))
    assert names(vault, MASTER) == ["bank", "mail", "new"]
    assert (usb / "backup.vault").read_bytes() == content


def test_old_backup_keeps_the_old_password_and_the_old_cost(vault, usb):
    # This is why a new master password does not help against somebody with an old copy.
    copy(vault, MASTER, usb / "backup.vault")
    change_master(vault, MASTER, "new master")
    upgrade(vault, "new master", 20 * 1024, 2)
    assert get(usb / "backup.vault", MASTER, "mail") == MAIL
    assert cost_of((usb / "backup.vault").read_bytes()) == CHEAP
    with pytest.raises(WrongPassword):
        copy(usb / "backup.vault", "new master", usb / "restored.vault")


def test_copy_never_replaces_a_file(unchanged, usb):
    other = usb / "other.vault"
    create(other, "another password", CHEAP)
    before = other.read_bytes()
    for source, master, target in (
        (unchanged, MASTER, other),
        (other, "another password", unchanged),
        (unchanged, MASTER, unchanged),
    ):
        with pytest.raises(StorageError, match="is taken"):
            copy(source, master, target)
    assert other.read_bytes() == before
    other.with_name("other.vault.lock").unlink()
    other.unlink()
    usb.rmdir()  # it is empty again, so no temporary file was left


def test_copy_does_not_write_through_a_link(vault, usb):
    (usb / "backup.vault").symlink_to(usb / "somewhere")
    with pytest.raises(StorageError, match="is taken"):
        copy(vault, MASTER, usb / "backup.vault")
    assert not (usb / "somewhere").exists()


def test_the_copy_is_what_was_checked(vault, usb, monkeypatch):
    # Somebody replaces the file while the password is checked, which takes half a second.
    checked = vault.read_bytes()
    real = vault_module.unseal

    def slow_unseal(sealed, password):
        vault.write_bytes(b"something else")
        return real(sealed, password)

    monkeypatch.setattr(vault_module, "unseal", slow_unseal)
    assert copy(vault, MASTER, usb / "backup.vault") == 1
    assert (usb / "backup.vault").read_bytes() == checked


def test_backup_on_a_full_disk_leaves_no_half_backup(unchanged, usb, monkeypatch):
    def full(_):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(StorageError, match=r"cannot save '.*backup.vault': No space left"):
        copy(unchanged, MASTER, usb / "backup.vault")
    assert os.listdir(usb) == ["backup.vault.lock"]
    (usb / "backup.vault.lock").unlink()
    usb.rmdir()


# --- Audit


def test_audit(unchanged):
    found = audit(unchanged, MASTER)
    assert found.master == []
    assert list(found.entries) == ["mail"]
    assert "common word" in found.entries["mail"][1]  # "tiger" is in the list of passaudit


def test_audit_with_other_words(unchanged):
    assert audit(unchanged, MASTER, {}).entries == {"mail": []}
    found = audit(unchanged, MASTER, {"correct": 1, "horse": 2, "lamp": 3})
    assert found.master != []
    assert found.entries["mail"] != []


# --- Refused, and nothing is changed


def test_existing_file_is_never_replaced_by_create(unchanged):
    with pytest.raises(StorageError, match="is taken"):
        create(unchanged, MASTER, CHEAP)


def test_create_does_not_replace_a_broken_link(tmp_path):
    path = tmp_path / "my.vault"
    path.symlink_to(tmp_path / "unplugged-disk")
    with pytest.raises(StorageError, match="is taken"):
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
    "change_master": lambda path, master: change_master(path, master, "new"),
    "upgrade": lambda path, master: upgrade(path, master, 20 * 1024, 2),
    "audit": audit,
    "copy": lambda path, master: copy(path, master, path.with_name("copy.vault")),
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
    assert sorted(os.listdir(vault.parent)) == ["my.vault", "my.vault.lock"]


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


def test_entry_is_saved_or_refused_while_the_master_password_changes(vault):
    # Two programs still use the old password. An entry that they confirmed must not be lost,
    # and after the change they must hear that the password is wrong now.
    adding = """
import sys, time
from pathlib import Path
from vaultlite import Entry, add
from vaultlite.errors import WrongPassword
for number in range(50):
    try:
        add(Path(sys.argv[1]), sys.argv[2], f"{sys.argv[3]}-{number}", Entry("x"))
    except WrongPassword:
        break
    print(f"{sys.argv[3]}-{number}", flush=True)
    time.sleep(0.1)  # who saves without a pause can keep the lock away from everybody else
"""
    programs = [run(adding, vault, MASTER, letter) for letter in "ab"]
    started = [program.stdout.readline().strip() for program in programs]
    change_master(vault, MASTER, "new master")
    rest = [program.communicate()[0].split() for program in programs]
    assert [program.returncode for program in programs] == [0, 0]
    confirmed = started + [name for found in rest for name in found]
    assert len(confirmed) < 100  # otherwise the change came after everything
    assert sorted(names(vault, "new master")) == sorted([*confirmed, "mail"])


DIE_DURING_A_SAVE = """
import os, signal, sys
from pathlib import Path
from vaultlite import Entry, add
setattr(os, sys.argv[3], lambda *_: os.kill(os.getpid(), signal.SIGKILL))
add(Path(sys.argv[1]), sys.argv[2], "new", Entry("tiger-new"))
"""

DIE_DURING_A_CHANGE = """
import os, signal, sys
from pathlib import Path
from vaultlite import change_master
real = os.replace
def replace(*names):
    if sys.argv[3] == "after":
        real(*names)
    os.kill(os.getpid(), signal.SIGKILL)
os.replace = replace
change_master(Path(sys.argv[1]), sys.argv[2], "new master")
"""


@pytest.mark.parametrize(
    ("moment", "right", "wrong"),
    [("before", MASTER, "new master"), ("after", "new master", MASTER)],
)
def test_after_a_crash_one_of_the_two_passwords_opens_the_vault(vault, moment, right, wrong):
    program = run(DIE_DURING_A_CHANGE, vault, MASTER, moment)
    program.communicate()
    assert program.returncode == -signal.SIGKILL
    assert get(vault, right, "mail") == MAIL
    with pytest.raises(WrongPassword):
        names(vault, wrong)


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
