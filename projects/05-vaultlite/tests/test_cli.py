import gzip
import io
import os
import subprocess
import sys
from functools import partial
from pathlib import Path

import pytest

from vaultlite import Entry, add, cli, create, get
from vaultlite.container import cost_of
from vaultlite.kdf import Cost

CHEAP = Cost(memory_kib=19 * 1024, passes=2, lanes=1)
MASTER = "my long master password"
MAIL = Entry("tiger-lamp", "iji", "https://example.com", "pin 1234")


@pytest.fixture
def vault(tmp_path):
    path = tmp_path / "my.vault"
    create(path, MASTER, CHEAP)
    add(path, MASTER, "mail", MAIL)
    return path


@pytest.fixture
def run(monkeypatch, capsys):
    """Run a command with --stdin, and return the exit code, the output and the errors."""
    monkeypatch.setattr(cli, "create", partial(create, cost=CHEAP))

    def _run(*arguments, lines=(MASTER,), stdin=("--stdin",)):
        data = "".join(f"{line}\n" for line in lines)
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data.encode()), "utf-8"))
        code = cli.main([*map(str, arguments), *stdin])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def refuse_to_ask(question):
    pytest.fail(f"the program asked: {question}")


# --- What each command does


def test_a_whole_life(run, tmp_path):
    path = tmp_path / "new.vault"
    code, out, _ = run("create", path)
    assert code == 0
    assert "nobody can open it" in out
    assert run("list", path) == (0, "", "vaultlite: the vault is empty\n")
    added = run("add", path, "mail", "--username", "iji", lines=[MASTER, "tiger-lamp"])
    assert added == (0, "Added 'mail'\n", "")
    assert run("add", path, " Zoo", lines=[MASTER, "lion"])[:2] == (0, "Added 'Zoo'\n")
    assert run("list", path) == (0, "mail\nZoo\n", "")
    assert get(path, MASTER, "mail") == Entry("tiger-lamp", "iji")
    assert run("delete", path, "mail") == (0, "Deleted 'mail'\n", "")
    assert run("list", path) == (0, "Zoo\n", "")


def test_add_stores_everything_in_its_own_field(run, vault):
    options = ["--note", "--url", "https://example.com/a", "--username", "u"]
    code, *_ = run("add", vault, "a", *options, lines=[MASTER, " p ", "n"])
    assert code == 0
    assert get(vault, MASTER, "a") == Entry(" p ", "u", "https://example.com/a", "n")


def test_get_shows_secrets_only_on_request(run, vault):
    assert run("get", vault, "mail") == (
        0,
        "username  iji\n"
        "url       https://example.com\n"
        "password  (hidden, --show prints it)\n"
        "note      (hidden, --show prints it)\n",
        "",
    )
    assert run("get", vault, "mail", "--show")[1] == (
        "username  iji\nurl       https://example.com\npassword  tiger-lamp\nnote      pin 1234\n"
    )


def test_get_leaves_out_what_is_empty(run, vault):
    add(vault, MASTER, "a", Entry("x"))
    assert run("get", vault, "a")[1] == "password  (hidden, --show prints it)\n"


@pytest.mark.parametrize("password", ["tiger-lamp", " \u00e9\U0001f600 ", "a\nb\x1b[2J"], ids=ascii)
def test_only_password_is_exact_in_a_pipe(run, vault, password):
    add(vault, MASTER, "a", Entry(password))
    # No line break at the end: pasted into a website, it would press Enter.
    assert run("get", vault, "a", "--only-password") == (0, password, "")


@pytest.mark.parametrize("option", ["--show", "--only-password"])
def test_terminal_never_obeys_the_content(run, vault, option, monkeypatch):
    # This text would delete the screen and change the title of the window.
    add(vault, MASTER, "a", Entry("x\x1b[2J\x1b]0;hi\x07\u202ey", note="n\r\x9b2J\nb"))
    monkeypatch.setattr("_pytest.capture.CaptureIO.isatty", lambda _: True, raising=False)
    code, out, _ = run("get", vault, "a", option)
    assert code == 0
    assert r"x\x1b[2J\x1b]0;hi\x07\u202ey" in out
    assert all(c == "\n" or c.isprintable() for c in out)
    if option == "--show":
        assert r"n\r\x9b2J\nb" in out


def test_generated_password_is_stored_and_not_shown(run, vault):
    code, out, err = run("add", vault, "a", "--generate")
    password = get(vault, MASTER, "a").password
    assert (code, len(password)) == (0, 20)
    assert password not in out + err
    run("add", vault, "b", "--generate", "--length", "30", "--no-symbols")
    password = get(vault, MASTER, "b").password
    assert len(password) == 30
    assert password.isalnum()


def test_generate(run):
    passwords = {run("generate", stdin=())[1] for _ in range(5)}
    assert [len(password) for password in passwords] == [20] * 5
    assert not any(password.endswith("\n") for password in passwords)
    code, out, _ = run("generate", "--length", "12", "--no-symbols", stdin=())
    assert (code, len(out), out.isalnum()) == (0, 12, True)
    assert len(run("generate", "--length", "128", stdin=())[1]) == 128


def test_change_master(run, vault):
    code, out, err = run("change-master", vault, lines=[MASTER, "another long password"])
    assert (code, err) == (0, "")
    assert "copies still open with the old one" in out
    assert MASTER not in out
    assert "another" not in out
    assert get(vault, "another long password", "mail") == MAIL
    assert run("list", vault)[0] == 4


def test_upgrade(run, vault):
    code, out, _ = run("upgrade", vault, "--memory", "21", "--passes", "3")
    assert (code, out) == (
        0,
        "One guess now takes 21 MiB of memory and 3 passes. "
        "Before, it was 19 MiB of memory and 2 passes.\n",
    )
    assert cost_of(vault.read_bytes()) == Cost(21 * 1024, 3, 1)
    code, out, _ = run("upgrade", vault, "--memory", "20", "--passes", "2")
    assert (code, out) == (
        0,
        "Nothing to upgrade. One guess already takes 21 MiB of memory and 3 passes.\n",
    )
    assert cost_of(vault.read_bytes()) == Cost(21 * 1024, 3, 1)


def test_upgrade_without_options_gives_the_default(run, vault):
    assert "now takes 256 MiB of memory and 3 passes" in run("upgrade", vault)[1]
    assert cost_of(vault.read_bytes()) == Cost(256 * 1024, 3, 1)


def test_backup_and_restore(run, vault, tmp_path):
    backup, before = tmp_path / "backup.vault", vault.read_bytes()
    code, out, err = run("backup", vault, backup)
    assert (code, err) == (0, "")
    assert "Entries: 1." in out
    assert "master password of today" in out
    assert backup.read_bytes() == before

    # The usual reason for a restore. The damaged file stays, under another name.
    vault.write_bytes(before[:100])
    assert run("list", vault)[0] == 3
    assert run("restore", backup, vault)[0] == 3
    assert vault.read_bytes() == before[:100]
    vault.rename(tmp_path / "damaged.vault")
    assert run("restore", backup, vault) == (0, "The vault is back. Entries: 1\n", "")
    assert run("list", vault) == (0, "mail\n", "")
    assert (tmp_path / "damaged.vault").read_bytes() == before[:100]


# --- Audit


def test_audit_of_a_good_vault(run, tmp_path):
    path = tmp_path / "good.vault"
    create(path, MASTER, CHEAP)
    expected = "To change: 0 of 1 passwords, the master password included. "
    assert run("audit", path) == (0, expected + "Compared with 219 common words.\n", "")
    for name in ("a", "b"):
        run("add", path, name, "--generate")
    code, out, err = run("audit", path)
    assert (code, err) == (0, "")
    assert out.startswith("To change: 0 of 3 passwords")


def test_audit_of_a_weak_vault(run, tmp_path):
    # An entry with this name must not look like the real master password.
    path = tmp_path / "weak.vault"
    create(path, "Password1!", CHEAP)
    add(path, "Password1!", "master password", Entry("Wn4%hRe7Yb"))
    add(path, "Password1!", "mail", Entry("dragon", "iji", note="pin 1234"))
    add(path, "Password1!", "shop", Entry("dragon"))
    before = path.read_bytes()
    assert run("audit", path, lines=["Password1!"]) == (
        5,
        "master password\n"
        "  - Too easy to guess: about 10^2 guesses.\n"
        "  - Contains a common word or password. Swapping letters for symbols does not help.\n"
        "'mail'\n"
        "  - Too easy to guess: about 10^1 guesses.\n"
        "  - Contains a common word or password. Swapping letters for symbols does not help.\n"
        "  - The same as for 'shop'. A thief tries it there too.\n"
        "'shop'\n"
        "  - Too easy to guess: about 10^1 guesses.\n"
        "  - Contains a common word or password. Swapping letters for symbols does not help.\n"
        "  - The same as for 'mail'. A thief tries it there too.\n"
        "To change: 3 of 4 passwords, the master password included. "
        "Compared with 219 common words.\n",
        "",
    )
    assert path.read_bytes() == before


@pytest.mark.parametrize("weak", ["master", "entry"])
def test_one_weak_password_is_enough_for_the_exit_code(run, tmp_path, weak):
    path = tmp_path / "a.vault"
    master = "dragon" if weak == "master" else MASTER
    create(path, master, CHEAP)
    add(path, master, "a", Entry("dragon!" if weak == "entry" else "Wn4%hRe7Yb"))
    code, out, _ = run("audit", path, lines=[master])
    assert code == 5
    assert "To change: 1 of 2" in out


def test_audit_with_a_word_list(run, tmp_path):
    path, words = tmp_path / "a.vault", tmp_path / "words.txt"
    create(path, MASTER, CHEAP)
    add(path, MASTER, "a", Entry("zebra-lamp"))
    assert run("audit", path)[0] == 0
    words.write_text("zebra\nlamp\n", encoding="utf-8")
    code, out, _ = run("audit", path, "--wordlist", words)
    assert code == 5
    assert "'a'\n  - Too easy to guess: about 10^2 guesses.\n" in out
    assert "Compared with 221 common words." in out  # together with the ones of passaudit


@pytest.mark.parametrize("make", [gzip.compress, lambda data: data.decode().encode("utf-16")])
def test_word_list_that_is_not_text_is_refused(run, vault, tmp_path, monkeypatch, make):
    # It has no usable word, so without an error, every password would look better.
    words = tmp_path / "rockyou.txt.gz"
    words.write_bytes(make(b"tiger\nlamp\n" * 100))
    monkeypatch.setattr("getpass.getpass", refuse_to_ask)
    code, out, err = run("audit", vault, "--wordlist", words, stdin=())
    assert (code, out) == (3, "")
    assert "rockyou.txt.gz' is not a text file" in err


@pytest.mark.parametrize("damage", [slice(0, -1), slice(0, 100)])
def test_damaged_vault_is_never_a_good_result(run, vault, damage):
    vault.write_bytes(vault.read_bytes()[damage])
    code, out, _ = run("audit", vault)
    assert (code, out) == (3, "")


def test_audit_cannot_use_the_network(vault):
    # Python cannot open a connection without this module. Even the first characters of a hash
    # would help somebody who has a copy of the vault.
    code = "import sys; from vaultlite.cli import main; main(); print('_socket' in sys.modules)"
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, "audit", vault, "--stdin"],
        input=MASTER.encode(),
        capture_output=True,
        check=True,
    )
    assert b"To change: 1 of 2 passwords" in result.stdout
    assert result.stdout.endswith(b"\nFalse\n")


# --- Refused


@pytest.mark.parametrize(
    ("arguments", "lines", "code", "reason"),
    [
        (["list"], ["wrong"], 4, "wrong password"),
        (["list"], [""], 2, "the password is empty"),
        (["get", "a"], [MASTER], 1, "no entry"),
        (["delete", "a"], [MASTER], 1, "no entry"),
        (["add", "mail"], [MASTER, "new"], 1, "already an entry"),
        (["add", "mail", "--generate"], [MASTER], 1, "already an entry"),
        (["add", "a"], ["wrong", "new"], 4, "wrong password"),
        (["add", "a"], [MASTER], 2, "1 line(s) and not 2"),
        (["add", "a"], [MASTER, ""], 2, "at least 1 character"),
        (["add", "a", "--generate"], [MASTER, "new"], 2, "2 line(s) and not 1"),
        (["add", "a", "--generate", "--note"], [MASTER], 2, "1 line(s) and not 2"),
        (["add", "a", "--length", "20"], [MASTER, "new"], 2, "only for --generate"),
        (["add", "a", "--no-symbols"], [MASTER, "new"], 2, "only for --generate"),
        (["create"], [MASTER], 3, "is taken"),
        (["change-master"], ["wrong", "another long password"], 4, "wrong password"),
        (["change-master"], [MASTER], 2, "1 line(s) and not 2"),
        (["change-master"], [MASTER, "m" * 14], 2, "at least 15"),
        (["change-master"], [MASTER, "another long\x1b[Dpassword"], 2, "arrow key"),
        (["change-master"], [MASTER, MASTER], 2, "the same as the old one"),
        (["change-master"], [MASTER, "a" * 15], 2, "about 10^2 guesses. Contains repeated"),
        (["audit"], ["wrong"], 4, "wrong password"),
        (["audit"], [MASTER, "new"], 2, "2 line(s) and not 1"),
        (["audit", "--wordlist", "/no-such-file"], [MASTER], 3, "'/no-such-file': No such file"),
        (["audit", "--wordlist", "/"], [MASTER], 3, "word list '/': Is a directory"),
        (["upgrade", "--memory", "20"], ["wrong"], 4, "wrong password"),
        (["backup", "/no-such-folder/b.vault"], [MASTER], 3, "find the folder '/no-such-folder'"),
    ],
)
def test_error_changes_nothing(run, vault, arguments, lines, code, reason):
    before = vault.stat().st_ino, vault.read_bytes()
    command, *rest = arguments
    found, out, err = run(command, vault, *rest, lines=lines)
    assert (found, out) == (code, "")
    assert err.startswith("vaultlite: ")
    assert reason in err
    assert (vault.stat().st_ino, vault.read_bytes()) == before


@pytest.mark.parametrize("wrong", ["password", "damage"])
@pytest.mark.parametrize("command", ["backup", "restore"])
def test_nothing_is_copied_if_the_file_does_not_open(run, vault, tmp_path, command, wrong):
    # To find out on the day when the vault is gone would be too late.
    if wrong == "damage":
        vault.write_bytes(vault.read_bytes()[:-1])
    lines = ["wrong"] if wrong == "password" else [MASTER]
    code, out, _ = run(command, vault, tmp_path / "copy.vault", lines=lines)
    assert (code, out) == ({"password": 4, "damage": 3}[wrong], "")
    assert not (tmp_path / "copy.vault").exists()


@pytest.mark.parametrize("command", ["create", "backup", "restore"])
@pytest.mark.parametrize("target", ["my.vault", ".", "usb/my.vault"])
def test_nobody_types_the_password_for_a_bad_target(
    run, vault, tmp_path, monkeypatch, command, target
):
    # "usb" is a disk that is not plugged in.
    monkeypatch.setattr("getpass.getpass", refuse_to_ask)
    source = [] if command == "create" else [vault]
    before = sorted(tmp_path.iterdir())
    code, _, err = run(command, *source, tmp_path / target, stdin=())
    assert code == 3
    assert "is taken" in err or "cannot find the folder" in err
    assert sorted(tmp_path.iterdir()) == before


def test_restore_says_which_file_is_missing(run, tmp_path):
    code, _, err = run("restore", tmp_path / "typo.vault", tmp_path / "my.vault")
    assert code == 3
    assert "typo.vault': No such file" in err


@pytest.mark.parametrize(
    "command",
    [
        ["list"],
        ["get", "mail"],
        ["add", "a"],
        ["delete", "mail"],
        ["change-master"],
        ["upgrade"],
        ["audit"],
        ["backup", "copy.vault"],
        ["restore", "copy.vault"],
    ],
    ids=lambda command: command[0],
)
@pytest.mark.parametrize("content", [None, b"", b"x" * 200])
def test_nobody_types_the_password_for_a_file_that_is_no_vault(
    run, tmp_path, monkeypatch, command, content
):
    monkeypatch.setattr("getpass.getpass", refuse_to_ask)
    path = tmp_path / "typo.vault"
    if content is not None:
        path.write_bytes(content)
    code, _, err = run(command[0], path, *command[1:], stdin=())
    assert code == 3
    assert "No such file" in err or "not a vaultlite file" in err


def test_create_does_not_ask_if_the_name_is_taken(run, vault, monkeypatch):
    monkeypatch.setattr("getpass.getpass", refuse_to_ask)
    assert run("create", vault, stdin=())[0] == 3


@pytest.mark.parametrize(("length", "code"), [(14, 2), (15, 0)])
def test_master_password_has_a_minimum_length(run, tmp_path, length, code):
    path = tmp_path / "new.vault"
    found, _, err = run("create", path, lines=["river-stone-hat"[:length]])
    assert found == code
    assert ("at least 15" in err) == bool(code)
    assert path.exists() == (code == 0)


@pytest.mark.parametrize("master", ["a" * 15, "123456789012345", "Password12345678", "qwerty" * 3])
def test_long_master_password_can_be_too_easy(run, tmp_path, master):
    path = tmp_path / "new.vault"
    code, out, err = run("create", path, lines=[master])
    assert (code, out) == (2, "")
    assert "choose another master password. Too easy to guess" in err
    assert master not in err
    assert not path.exists()


def test_short_master_password_of_another_program_still_opens(run, tmp_path):
    path = tmp_path / "old.vault"
    create(path, "short", CHEAP)
    assert run("list", path, lines=["short"])[0] == 0


@pytest.mark.parametrize(
    "arguments",
    [
        ["add", "VAULT", "a", "tiger-lamp"],
        ["add", "VAULT", "a", "--password", "tiger-lamp"],
        ["add", "VAULT", "a", "--password=tiger-lamp"],
        ["get", "VAULT", "mail", "--master", "tiger-lamp"],
        ["list", "VAULT", "tiger-lamp"],
        ["generate", "tiger-lamp"],
        ["change-master", "VAULT", "tiger-lamp"],
        ["backup", "VAULT", "copy.vault", "tiger-lamp"],
    ],
)
def test_password_as_an_argument_is_refused_and_not_repeated(run, vault, arguments):
    before = vault.read_bytes()
    code, out, err = run(*[vault if a == "VAULT" else a for a in arguments], stdin=())
    assert code == 2
    assert "change it" in err
    assert "tiger" not in out + err
    assert vault.read_bytes() == before


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["add", "x.vault"],
        ["get", "x.vault", ""],
        ["get", "x.vault", "a\nb"],
        ["get", "x.vault", "a", "--show", "--only-password"],
        ["get", "x.vault", "a", "--sho"],
        ["add", "x.vault", "a", "--username", "a\nb"],
        ["add", "x.vault", "a", "--url", "a\x1b[2J"],
        ["add", "x.vault", "a", "--url", "\udcff"],  # an argument with a broken byte
        ["upgrade", "x.vault", "--memory", "18"],
        ["upgrade", "x.vault", "--memory", "1025"],
        ["upgrade", "x.vault", "--memory", "256MiB"],
        ["upgrade", "x.vault", "--passes", "1"],
        ["upgrade", "x.vault", "--passes", "11"],
        ["backup", "x.vault"],
        ["restore", "x.vault"],
        ["generate", "--length", "11"],
        ["generate", "--length", "129"],
        ["generate", "--length", "\u0662\u0660"],
        ["generate", "--length", "9" * 5000],
    ],
    ids=lambda arguments: ascii(arguments)[:60],
)
def test_usage_errors(run, arguments, monkeypatch):
    monkeypatch.setattr("getpass.getpass", refuse_to_ask)
    try:
        code, out, _ = run(*arguments, stdin=())
    except SystemExit as stopped:
        code, out = stopped.code, ""
    assert (code, out) == (2, "")


def test_errors_never_have_a_password(run, vault):
    secret = "tiger-\u202e"
    _, out, err = run("add", vault, "a", lines=[MASTER, secret])
    assert err != ""
    for text in (MASTER, "tiger"):
        assert text not in out + err


# --- The real program


def test_name_that_the_terminal_does_not_know(vault):
    add(vault, MASTER, "\U0001f600", Entry("x"))
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "vaultlite", "list", vault, "--stdin"],
        input=MASTER.encode(),
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "ascii"},
        check=True,
    )
    assert result.stdout == b"mail\n\\U0001f600\n"


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full")
@pytest.mark.parametrize("option", ["--show", "--only-password"])
def test_output_that_cannot_be_written_is_an_error(vault, option):
    with open("/dev/full", "wb") as full:
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "vaultlite", "get", vault, "mail", option, "--stdin"],
            input=MASTER.encode(),
            stdout=full,
            stderr=subprocess.PIPE,
            # With this variable, Python writes at once and hides a missing flush.
            env={**os.environ, "PYTHONUNBUFFERED": ""},
            check=False,
        )
    assert result.returncode == 3
    assert result.stderr == b"vaultlite: cannot write the output: No space left on device\n"


def test_installed_command():
    program = Path(sys.executable).with_name("vaultlite")
    result = subprocess.run([program, "--version"], capture_output=True, check=True)  # noqa: S603
    assert result.stdout == b"1.0.0\n"
