import io
import os
import subprocess
import sys

import pytest
from terminal import run_in_terminal

from vaultlite import add, create, get, names
from vaultlite.entries import Entry
from vaultlite.errors import PromptError
from vaultlite.kdf import Cost
from vaultlite.prompts import StandardInput, Terminal

CHEAP = Cost(memory_kib=19 * 1024, passes=2, lanes=1)
MASTER = "correct horse \u00e9"
MASTER_LINE = MASTER.encode() + b"\n"
UTF8 = {"PYTHONUTF8": "1"}


@pytest.fixture
def vault(tmp_path):
    path = tmp_path / "my.vault"
    create(path, MASTER, CHEAP)
    add(path, MASTER, "mail", Entry("tiger-lamp"))
    return path


# --- In a real terminal


def test_nothing_that_is_typed_is_on_the_screen(tmp_path):
    path = tmp_path / "new.vault"
    typed = b"my long master password\n"
    made = run_in_terminal(
        ["create", path], ("New master password: ", typed), ("New master password again: ", typed)
    )
    assert made.code == 0
    assert "Created" in made.screen
    assert "long" not in made.screen
    assert names(path, "my long master password") == []


def test_add_and_get(vault):
    added = run_in_terminal(
        ["add", vault, "bank", "--note"],
        ("Master password: ", MASTER_LINE),
        ("New password for 'bank': ", b"river-stone \n"),
        ("New password for 'bank' again: ", b"river-stone \n"),
        ("Note: ", b"pin 1234\n"),
        ("Note again: ", b"pin 1234\n"),
        env=UTF8,
    )
    assert added.code == 0
    for secret in ("correct", "river", "1234"):
        assert secret not in added.screen
    # The space at the end is part of the password.
    assert get(vault, MASTER, "bank") == Entry("river-stone ", note="pin 1234")

    hidden = run_in_terminal(["get", vault, "bank"], ("Master password: ", MASTER_LINE), env=UTF8)
    assert "river" not in hidden.screen
    shown = run_in_terminal(
        ["get", vault, "bank", "--only-password"], ("Master password: ", MASTER_LINE), env=UTF8
    )
    assert shown.screen == "Master password: \r\nriver-stone \r\n"


def test_change_master(vault):
    new = b"another long password\n"
    changed = run_in_terminal(
        ["change-master", vault],
        ("Master password: ", MASTER_LINE),
        ("New master password: ", new),
        ("New master password again: ", new),
        env=UTF8,
    )
    assert changed.code == 0
    assert "Changed the master password" in changed.screen
    for secret in ("correct", "another"):
        assert secret not in changed.screen
    assert names(vault, "another long password") == ["mail"]


def test_typing_mistake_in_the_new_master_password_changes_nothing(vault):
    result = run_in_terminal(
        ["change-master", vault],
        ("Master password: ", MASTER_LINE),
        ("New master password: ", b"another long password\n"),
        ("New master password again: ", b"another long passwort\n"),
        env=UTF8,
    )
    assert result.code == 2
    assert "not the same" in result.screen
    assert names(vault, MASTER) == ["mail"]


def test_wrong_master_password_is_noticed_before_the_new_one_is_typed(vault):
    result = run_in_terminal(["change-master", vault], ("Master password: ", b"wrong\n"), env=UTF8)
    assert result.code == 4
    assert "New master" not in result.screen


def test_restore_asks_for_the_password_of_the_backup(vault, tmp_path):
    # It can be an older one than the password of the vault.
    result = run_in_terminal(
        ["restore", vault, tmp_path / "restored.vault"],
        ("Master password of the backup: ", MASTER_LINE),
        env=UTF8,
    )
    assert result.code == 0
    assert names(tmp_path / "restored.vault", MASTER) == ["mail"]


@pytest.mark.parametrize(
    ("name", "answer", "code"), [("bank", b"wrong\n", 4), ("mail", MASTER_LINE, 1)]
)
def test_early_mistake_is_noticed_before_the_next_question(vault, name, answer, code):
    result = run_in_terminal(["add", vault, name], ("Master password: ", answer), env=UTF8)
    assert result.code == code
    assert "New password" not in result.screen


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (b"tiger\x1b[Dlamp\n", "arrow key"),  # what the left arrow key sends
        (b"tiger\tlamp\n", "control character"),
        (b"\n", "at least 1 character"),
        (b"x" * 5000 + b"\n", "too long"),  # Linux gives the program only 4095 of them
        (b"\xff\n", "not text"),
        (b"\x04", "not answered"),  # Ctrl+D
    ],
    ids=["arrow", "tab", "empty", "long", "latin1", "ctrl-d"],
)
def test_answer_that_would_be_stored_wrongly_is_refused(vault, answer, reason):
    before = vault.read_bytes()
    result = run_in_terminal(
        ["add", vault, "bank"],
        ("Master password: ", MASTER_LINE),
        ("New password for 'bank': ", answer),
        env=UTF8,
    )
    assert result.code == 2
    assert reason in result.screen
    assert "again" not in result.screen
    assert "Traceback" not in result.screen
    assert vault.read_bytes() == before


@pytest.mark.parametrize(
    ("answer", "reason"),
    [("x" * 1001, "too long"), ("\u00e9" * 501, "too long"), ("\udcff", "not text")],
    ids=["1001 letters", "1002 bytes", "half a character"],
)
def test_limits_of_a_terminal(monkeypatch, answer, reason):
    monkeypatch.setattr("getpass.getpass", lambda _: answer)
    with pytest.raises(PromptError, match=reason):
        Terminal().ask("?")


def test_the_longest_answer(monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda _: "\u00e9" * 500)
    assert Terminal().ask("?") == "\u00e9" * 500


def test_two_different_answers_store_nothing(vault):
    result = run_in_terminal(
        ["add", vault, "bank"],
        ("Master password: ", MASTER_LINE),
        ("New password for 'bank': ", b"river-stone\n"),
        ("again: ", b"river-stome\n"),
        env=UTF8,
    )
    assert result.code == 2
    assert "not the same" in result.screen
    assert "river" not in result.screen
    assert names(vault, MASTER) == ["mail"]


def test_ctrl_c_stops_and_the_terminal_shows_typing_again(vault):
    result = run_in_terminal(["list", vault], ("Master password: ", b"half\x03"))
    assert result.code == 130
    assert result.shows_typing
    assert result.screen == "Master password: \r\nvaultlite: stopped\r\n"


def test_question_is_not_part_of_the_output(vault, tmp_path):
    # So "vaultlite get ... --only-password | wl-copy" works, and copies only the password.
    code = "import os, sys; os.dup2(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT), 1)"
    output = tmp_path / "output"
    (tmp_path / "sitecustomize.py").write_text(
        code.replace("sys.argv[1]", repr(str(output))), encoding="utf-8"
    )
    result = run_in_terminal(
        ["get", vault, "mail", "--only-password"],
        ("Master password: ", MASTER_LINE),
        env={**UTF8, "PYTHONPATH": str(tmp_path)},
    )
    assert result.code == 0
    assert output.read_bytes() == b"tiger-lamp"


# --- Without a terminal


def run_without_terminal(*arguments, **options):
    # A new session has no terminal, like a program that cron starts.
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "vaultlite", *map(str, arguments)],
        capture_output=True,
        start_new_session=True,
        env={**os.environ, **UTF8},
        check=False,
        **options,
    )


def test_without_a_terminal_nothing_is_asked(vault):
    # Python would warn that the input may be visible, and then read it anyway.
    result = run_without_terminal("list", vault, input=MASTER_LINE)
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr == (
        b"vaultlite: there is no terminal that can hide a password. A script can use --stdin\n"
    )


def test_stdin(vault):
    result = run_without_terminal("get", vault, "mail", "--show", "--stdin", input=MASTER_LINE)
    assert (result.returncode, result.stdout) == (0, b"password  tiger-lamp\n")
    assert result.stderr == b""


def test_stdin_cannot_be_the_terminal(vault):
    result = run_in_terminal(["list", vault, "--stdin"])
    assert result.code == 2
    assert "a terminal shows the text" in result.screen


def test_stdin_that_is_closed(vault):
    result = run_without_terminal("list", vault, "--stdin", preexec_fn=lambda: os.close(0))
    assert result.returncode == 2
    assert b"needs a pipe or a file" in result.stderr


def test_stdin_that_cannot_be_read(vault, tmp_path):
    with open(tmp_path / "write-only", "wb") as handle:
        result = run_without_terminal("list", vault, "--stdin", stdin=handle)
    assert result.returncode == 2
    assert b"cannot read the standard input: Bad file descriptor" in result.stderr


def given(monkeypatch, data, encoding="utf-8"):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding))


@pytest.mark.parametrize("data", [b"a\n b \n", b"a\n b ", b"a\r\n b \r\n"])
def test_one_answer_for_each_line(monkeypatch, data):
    given(monkeypatch, data)
    source = StandardInput(2)
    assert source.ask("?") == "a"
    assert source.ask_new("?") == " b "  # and no second time


@pytest.mark.parametrize(
    ("data", "count", "lines"),
    [
        (b"", 2, 1),
        (b"a\n", 2, 1),
        (b"a\nb\nc\n", 2, 3),
        (b"a\nb\n\n", 2, 3),
        # A private key in place of a password. Only its first line would be stored.
        (b"a\n-----BEGIN KEY-----\nMIIE\n-----END KEY-----\n", 2, 4),
    ],
)
def test_wrong_number_of_lines(monkeypatch, data, count, lines):
    given(monkeypatch, data)
    with pytest.raises(PromptError, match=rf"has {lines} line\(s\) and not {count}"):
        StandardInput(count)


def test_stdin_that_is_not_text(monkeypatch):
    given(monkeypatch, b"\xff\xfe\n")
    with pytest.raises(PromptError, match="not text"):
        StandardInput(1)


@pytest.mark.parametrize(
    ("answer", "min_length", "reason"),
    [
        ("", 1, "at least 1 character"),
        ("a" * 14, 15, "at least 15 character"),
        ("tiger\u202elamp", 1, "control character"),
        ("tiger\x00lamp", 1, "control character"),
    ],
    ids=ascii,
)
def test_new_answer_that_is_refused(monkeypatch, answer, min_length, reason):
    given(monkeypatch, answer.encode() + b"\n")
    with pytest.raises(PromptError, match=reason) as caught:
        StandardInput(1).ask_new("?", min_length)
    assert "tiger" not in str(caught.value)


def test_an_old_password_can_be_anything(monkeypatch):
    # Maybe another program made the vault. The rules are only for a new password.
    given(monkeypatch, b"\t\n")
    assert StandardInput(1).ask("?") == "\t"
