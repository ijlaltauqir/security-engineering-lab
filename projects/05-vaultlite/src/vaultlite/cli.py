"""Command line interface.

A password is only printed after --show or --only-password, or if it is made by "generate".
Most mistakes are found before the program asks for the master password.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from passaudit.strength import bundled_words, load_words

from vaultlite import __version__
from vaultlite.container import DEFAULT_COST, cost_of
from vaultlite.entries import UNSAFE_IN_A_LINE, Entry, clean_name, refuse_unsafe_line
from vaultlite.errors import (
    EntryError,
    PromptError,
    StorageError,
    UnusablePassword,
    VaultError,
    WrongPassword,
)
from vaultlite.generator import DEFAULT_LENGTH, MAX_LENGTH, MIN_LENGTH, generate
from vaultlite.kdf import MEMORY_LIMITS_KIB, PASSES_LIMITS, Cost
from vaultlite.prompts import StandardInput, Terminal
from vaultlite.storage import read_file, refuse_bad_target
from vaultlite.vault import (
    add,
    audit,
    change_master,
    check_free,
    copy,
    create,
    delete,
    get,
    names,
    upgrade,
)
from vaultlite.weakness import too_easy

EXIT_DONE = 0
EXIT_ENTRY = 1
EXIT_USAGE = 2
EXIT_FILE = 3
EXIT_WRONG_PASSWORD = 4
EXIT_WEAK = 5
EXIT_STOPPED = 130  # what a shell shows after Ctrl+C

# All errors that are not here are about the file or the memory.
EXIT_CODES = {
    EntryError: EXIT_ENTRY,
    PromptError: EXIT_USAGE,
    UnusablePassword: EXIT_USAGE,
    WrongPassword: EXIT_WRONG_PASSWORD,
}

# NIST SP 800-63B-4 asks for 15 characters when the password is the only protection.
MIN_MASTER_LENGTH = 15
MEMORY_LIMITS_MIB = tuple(kib // 1024 for kib in MEMORY_LIMITS_KIB)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultlite",
        description="Keep passwords in one encrypted file.",
        epilog="Exit codes: 0 done, 1 no entry with this name, or the name is taken, 2 usage "
        "error or an answer that cannot be used, 3 the file could not be read or saved, "
        "4 wrong master password, 5 audit found a weak password, 130 stopped with Ctrl+C.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    stdin = argparse.ArgumentParser(add_help=False)
    stdin.add_argument(
        "--stdin",
        action="store_true",
        help="for scripts: read the answers from the standard input, one on each line. First "
        "the master password, then the new password, then the note",
    )
    vault = argparse.ArgumentParser(add_help=False, parents=[stdin])
    vault.add_argument("vault", type=Path, metavar="VAULT", help="the file, such as my.vault")
    entry = argparse.ArgumentParser(add_help=False)
    entry.add_argument("name", type=parse_name, metavar="NAME", help="the name of the entry")
    random = argparse.ArgumentParser(add_help=False)
    random.add_argument(
        "--length",
        type=whole_number(MIN_LENGTH, MAX_LENGTH),
        metavar="N",
        help=f"from {MIN_LENGTH} to {MAX_LENGTH} (default: {DEFAULT_LENGTH})",
    )
    random.add_argument("--no-symbols", action="store_true", help="only letters and digits")

    def command(name, run, parents, text):
        made = commands.add_parser(name, parents=parents, help=text, allow_abbrev=False)
        made.set_defaults(run=run)
        return made

    command("create", run_create, [vault], "make a new, empty vault")
    adding = command("add", run_add, [vault, entry, random], "add an entry")
    adding.add_argument("--username", type=parse_line, default="", metavar="TEXT")
    adding.add_argument("--url", type=parse_line, default="", metavar="TEXT")
    adding.add_argument("--note", action="store_true", help="also ask for a note, hidden")
    adding.add_argument(
        "--generate", action="store_true", help="make a random password and do not ask for one"
    )
    getting = command("get", run_get, [vault, entry], "show an entry")
    how = getting.add_mutually_exclusive_group()
    how.add_argument("--show", action="store_true", help="show the password and the note too")
    how.add_argument(
        "--only-password",
        action="store_true",
        help="print nothing else. In a pipe there is no line break at the end",
    )
    command("list", run_list, [vault], "show the names of all entries")
    command("delete", run_delete, [vault, entry], "delete an entry for ever")
    auditing = command("audit", run_audit, [vault], "find weak and repeated passwords")
    auditing.add_argument(
        "--wordlist",
        type=Path,
        metavar="FILE",
        help="common passwords, the most common first, such as rockyou.txt",
    )
    command("generate", run_generate, [random], "print a random password and store nothing")
    command("change-master", run_change_master, [vault], "choose another master password")
    upgrading = command("upgrade", run_upgrade, [vault], "make every guess more expensive")
    for option, unit, limits, default in (
        ("--memory", "MIB", MEMORY_LIMITS_MIB, DEFAULT_COST.memory_kib // 1024),
        ("--passes", "N", PASSES_LIMITS, DEFAULT_COST.passes),
    ):
        upgrading.add_argument(
            option,
            type=whole_number(*limits),
            default=default,
            metavar=unit,
            help=f"at least this much, from {limits[0]} to {limits[1]} (default: {default})",
        )
    saving = command("backup", run_backup, [vault], "check the vault and copy it to a new file")
    saving.add_argument("backup", type=Path, metavar="BACKUP", help="a name that is not taken")
    restoring = command("restore", run_restore, [stdin], "check a backup and make it a vault again")
    restoring.add_argument("backup", type=Path, metavar="BACKUP", help="the file from backup")
    restoring.add_argument("vault", type=Path, metavar="VAULT", help="a name that is not taken")
    return parser


def parse_name(text: str) -> str:
    try:
        return clean_name(text)
    except EntryError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def parse_line(text: str) -> str:
    try:
        refuse_unsafe_line("text", text)
    except EntryError as error:
        raise argparse.ArgumentTypeError(str(error)) from None
    return text


def whole_number(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        if not (text.isascii() and text.isdigit() and low <= int(text) <= high):
            raise argparse.ArgumentTypeError(f"must be a whole number from {low} to {high}")
        return int(text)

    return parse


def main(argv: Sequence[str] | None = None) -> int:
    args, extra = build_parser().parse_known_args(argv)
    if extra:
        # argparse's own error would print the argument, and it may be a password.
        return fail(
            "unexpected argument. A password is never an argument, the program asks for it. If "
            "this was a real one, change it: it is in the history of your shell now",
            EXIT_USAGE,
        )
    if args.command == "add" and not args.generate and (args.length or args.no_symbols):
        return fail("--length and --no-symbols are only for --generate", EXIT_USAGE)

    # A name can have a letter that the terminal does not know. That must not be a crash.
    sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = args.run(args)
        # Here and not when Python exits, so that a full disk is an error like all others.
        sys.stdout.flush()
    except VaultError as error:
        return fail(str(error), EXIT_CODES.get(type(error), EXIT_FILE))
    except KeyboardInterrupt:
        print(file=sys.stderr)  # the cursor is still behind the question
        return fail("stopped", EXIT_STOPPED)
    except OSError as error:  # all errors of files are VaultErrors, so this is the output
        # Python writes what is left in its buffer when it exits. That would fail again, so
        # it goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the output: {error.strerror}", EXIT_FILE)
    # Only audit returns a code. A weak password is a result, and not an error like the others.
    return code or EXIT_DONE


def run_create(args: argparse.Namespace) -> None:
    source = answers(args, 1)
    refuse_bad_target(args.vault)
    create(args.vault, ask_new_master(source))
    print("Created an empty vault. If you forget the master password, nobody can open it.")


def run_add(args: argparse.Namespace) -> None:
    source = answers(args, 1 + (not args.generate) + args.note)
    master = ask_master(args.vault, source)
    # This opens the vault one more time. But a wrong master password or a name that is taken
    # is an error now, and not after everything else is typed.
    check_free(args.vault, master, args.name)
    if args.generate:
        password = generate(args.length or DEFAULT_LENGTH, symbols=not args.no_symbols)
    else:
        password = source.ask_new(f"New password for {args.name!r}")
    note = source.ask_new("Note") if args.note else ""
    add(args.vault, master, args.name, Entry(password, args.username, args.url, note))
    print(f"Added {args.name!r}")


def run_get(args: argparse.Namespace) -> None:
    entry = get(args.vault, ask_master(args.vault, answers(args, 1)), args.name)
    if args.only_password:
        print_password(entry.password)
        return
    print_field("username", entry.username)
    print_field("url", entry.url)
    print_field("password", entry.password if args.show else "(hidden, --show prints it)")
    if entry.note:
        print_field("note", entry.note if args.show else "(hidden, --show prints it)")


def run_list(args: argparse.Namespace) -> None:
    found = names(args.vault, ask_master(args.vault, answers(args, 1)))
    for name in found:
        print(name)
    if not found:
        print("vaultlite: the vault is empty", file=sys.stderr)


def run_delete(args: argparse.Namespace) -> None:
    delete(args.vault, ask_master(args.vault, answers(args, 1)), args.name)
    print(f"Deleted {args.name!r}")


def run_audit(args: argparse.Namespace) -> int:
    words = read_words(args.wordlist) if args.wordlist else bundled_words()
    found = audit(args.vault, ask_master(args.vault, answers(args, 1)), words)
    # An entry can also have the name "master password". Only the names of entries have quotes.
    results = [("master password", found.master)]
    results += [(repr(name), problems) for name, problems in found.entries.items()]
    weak = [(title, problems) for title, problems in results if problems]
    for title, problems in weak:
        print(title)
        for problem in problems:
            print(f"  - {problem}")
    print(
        f"To change: {len(weak)} of {len(results)} passwords, the master password included. "
        f"Compared with {len(words):,} common words."
    )
    return EXIT_WEAK if weak else EXIT_DONE


def run_generate(args: argparse.Namespace) -> None:
    print_password(generate(args.length or DEFAULT_LENGTH, symbols=not args.no_symbols))


def run_change_master(args: argparse.Namespace) -> None:
    source = answers(args, 2)
    master = ask_master(args.vault, source)
    names(args.vault, master)  # a wrong password is an error now, and not after the new one
    change_master(args.vault, master, ask_new_master(source))
    print(
        "Changed the master password. Backups and other copies still open with the old one. If "
        "somebody else may know it, change the passwords in the vault too."
    )


def run_upgrade(args: argparse.Namespace) -> None:
    master = ask_master(args.vault, answers(args, 1))
    before, after = upgrade(args.vault, master, args.memory * 1024, args.passes)
    if after == before:
        print(f"Nothing to upgrade. One guess already takes {in_words(after)}.")
    else:
        print(f"One guess now takes {in_words(after)}. Before, it was {in_words(before)}.")


def run_backup(args: argparse.Namespace) -> None:
    source = answers(args, 1)
    refuse_bad_target(args.backup)
    count = copy(args.vault, ask_master(args.vault, source), args.backup)
    print(
        f"The backup is done. Entries: {count}. It will always open with the master password of "
        "today, also after you change the one of the vault."
    )


def run_restore(args: argparse.Namespace) -> None:
    source = answers(args, 1)
    refuse_bad_target(args.vault)
    master = ask_master(args.backup, source, "Master password of the backup")
    print(f"The vault is back. Entries: {copy(args.backup, master, args.vault)}")


def answers(args: argparse.Namespace, count: int) -> Terminal | StandardInput:
    return StandardInput(count) if args.stdin else Terminal()


def ask_master(
    path: Path, source: Terminal | StandardInput, question: str = "Master password"
) -> str:
    # Reads the header, so nobody types the master password for a file that is no vault.
    cost_of(read_file(path))
    return source.ask(question)


def ask_new_master(source: Terminal | StandardInput) -> str:
    master = source.ask_new("New master password", MIN_MASTER_LENGTH)
    # The length says little: "aaaaaaaaaaaaaaa" has 15 characters.
    if problems := too_easy(master, bundled_words()):
        raise UnusablePassword(f"choose another master password. {' '.join(problems)}")
    return master


def read_words(path: Path) -> dict[str, int]:
    try:
        with path.open("rb") as handle:
            start = handle.read(1024)
        words = load_words(path)
    except OSError as error:
        raise StorageError(f"cannot read the word list {str(path)!r}: {error.strerror}") from None
    # Kali has rockyou.txt.gz. It has almost no word before it is unpacked, so every password
    # would look good.
    if b"\0" in start:
        raise StorageError(f"the word list {str(path)!r} is not a text file. Is it packed?")
    return words


def print_password(password: str) -> None:
    if sys.stdout.isatty():
        print(visible(password))
    else:
        # Exactly the password. A line break at the end would be copied and pasted with it,
        # and on a website this is the same as Enter.
        sys.stdout.buffer.write(password.encode("utf-8"))


def print_field(label: str, value: str) -> None:
    if value:
        print(f"{label:<9} {visible(value)}")


def visible(text: str) -> str:
    # A note or a password from another program can have control characters. A terminal
    # would obey them, for example delete the line above or change the title.
    return UNSAFE_IN_A_LINE.sub(lambda found: ascii(found[0])[1:-1], text)


def in_words(cost: Cost) -> str:
    return f"{cost.memory_kib / 1024:g} MiB of memory and {cost.passes} passes"


def fail(message: str, code: int) -> int:
    print(f"vaultlite: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
