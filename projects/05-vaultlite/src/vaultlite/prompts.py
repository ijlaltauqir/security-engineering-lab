"""Get passwords from the user without showing them.

There is no option for a password anywhere. While a program runs, every user of the computer
can see its arguments, and the shell writes them into its history.
"""

from __future__ import annotations

import getpass
import sys
import warnings

from vaultlite.entries import UNSAFE_IN_A_LINE
from vaultlite.errors import PromptError

# A terminal cuts a long line and says nothing: Linux after 4095 bytes, macOS after 1024.
# Without a limit, the vault would store a password without its end.
MAX_TYPED_BYTES = 1000


class Terminal:
    """Questions to a person. The answers are hidden."""

    def ask(self, question: str) -> str:
        try:
            with warnings.catch_warnings():
                # If getpass cannot hide the answer, it only prints a warning and goes on.
                warnings.simplefilter("error", getpass.GetPassWarning)
                answer = getpass.getpass(f"{question}: ")
            size = len(answer.encode("utf-8"))
        except getpass.GetPassWarning:
            raise PromptError(
                "there is no terminal that can hide a password. A script can use --stdin"
            ) from None
        except (EOFError, OSError):
            raise PromptError("the question was not answered") from None
        except UnicodeError:
            raise PromptError("the answer is not text in the encoding of this terminal") from None
        if size > MAX_TYPED_BYTES:
            raise PromptError("the answer is too long for a terminal, which could cut it")
        return answer

    def ask_new(self, question: str, min_length: int = 1) -> str:
        answer = self.ask(question)
        _refuse_bad_choice(answer, min_length)
        # Nobody can see a typing mistake here, so a new secret is typed twice.
        if self.ask(f"{question} again") != answer:
            raise PromptError("the two answers are not the same")
        return answer


class StandardInput:
    """The same answers from a script, one on each line."""

    def __init__(self, count: int) -> None:
        if sys.stdin is None or sys.stdin.isatty():
            raise PromptError("--stdin needs a pipe or a file, because a terminal shows the text")
        try:
            lines = sys.stdin.read().removesuffix("\n").split("\n")
        except UnicodeDecodeError:
            raise PromptError("the standard input is not text") from None
        except OSError as error:
            raise PromptError(f"cannot read the standard input: {error.strerror}") from None
        if len(lines) != count:
            # To ignore a line is dangerous. Of a private key with 30 lines, only the first
            # one would be stored, and the user would see no error.
            raise PromptError(f"the standard input has {len(lines)} line(s) and not {count}")
        self._lines = iter(lines)

    def ask(self, question: str) -> str:
        return next(self._lines)

    def ask_new(self, question: str, min_length: int = 1) -> str:
        answer = self.ask(question)
        _refuse_bad_choice(answer, min_length)
        return answer


def _refuse_bad_choice(answer: str, min_length: int) -> None:
    if len(answer) < min_length:
        raise PromptError(f"this needs at least {min_length} character(s)")
    if UNSAFE_IN_A_LINE.search(answer):
        # The arrow keys do not move here. They write "\x1b[D" into the password, and it
        # would be wrong on every website.
        raise PromptError("this has a control character, for example from an arrow key")
