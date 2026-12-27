"""A real terminal for the tests, with a program in it and somebody who types."""

import os
import pty
import select
import sys
import termios
from dataclasses import dataclass

SECONDS = 20


@dataclass
class Session:
    code: int
    screen: str  # everything that a person would see
    shows_typing: bool  # after the program is gone


def run_in_terminal(arguments, *answers, env=None):
    """Each answer is (text of the question, bytes to type). A question that never comes fails."""
    command = [sys.executable, "-m", "vaultlite", *map(str, arguments)]
    pid, terminal = pty.fork()
    if pid == 0:
        os.execve(sys.executable, command, {**os.environ, **(env or {})})  # noqa: S606
    screen = b""
    try:
        for question, answer in answers:
            seen = len(screen)
            while question.encode() not in screen[seen:]:
                part = _read(terminal)
                assert part, f"the program ended before it asked {question!r}: {screen!r}"
                screen += part
            os.write(terminal, answer)
        while part := _read(terminal):
            screen += part
        shows_typing = bool(termios.tcgetattr(terminal)[3] & termios.ECHO)
    finally:
        os.close(terminal)  # a program that still waits for an answer ends now
        _, status = os.waitpid(pid, 0)
    return Session(os.waitstatus_to_exitcode(status), screen.decode(), shows_typing)


def _read(terminal):
    # A program that waits for an answer nobody gives must be an error, not an endless test.
    ready, _, _ = select.select([terminal], [], [], SECONDS)
    assert ready, f"the program did nothing for {SECONDS} seconds"
    try:
        return os.read(terminal, 65536)
    except OSError:  # Linux: the program is gone
        return b""
