"""Read a hostile file in a second process that has limits.

Many bugs were found in programs that read files of attackers. So the first process only copies the
file into its memory. The second one takes it apart. It has a limit for time and memory, and it
cannot open files or connections. If the file breaks it, there is an error for this file, and the
next file has a new process.
"""

from __future__ import annotations

import os
import resource
import signal
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from multiprocessing import connection, get_context
from threading import Timer
from typing import NoReturn

from peek.message import FalseMessage, decode, encode
from peek.report import Report, examine
from peek.rules import load_rules

# A copy of this process, which already has the file, the modules and the rules. So one more file
# needs only a few milliseconds.
CONTEXT = get_context("fork")
MEGABYTE = 1_000_000

# How the second process ends. Python uses 1 for an error that nobody expected.
DONE, NO_MEMORY = 0, 3


class WorkerError(Exception):
    """There is no report, and this says why."""


@dataclass(frozen=True, slots=True)
class Limits:
    seconds: int
    memory: int  # bytes


def find_limits(size: int) -> Limits:
    """More for a larger file. The slowest and the largest one in the README stay far below."""
    return Limits(120 + size // MEGABYTE, 1000 * MEGABYTE + 10 * size)


def examine_safely(file: str, name: str | None, data: bytes, shortest: int | None) -> Report:
    """The same as examine(), but this process never looks into the file."""
    load_rules()  # an error in the rules is not the fault of the file
    message = run(lambda: encode(examine(file, name, data, shortest)), find_limits(len(data)))
    try:
        # The second process could name another file.
        return replace(decode(message), file=file)
    except FalseMessage as error:
        raise WorkerError(f"the process that read it sent a false report ({error})") from None


def run(work: Callable[[], bytes], limits: Limits) -> bytes:
    """Do the work in a second process, and return what it sends."""
    receiver, sender = CONTEXT.Pipe(duplex=False)
    child = CONTEXT.Process(target=_do, args=(work, limits, sender))
    try:
        child.start()
    except OSError as error:  # the user or the computer has too many processes
        raise WorkerError(f"no second process could start: {error.strerror}") from None
    sender.close()  # now only the child has it. So when the child ends, recv_bytes() ends too
    started = time.monotonic()
    # The limit for the processor does not count if the child only waits.
    timer = Timer(limits.seconds, child.kill)
    timer.start()
    try:
        # Never recv(): it uses pickle.
        return receiver.recv_bytes(limits.memory)
    except (EOFError, OSError):  # no answer, half of one, or one that is too large
        child.join()  # the timer still runs, so this always ends
        late = time.monotonic() - started >= limits.seconds
        raise WorkerError(_explain(child.exitcode, late, limits)) from None
    finally:
        child.kill()
        child.join()
        receiver.close()
        timer.cancel()
        timer.join()  # the next copy of this process must not be made while it has two threads


def _explain(code: int | None, late: bool, limits: Limits) -> str:
    if late or code == -signal.SIGXCPU:
        return f"it was stopped, because it needed more than {limits.seconds} seconds"
    if code == NO_MEMORY:
        return f"it needed more than {limits.memory // MEGABYTE:,} MB of memory"
    if code == DONE:
        return "the process that read it ended without a complete report"
    if code is not None and code < 0:
        # Not signal.Signals(): it knows no name for 40, and the hijacked process can choose it.
        return f"the process that read it crashed ({signal.strsignal(-code)})"
    return f"the process that read it crashed (exit code {code})"


def _do(work: Callable[[], bytes], limits: Limits, sender: connection.Connection) -> NoReturn:
    """This runs in the second process."""
    code = 1
    try:
        _give_up_rights(limits, sender.fileno())
        sender.send_bytes(work())
        code = DONE
    except MemoryError:
        code = NO_MEMORY
    finally:
        os._exit(code)  # at once. What the first process does at its end must not happen twice


def _give_up_rights(limits: Limits, pipe: int) -> None:
    # Everything that is open, also the terminal. An attacker could write anything there.
    os.closerange(0, pipe)
    os.closerange(pipe + 1, os.sysconf("SC_OPEN_MAX"))
    _limit(resource.RLIMIT_AS, limits.memory)
    # At the first number, Linux sends SIGXCPU, so we know the reason. At the second one, it sends
    # SIGKILL, which can have many reasons. With only one number for both, it is always SIGKILL.
    _limit(resource.RLIMIT_CPU, limits.seconds, limits.seconds + 1)
    _limit(resource.RLIMIT_CORE, 0)  # no copy of the memory on the disk after a crash
    # YARA-X starts a thread for its clock when it is used for the first time, and Python can still
    # have to load a module. After the next lines, both are impossible.
    examine("", None, b"")
    _limit(resource.RLIMIT_NPROC, 0)  # no new process or thread. Linux does not obey this for root
    _limit(resource.RLIMIT_NOFILE, 0)  # nothing can be opened: no file and no connection


def _limit(what: int, most: int, last: int | None = None) -> None:
    # The first number is the limit. The second one says how far the process may raise it again. So
    # normally, both are the same.
    last = most if last is None else last
    now = resource.getrlimit(what)[1]
    if now != resource.RLIM_INFINITY:
        # The user has a smaller limit, for example with ulimit.
        most, last = min(most, now), min(last, now)
    resource.setrlimit(what, (most, last))
