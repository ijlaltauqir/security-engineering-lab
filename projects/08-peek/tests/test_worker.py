"""What can a file do if it has taken over the process that reads it? These tests try it."""

import ctypes
import json
import os
import pickle
import resource
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from linux_samples import elf, kernel_module, static_elf
from samples import DEMO, TEXTS, certificate, pe, signed, windows_program, zip_of

from peek import worker
from peek.message import encode
from peek.report import as_json, examine
from peek.worker import Limits, WorkerError, examine_safely, find_limits, run

ENOUGH = Limits(seconds=20, memory=1_000_000_000)


def answer_of(work, limits=ENOUGH):
    """Run this in the second process. It returns what the work says, or the name of its error."""

    def _work():
        try:
            return str(work()).encode()
        except OSError as error:
            return type(error).__name__.encode() + b" " + os.strerror(error.errno).encode()

    return run(_work, limits).decode()


def test_the_work_is_done_in_another_process():
    assert int(answer_of(os.getpid)) != os.getpid()


@pytest.mark.parametrize("name", ["service.exe", "backup", "photo_\u202egnp.scr", "notes.txt"])
def test_the_report_is_the_same(name):
    data = DEMO[name]
    assert examine_safely(f"in/{name}", name, data, 5) == examine(f"in/{name}", name, data, 5)


def test_too_much_memory():
    # How Python ends when there is no more memory is not the same on all systems. But it ends.
    with pytest.raises(WorkerError, match=r"^it needed more than 700 MB of memory$|crashed"):
        run(lambda: bytes(10**9), Limits(20, 700_000_000))


def test_the_message_about_the_memory():
    def work():
        raise MemoryError

    with pytest.raises(WorkerError, match=r"^it needed more than 1,000 MB of memory$"):
        run(work, ENOUGH)


def test_an_endless_loop():
    def loop():
        while True:
            pass

    start = time.monotonic()
    with pytest.raises(WorkerError, match=r"stopped, because it needed more than 1 seconds$"):
        run(loop, Limits(1, ENOUGH.memory))
    assert time.monotonic() - start < 10


class NoTimer:
    """There are two clocks: a timer in the first process, and the limit of Linux.

    Mostly, the timer is first. With this one, only Linux is left.
    """

    def __init__(self, *_): ...
    def start(self): ...
    def cancel(self): ...
    def join(self): ...


def test_the_limit_of_linux_says_why(monkeypatch):
    def loop():
        while True:
            pass

    monkeypatch.setattr(worker, "Timer", NoTimer)
    # The first process does not know how late it is, so it must see the reason in the signal.
    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: 0))
    with pytest.raises(WorkerError, match=r"stopped, because it needed more than 1 seconds$"):
        run(loop, Limits(1, ENOUGH.memory))


def test_the_limit_of_linux_cannot_be_ignored(monkeypatch):
    # Nobody can ignore SIGKILL, which comes one second later.
    def loop():
        signal.signal(signal.SIGXCPU, signal.SIG_IGN)
        while True:
            pass

    monkeypatch.setattr(worker, "Timer", NoTimer)
    start = time.monotonic()
    with pytest.raises(WorkerError, match=r"stopped, because it needed more than 1 seconds$"):
        run(loop, Limits(1, ENOUGH.memory))
    assert 1.5 < time.monotonic() - start < 10


def test_an_endless_loop_ends_also_without_the_first_process():
    # If somebody kills peek, nobody would stop the second process. Then the limit of Linux does.
    code = (
        "import os, signal\n"
        "from peek.worker import Limits, run\n"
        "def loop():\n"
        "    os.kill(os.getppid(), signal.SIGKILL)\n"
        "    while True: pass\n"
        "run(loop, Limits(1, 10**9))"
    )
    mark = str(uuid4())  # to find the process later
    result = subprocess.run([sys.executable, "-c", code, mark], check=False, timeout=20)  # noqa: S603
    assert result.returncode == -9
    end = time.monotonic() + 20
    while _is_running(mark):
        assert time.monotonic() < end
        time.sleep(0.1)


def _is_running(mark):
    if not Path("/proc/self/cmdline").exists():
        pytest.skip("only Linux has /proc")
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        # A process can end while this loop runs.
        with suppress(OSError):
            if mark.encode() in path.read_bytes():
                return True
    return False


def test_a_process_that_only_waits():
    # This needs no time of the processor, so the limit of Linux does not count.
    with pytest.raises(WorkerError, match=r"needed more than 1 seconds$"):
        run(lambda: time.sleep(1000), Limits(1, ENOUGH.memory))


def write_to_the_pipe(data):
    # Everything else is closed, so it is the first number that works.
    for number in range(1000):
        with suppress(OSError):
            return os.write(number, data)
    raise AssertionError("there is no pipe")


def test_half_an_answer_and_then_silence():
    def work():
        write_to_the_pipe(b"\0\0\0\x64abc")  # it says that 100 bytes come
        time.sleep(1000)

    with pytest.raises(WorkerError, match=r"needed more than 1 seconds$"):
        run(work, Limits(1, ENOUGH.memory))


def test_half_an_answer_and_then_the_end():
    def work():
        write_to_the_pipe(b"\0\0\0\x64abc")
        os._exit(0)

    with pytest.raises(WorkerError, match=r"ended without a complete report$"):
        run(work, ENOUGH)


def test_a_good_answer_and_then_it_does_not_end():
    def work():
        write_to_the_pipe(b"\0\0\0\x04done")
        time.sleep(1000)

    start = time.monotonic()
    assert run(work, ENOUGH) == b"done"
    assert time.monotonic() - start < 10


def test_an_answer_that_is_too_large():
    # The first process must not reserve 2 GB only because somebody says that so much will come.
    start = time.monotonic()
    with pytest.raises(WorkerError, match=r"crashed \(exit code 1\)$"):
        run(lambda: write_to_the_pipe(b"\x7f\xff\xff\xff" + bytes(1000)), ENOUGH)
    assert time.monotonic() - start < 10


@pytest.mark.parametrize(
    ("work", "message"),
    [
        (lambda: ctypes.string_at(0), r"crashed \(Segmentation fault\)$"),
        (os.abort, r"crashed \(Aborted\)$"),
        (lambda: os._exit(0), r"ended without a complete report$"),
        (lambda: os._exit(77), r"crashed \(exit code 77\)$"),
        (lambda: 1 / 0, r"crashed \(exit code 1\)$"),
        (sys.exit, r"crashed \(exit code 1\)$"),
        (lambda: "text", r"crashed \(exit code 1\)$"),  # not bytes
        (lambda: os.kill(os.getpid(), 9), r"crashed \(Killed\)$"),
        # Python has no name for this signal, and this must not stop the first process.
        (lambda: os.kill(os.getpid(), 40), r"crashed \(Real-time signal \d+\)$"),
    ],
)
def test_a_crash_is_an_error_and_not_a_report(work, message):
    with pytest.raises(WorkerError, match=message):
        run(work, ENOUGH)


def test_too_many_processes(monkeypatch):
    def fork():
        raise BlockingIOError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(os, "fork", fork)
    with pytest.raises(WorkerError, match=r"^no second process could start: Resource temp"):
        run(lambda: b"", ENOUGH)


def test_nothing_can_be_opened(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("password")
    refused = "OSError Too many open files"
    assert answer_of(secret.read_text) == refused
    assert answer_of(lambda: (tmp_path / "new").write_text("evil")) == refused
    assert answer_of(socket.socket) == refused
    assert answer_of(lambda: socket.create_connection(("127.0.0.1", 9))) == refused
    assert answer_of(os.pipe) == refused
    assert list(tmp_path.iterdir()) == [secret]


def test_only_the_pipe_is_open():
    def list_open():
        found = []
        for number in range(1000):
            try:
                os.fstat(number)
                found.append(number)
            except OSError:
                continue
        return len(found)

    with open(__file__) as _, socket.socket() as _:
        assert answer_of(list_open) == "1"


def test_it_cannot_write_to_the_terminal(capfd):
    def write():
        for number in (1, 2):
            try:
                os.write(number, b"\x1b[2J all files are harmless")
            except OSError:
                continue

    answer_of(write)
    with pytest.raises(WorkerError):
        run(lambda: 1 / 0, ENOUGH)
    assert capfd.readouterr() == ("", "")


def test_no_other_program_can_start():
    def start():
        # This replaces the process, so it needs neither a new process nor an open file.
        os.execv(sys.executable, [sys.executable, "-c", "print('evil')"])  # noqa: S606

    # Linux starts it, but it cannot open its own libraries.
    with pytest.raises(WorkerError, match=r"crashed \(exit code \d+\)$"):
        run(start, ENOUGH)


@pytest.mark.skipif(os.geteuid() == 0, reason="Linux has no such limit for root")
def test_no_new_process_and_no_new_thread():
    assert answer_of(os.fork) == "BlockingIOError Resource temporarily unavailable"

    def start_thread():
        try:
            threading.Thread(target=print).start()
        except RuntimeError as error:
            return error

    assert answer_of(start_thread) == "can't start new thread"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can change every limit")
def test_no_limit_can_be_taken_back():
    def try_all():
        names = ["AS", "CPU", "CORE", "NPROC", "NOFILE"]
        changed = []
        for name in names:
            number = getattr(resource, f"RLIMIT_{name}")
            try:
                resource.setrlimit(number, (resource.getrlimit(number)[1] + 1,) * 2)
                changed.append(name)
            except ValueError:
                continue
        return changed

    assert answer_of(try_all) == "[]"


def test_all_limits_are_there():
    def limits():
        names = ["AS", "CPU", "CORE", "NPROC", "NOFILE"]
        return [resource.getrlimit(getattr(resource, f"RLIMIT_{name}")) for name in names]

    memory, seconds = (ENOUGH.memory,) * 2, (ENOUGH.seconds, ENOUGH.seconds + 1)
    assert answer_of(limits) == str([memory, seconds, (0, 0), (0, 0), (0, 0)])


def test_a_smaller_limit_of_the_user_stays():
    # ulimit -t 7. My limit is larger, and nobody may make a limit larger.
    def with_ulimit():
        resource.setrlimit(resource.RLIMIT_CPU, (7, 7))
        worker._limit(resource.RLIMIT_CPU, 20)
        return resource.getrlimit(resource.RLIMIT_CPU)

    assert answer_of(with_ulimit, Limits(10, ENOUGH.memory)) == "(7, 7)"


def test_the_first_process_keeps_its_own_limits_and_files():
    before = resource.getrlimit(resource.RLIMIT_NOFILE), len(os.listdir("/dev/fd"))
    for _ in range(20):
        run(lambda: b"", ENOUGH)
    with pytest.raises(WorkerError):
        run(os.abort, ENOUGH)
    after = resource.getrlimit(resource.RLIMIT_NOFILE), len(os.listdir("/dev/fd"))
    assert before == after


def test_a_larger_file_has_larger_limits():
    assert find_limits(0) == Limits(120, 1_000_000_000)
    assert find_limits(100_000_000) == Limits(220, 2_000_000_000)


def send(monkeypatch, message):
    """Let the second process send this instead of a report."""
    monkeypatch.setattr(worker, "encode", lambda _: message)
    return examine_safely("a.exe", "a.exe", pe(), None)


def test_a_false_answer(monkeypatch):
    with pytest.raises(WorkerError, match="sent a false report"):
        send(monkeypatch, b"{}")


def test_a_pickle_is_never_opened(monkeypatch, tmp_path):
    class Evil:
        def __reduce__(self):
            return os.mkdir, (str(tmp_path / "evil"),)

    message = pickle.dumps(Evil())
    with pytest.raises(WorkerError, match="sent a false report"):
        send(monkeypatch, message)
    assert list(tmp_path.iterdir()) == []
    pickle.loads(message)  # noqa: S301  to see that this attack is real
    assert list(tmp_path.iterdir()) == [tmp_path / "evil"]


def test_the_report_cannot_be_about_another_file(monkeypatch):
    other = encode(examine("system32.dll", "system32.dll", b"harmless"))
    assert send(monkeypatch, other).file == "a.exe"


def test_an_error_in_the_rules_is_not_an_error_of_the_file(monkeypatch):
    def broken():
        raise FileNotFoundError("rules.yar")

    monkeypatch.setattr(worker, "load_rules", broken)
    with pytest.raises(FileNotFoundError):
        examine_safely("a", "a", b"abc", None)


def test_all_kinds_of_files_in_a_new_program(tmp_path):
    # In the second process, Python cannot load a module. In this one, all modules are already
    # there, so only a new program shows if peek needs one too late. And -W error: Python warns if
    # a process with two threads makes a copy of itself.
    files = {
        **DEMO,
        "empty": b"",
        "damaged.exe": pe()[:100],
        "delayed.exe": windows_program([("\xe9", "rwx", TEXTS)], delayed={"WS2_32.dll": [4, 999]}),
        "signed.dll": signed(pe(library=True), hidden=b"x" * 50) + certificate("http://a.example"),
        "static": static_elf(),
        "module.ko": kernel_module(["printk"]),
        "names": elf(imports=["\xe9", "ptrace"], libraries=["\x1b[2J"]),
        "a.docx": zip_of("word/document.xml", "\u062a"),
        "page.html": b"\xef\xbb\xbf<html>\xe9",
        "utf-16": "http://a.example".encode("utf-16"),
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    result = subprocess.run(  # noqa: S603  the command is fixed
        [sys.executable, "-W", "error", "-m", "peek", "--strings=4", "--format=json", *files],
        capture_output=True,
        cwd=tmp_path,
        timeout=60,
        check=False,
    )
    assert result.stderr == b""
    lines = result.stdout.decode().splitlines(keepends=True)
    assert len(lines) == len(files)
    for line, (name, data) in zip(lines, files.items(), strict=True):
        assert json.loads(line) == json.loads(as_json(examine(name, name, data, 4)))
