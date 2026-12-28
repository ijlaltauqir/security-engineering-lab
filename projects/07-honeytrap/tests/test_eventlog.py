import json
import os
import resource
import signal
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from honeytrap.eventlog import RESERVED, EventLog, LogFailed


@pytest.fixture
def path(tmp_path):
    return tmp_path / "events.jsonl"


def test_one_event_is_one_line_with_the_time_in_utc(path):
    log = EventLog(path, 10_000)
    log.write("connect", source="192.0.2.7", port=2222)
    log.write("disconnect", reason="client")

    first, second = map(json.loads, path.read_text().splitlines())
    age = datetime.now(UTC) - datetime.fromisoformat(first.pop("time"))
    assert timedelta(0) <= age < timedelta(minutes=1)
    assert first == {"event": "connect", "source": "192.0.2.7", "port": 2222}
    assert second["event"] == "disconnect"


@pytest.mark.parametrize(
    "text",
    [
        'root\n{"event": "stopped"}\n',  # a false line
        "\x1b[2J\x1b]0;title\x07",  # clears the terminal, sets its title
        "\x9b2J",  # the same without the escape character, in old terminals
        "\u202egpj.exe",  # turns the direction of the text around
        '\u2028\x7f\x00\r"\\',
    ],
)
def test_hostile_text_stays_in_its_line_and_is_not_lost(path, text):
    EventLog(path, 10_000).write("data", data=text)

    raw = path.read_bytes()
    assert raw.count(b"\n") == 1
    assert all(32 <= byte < 127 for byte in raw.rstrip(b"\n"))
    assert json.loads(raw)["data"] == text


def test_a_new_log_can_only_be_read_by_its_owner(path):
    old = os.umask(0)
    try:
        EventLog(path, 10_000)
    finally:
        os.umask(old)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_an_old_log_is_continued(path):
    EventLog(path, 10_000).write("started")
    EventLog(path, 10_000).write("started")
    assert len(path.read_text().splitlines()) == 2


def test_half_a_line_from_a_crash_does_not_destroy_the_next_event(path):
    path.write_text('{"event": "started"}\n{"event": "conn')
    EventLog(path, 10_000).write("started")

    lines = path.read_text().splitlines()
    assert lines[1] == '{"event": "conn'
    assert json.loads(lines[2])["event"] == "started"


def test_a_full_log_refuses_events_but_can_still_say_why(path):
    log = EventLog(path, RESERVED + 200)
    log.write("connect")
    with pytest.raises(LogFailed, match="the log is full"):
        log.write("data", data="x" * 200)
    log.write("stopped", reason="the log is full")

    assert [json.loads(line)["event"] for line in path.read_text().splitlines()] == [
        "connect",
        "stopped",
    ]


def test_the_maximum_size_is_exact(path):
    EventLog(path, 10_000).write("data")
    size = path.stat().st_size

    path.unlink()
    EventLog(path, RESERVED + size).write("data")
    with pytest.raises(LogFailed):
        EventLog(path, RESERVED + 2 * size - 1).write("data")
    EventLog(path, RESERVED + 2 * size).write("data")
    assert path.stat().st_size == 2 * size


def test_also_the_last_line_cannot_go_over_the_maximum(path):
    path.write_text("x" * 5000 + "\n")
    with pytest.raises(LogFailed, match="full"):
        EventLog(path, 5010).write("stopped")
    assert path.stat().st_size == 5001


def test_what_another_program_writes_counts_too(path):
    log = EventLog(path, RESERVED + 1000)
    log.write("connect")
    with path.open("a") as other:
        other.write("x" * 1000 + "\n")
    with pytest.raises(LogFailed, match="full"):
        log.write("connect")


def test_a_deleted_log_is_an_error(path):
    # Linux keeps a deleted file while it is open. Every write would work, and be lost.
    log = EventLog(path, 10_000)
    log.write("started")
    path.unlink()
    with pytest.raises(LogFailed, match="deleted"):
        log.write("connect")


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs Linux")
def test_a_full_disk_is_an_error():
    log = EventLog(Path("/dev/full"), 10_000)
    with pytest.raises(LogFailed, match="No space left on device"):
        log.write("started")


def test_a_line_that_is_written_only_in_part_is_an_error(path):
    # When a disk becomes full, the system writes what still fits, and that is no error for it.
    log = EventLog(path, 10_000)
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    old = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (50, hard))
    try:
        with pytest.raises(LogFailed, match="the disk is full"):
            log.write("data", data="x" * 100)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        signal.signal(signal.SIGXFSZ, old)
    assert path.stat().st_size == 50


def test_a_closed_pipe_is_an_error(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
    log = EventLog(pipe, 10_000)
    log.write("started")
    assert b"started" in os.read(reader, 1000)
    os.close(reader)
    with pytest.raises(LogFailed, match="Broken pipe"):
        log.write("connect")


def test_a_log_that_cannot_be_opened_is_an_error(tmp_path):
    with pytest.raises(OSError):
        EventLog(tmp_path, 10_000)
    with pytest.raises(OSError):
        EventLog(tmp_path / "missing" / "events.jsonl", 10_000)
