import errno
import os
import socket
from types import SimpleNamespace

import pytest

from honeytrap import cli, container

# The part of /proc/self/status that matters, from the honeypot in its container.
CLOSED = """\
Name:	python
Uid:	10001	10001	10001	10001
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	0000000000000000
CapAmb:	0000000000000000
NoNewPrivs:	1
"""


@pytest.fixture
def closed(tmp_path, monkeypatch):
    """A container with all walls. Nothing is sent in these tests."""
    status = tmp_path / "status"
    status.write_text(CLOSED)
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_flag=os.ST_RDONLY))
    monkeypatch.setattr(container, "can_send", lambda address: False)
    return status


def test_a_closed_container_has_no_open_door(closed):
    assert container.open_doors(closed) == []


@pytest.mark.parametrize(
    ("before", "after", "door"),
    [
        ("Uid:\t10001\t10001\t10001\t10001", "Uid:\t0\t0\t0\t0", "it runs as root"),
        # Not root now, but it can be root again whenever it wants.
        ("Uid:\t10001\t10001\t10001", "Uid:\t10001\t10001\t0", "it runs as root"),
        ("Uid:\t10001", "Uid:\t0", "it runs as root"),
        ("CapInh:\t0", "CapInh:\t8", "it has capabilities, or can get them"),
        ("CapPrm:\t0", "CapPrm:\t8", "it has capabilities, or can get them"),
        ("CapEff:\t0", "CapEff:\t8", "it has capabilities, or can get them"),
        # The normal case without "cap_drop": a setuid program could still use this one.
        ("CapBnd:\t0000000000000000", "CapBnd:\t00000000a80425fb", "it has capabilities"),
        ("CapAmb:\t0", "CapAmb:\t8", "it has capabilities, or can get them"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0", "(no-new-privileges)"),
        # Only 1 is good, and not everything that is not 0.
        ("NoNewPrivs:\t1", "NoNewPrivs:\t?", "(no-new-privileges)"),
    ],
)
def test_each_right_that_is_too_much_is_a_door(closed, before, after, door):
    assert before in CLOSED
    closed.write_text(CLOSED.replace(before, after))
    (found,) = container.open_doors(closed)
    assert door in found


@pytest.mark.parametrize(
    "content",
    [
        "",
        CLOSED.replace("NoNewPrivs:\t1\n", ""),
        CLOSED.replace("CapBnd:\t0000000000000000\n", ""),
        CLOSED.replace("CapEff:\t0000000000000000", "CapEff:\tnothing"),
        CLOSED.replace("CapEff:\t0000000000000000", "CapEff:"),
    ],
)
def test_rights_that_cannot_be_read_are_not_a_pass(closed, content):
    closed.write_text(content)
    (found,) = container.open_doors(closed)
    assert "its rights are unknown" in found


def test_a_system_without_proc_is_not_a_pass(closed, tmp_path):
    (found,) = container.open_doors(tmp_path / "nothing")
    assert "its rights are unknown" in found


def test_a_filesystem_that_can_be_changed_is_a_door(closed, monkeypatch):
    # Another flag is set, so it is not enough to look if there are any.
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_flag=os.ST_NOSUID))
    assert container.open_doors(closed) == ["its filesystem is not read-only"]


def test_every_way_out_is_a_door(closed, monkeypatch):
    monkeypatch.setattr(container, "can_send", lambda address: address != "2001:db8::1")
    assert container.open_doors(closed) == [
        "it can send to 192.0.2.1",
        "it can send to 127.0.0.11",
    ]


def test_all_doors_are_named_at_once(closed, monkeypatch):
    closed.write_text(CLOSED.replace("10001", "0").replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"))
    monkeypatch.setattr(os, "statvfs", lambda path: SimpleNamespace(f_flag=0))
    monkeypatch.setattr(container, "can_send", lambda address: True)
    assert len(container.open_doors(closed)) == 6


def test_a_packet_really_goes_out():
    # To this computer itself. Without a firewall, this always works.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(10)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(container, "DISCARD", receiver.getsockname()[1])
            assert container.can_send("127.0.0.1")
        assert receiver.recv(100) == b""


@pytest.mark.parametrize(
    ("code", "way_out"),
    [
        (errno.EPERM, False),
        (errno.ENETUNREACH, False),
        (errno.EADDRNOTAVAIL, False),
        (errno.EAFNOSUPPORT, False),
        # These say nothing about the network. The test itself did not work, so it is no pass.
        (errno.EMFILE, True),
        (errno.ENOBUFS, True),
        (errno.EACCES, True),
        (None, True),
    ],
)
@pytest.mark.parametrize("place", ["socket", "sendto"])
def test_only_some_errors_mean_that_there_is_no_way(monkeypatch, code, way_out, place):
    class Broken(socket.socket):
        def __init__(self, *arguments):
            super().__init__(socket.AF_INET, socket.SOCK_DGRAM)
            if place == "socket":
                self.close()
                raise OSError(code, "broken")

        def sendto(self, *arguments):
            raise OSError(code, "broken")

    monkeypatch.setattr(container.socket, "socket", Broken)
    assert container.can_send("192.0.2.1") is way_out


@pytest.mark.parametrize(
    ("address", "family"),
    [("192.0.2.1", socket.AF_INET), ("2001:db8::1", socket.AF_INET6)],
)
def test_each_address_is_tried_with_its_own_family(monkeypatch, address, family):
    asked = []

    def no_network(*arguments):
        asked.append(arguments)
        raise OSError(errno.ENETUNREACH, "no network")

    monkeypatch.setattr(container.socket, "socket", no_network)
    assert not container.can_send(address)
    assert asked == [(family, socket.SOCK_DGRAM)]


def test_run_does_not_open_a_port_in_an_open_container(tmp_path, monkeypatch, capsys):
    def no_port(*arguments):
        raise AssertionError("a port was opened")

    monkeypatch.setattr(cli, "open_doors", lambda: ["it runs as root", "it can send to 192.0.2.1"])
    monkeypatch.setattr(cli, "listen", no_port)
    log = tmp_path / "events.jsonl"
    assert cli.main(["run", "--contained", "--log", str(log), "--tcp", "0"]) == 3
    messages = capsys.readouterr().err
    assert "this container is not closed: it runs as root\n" in messages
    assert "this container is not closed: it can send to 192.0.2.1\n" in messages
    assert "not started" in messages
    assert not log.exists()


@pytest.mark.parametrize("options", [["--contained"], []])
def test_run_goes_on_if_it_is_closed_or_if_nobody_asked(tmp_path, monkeypatch, capsys, options):
    monkeypatch.setattr(cli, "open_doors", lambda: [] if options else ["not asked"])
    with socket.create_server(("127.0.0.1", 0)) as other:
        # This port is taken, so it ends at the next step. That is enough to see that it went on.
        port = str(other.getsockname()[1])
        log = str(tmp_path / "events.jsonl")
        assert cli.main(["run", *options, "--log", log, "--tcp", port]) == 3
    messages = capsys.readouterr().err
    assert f"cannot listen on 127.0.0.1 port {port}" in messages
    assert "not closed" not in messages
