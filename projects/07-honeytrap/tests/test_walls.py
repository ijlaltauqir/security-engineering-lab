"""Build the containers, start them with compose.yaml, and attack them from the inside.

This needs Docker, and building an image needs the internet. So it runs only if you ask for it:
    HONEYTRAP_CONTAINER=1 pytest tests/test_walls.py
CI always does. Then a missing Docker is an error, and not a test that is skipped.
"""

import json
import os
import socket
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("HONEYTRAP_CONTAINER") != "1", reason="needs Docker and HONEYTRAP_CONTAINER=1"
)

# Another name than in compose.yaml. So "down --volumes" never deletes the log of a real honeypot.
PROJECT = "honeytrap-test"
FOLDER = Path(__file__).parent.parent
HONEYPOT = f"{PROJECT}-honeytrap"
FIREWALL = f"{PROJECT}-firewall"
NEIGHBOUR = f"{PROJECT}-neighbour"
ALONE = f"{PROJECT}-alone"

WALLS = {
    "root": ("--user", "10001"),
    "capabilities": ("--cap-drop", "ALL"),
    "no-new-privileges": ("--security-opt", "no-new-privileges"),
    "read-only": ("--read-only",),
    "can send": ("--network", f"container:{FIREWALL}-1"),
}


def docker(*arguments, check=True, timeout=60, **options):
    # Port 0 is any free port, so the test does not need one that somebody else has.
    environment = {
        **os.environ,
        "COMPOSE_PROJECT_NAME": PROJECT,
        "HONEYTRAP_ADDRESS": "127.0.0.1",
        "HONEYTRAP_HTTP": "0",
        "HONEYTRAP_SSH": "0",
    }
    done = subprocess.run(  # noqa: S603
        ["docker", *arguments],  # noqa: S607
        cwd=FOLDER,
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
        **options,
    )
    assert not check or done.returncode == 0, done.stderr
    return done


@pytest.fixture(scope="module")
def stack():
    try:
        docker("compose", "up", "--build", "--detach", timeout=600)
        network = ("--network", f"{PROJECT}_default")
        server = ("--entrypoint", "python", HONEYPOT, "-m", "http.server", "9000")
        docker("run", "--detach", "--name", NEIGHBOUR, *network, *server)
        yield
    finally:
        docker("rm", "--force", NEIGHBOUR, ALONE, check=False)
        docker("compose", "down", "--volumes")


def client(service_port, message):
    """Talk to the honeypot from the outside. It needs a moment until its ports are open."""
    host, port = docker("compose", "port", "firewall", str(service_port)).stdout.split(":")
    end = time.monotonic() + 20
    while True:
        try:
            with socket.create_connection((host, int(port)), 5) as sock:
                sock.sendall(message)
                if answer := sock.recv(1000):
                    return answer
        except OSError:
            pass
        assert time.monotonic() < end, "the honeypot does not answer"
        time.sleep(0.2)


def events():
    log = docker("compose", "exec", "-T", "honeytrap", "cat", "/log/events.jsonl").stdout
    return [json.loads(line) for line in log.splitlines()]


def intruder(*where):
    form = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    address = docker("inspect", "--format", form, NEIGHBOUR).stdout.strip()
    code = (FOLDER / "tests" / "intruder.py").read_text()
    return json.loads(docker(*where, "-", NEIGHBOUR, address, input=code).stdout)


def test_clients_are_answered_and_recorded(stack):
    assert client(8080, b"GET /robots.txt HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 200 OK\r\n")
    assert client(2222, b"SSH-2.0-test\r\n").startswith(b"SSH-2.0-OpenSSH_")
    assert "/robots.txt" in [event.get("target") for event in events()]
    assert {"http", "ssh"} <= {event.get("trap") for event in events()}


def test_only_this_computer_can_connect_by_default():
    # Not with docker() from above, because it sets the variables that are the question here.
    kept = {name: text for name, text in os.environ.items() if not name.startswith("HONEYTRAP_")}
    # And without a file .env, which can be here if this is a real server.
    command = ["docker", "compose", "--env-file", os.devnull, "config", "--format", "json"]
    config = json.loads(subprocess.check_output(command, cwd=FOLDER, env=kept))  # noqa: S603
    ports = [port for service in config["services"].values() for port in service.get("ports", [])]
    assert [(port["host_ip"], port["published"]) for port in ports] == [
        ("127.0.0.1", "8080"),
        ("127.0.0.1", "2222"),
    ]


def test_the_intruder_can_do_everything_in_an_open_container(stack):
    # First the control. If something does not work here, the next test would prove nothing.
    network = ("--network", f"{PROJECT}_default")
    found = intruder("run", "--rm", "-i", *network, "--entrypoint", "python", HONEYPOT)
    assert {"/tmp", "/dev/shm", "/log"} <= set(found.pop("write"))  # noqa: S108
    assert set(found.values()) == {True}, found
    assert len(found) == 6


def test_the_intruder_can_only_write_the_log(stack):
    assert intruder("compose", "exec", "-T", "honeytrap", "python") == {
        "connect to the neighbour": False,
        "send UDP": False,
        "ping": False,
        "ask for a name": False,
        "send to itself": False,
        "start 50 programs": False,
        "write": ["/log"],
    }


def test_the_intruder_cannot_switch_the_firewall_off(stack):
    # With the tool for it, in the same network, and with the rights of the honeypot.
    walls = [option for wall in WALLS.values() for option in wall]
    tried = docker("run", "--rm", *walls, FIREWALL, "nft", "flush", "ruleset", check=False)
    assert tried.returncode != 0
    assert "Operation not permitted" in tried.stderr
    rules = docker("compose", "exec", "-T", "firewall", "nft", "list", "ruleset").stdout
    assert "policy drop" in rules


def test_with_all_walls_the_image_starts(stack):
    walls = [option for wall in WALLS.values() for option in wall]
    # Port 8080 of this network is taken. So it ends, but only after it has checked the walls.
    tried = docker("run", "--rm", *walls, HONEYPOT, "--http", "8080", check=False)
    assert tried.returncode == 3
    assert "not closed" not in tried.stderr
    assert "cannot listen on 0.0.0.0 port 8080" in tried.stderr


@pytest.mark.parametrize("missing", WALLS)
def test_if_one_wall_is_missing_it_does_not_start(stack, missing):
    walls = {**WALLS, missing: ("--user", "0") if missing == "root" else ()}
    options = [option for wall in walls.values() for option in wall]
    tried = docker("run", "--rm", *options, HONEYPOT, check=False)
    assert tried.returncode == 3
    *doors, last = tried.stderr.splitlines()
    assert doors
    assert all(missing in door for door in doors)
    assert "not started" in last


def test_a_firewall_without_its_rules_does_not_stay(stack):
    # Without the right to set them. It must end, or the honeypot would start behind it.
    tried = docker("run", "--rm", "--name", ALONE, "--cap-drop", "ALL", FIREWALL, check=False)
    assert tried.returncode != 0
    assert "Operation not permitted" in tried.stderr


def test_a_restart_is_clean_and_the_log_is_still_there(stack):
    # The honeypot uses the network of the firewall. If only one of them is new, nobody gets in.
    docker("compose", "restart")
    client(8080, b"GET /after HTTP/1.1\r\n\r\n")
    lines = events()
    names = [event["event"] for event in lines if event["event"] in ("started", "stopped")]
    assert names == ["started", "stopped", "started"]
    assert [event["reason"] for event in lines if event["event"] == "stopped"] == ["signal"]
    assert "/robots.txt" in [event.get("target") for event in lines]
