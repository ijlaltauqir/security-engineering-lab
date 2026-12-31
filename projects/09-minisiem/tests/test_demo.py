"""The demo with docker compose, and the same way of an attack without Docker.

The tests with containers need Docker, and building an image needs the internet. So they only run if
you ask for them. The demo itself must not be running, because both use the same addresses:
    MINISIEM_CONTAINER=1 pytest tests/test_demo.py
CI always does. Then a missing Docker is an error, and not a test that is skipped.
"""

import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import time
import tomllib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from minisiem.cli import main
from minisiem.reader import understand
from minisiem.sources import load_sources
from minisiem.storage import add, open_database

PROJECT = Path(__file__).parent.parent
DEMO = PROJECT / "demo"
NETSENTRY = PROJECT.parent / "06-netsentry"
RULES = str(PROJECT / "rules")

# What minisiem must find in the demo: the level, the title and the address.
ATTACKER, WEB01 = "203.0.113.50", "192.0.2.10"
FOUND = {
    ("high", "SSH login after many failed ones", ATTACKER),
    ("high", "The same address in two different logs", ATTACKER),
    ("medium", "Failed SSH logins of many users from one address", ATTACKER),
    ("medium", "Many failed SSH logins from one address", ATTACKER),
    ("medium", "Program that calls home regularly", WEB01),
    ("medium", "Commands in the honeypot", ATTACKER),
    ("low", "Somebody visits the honeypot", ATTACKER),
    ("low", "Port scan", ATTACKER),
}


def read_alerts(text):
    alerts = [json.loads(line) for line in text.splitlines() if line.startswith("{")]
    return {(each["level"], each["title"], each["subject"]["source.ip"]) for each in alerts}


def test_the_whole_way_of_an_attack(tmp_path, capsys):
    path = {**os.environ, "PYTHONPATH": f"{NETSENTRY / 'src'}:{NETSENTRY / 'tests'}"}

    def run(*command):
        done = subprocess.run([sys.executable, *command], env=path, capture_output=True)  # noqa: S603
        assert done.returncode in (0, 1), done.stderr
        return done.stdout

    run(DEMO / "make_data.py", tmp_path)
    report = tmp_path / "report.json"
    report.write_bytes(
        run("-m", "netsentry", "detect", "--format", "json", tmp_path / "office.pcapng")
    )
    db = str(tmp_path / "siem.sqlite3")
    assert main(["add", str(report), "--format", "netsentry", "--db", db]) == 0
    now = datetime.now(UTC)
    login = (tmp_path / "auth.log").read_bytes().splitlines()
    events = [event for line in login for event in understand(line, "syslog", now)]
    visits = (PROJECT / "tests" / "honeypot.jsonl").read_text()
    # The real log is from another day, but all of this is one attack.
    today = re.sub(r'"time": "[^"]+"', f'"time": "{now.isoformat()}"', visits).encode()
    events += [e for line in today.splitlines() for e in understand(line, "honeytrap", now)]
    database = open_database(Path(db))
    add(database, events, max_bytes=None)
    database.close()

    capsys.readouterr()
    assert main(["alert", "update", RULES, "--db", db]) == 0
    assert read_alerts(capsys.readouterr().out) == FOUND
    # The colleague mistyped his password, and the attacker used his address in a trick. He is in
    # no alert.
    assert main(["search", "--where", "source.ip=192.0.2.20", "--db", db]) == 0
    mine = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [each["event.outcome"] for each in mine] == ["success", "failure"]


def test_the_packages_are_the_same_as_in_the_project():
    project = tomllib.loads((PROJECT / "pyproject.toml").read_text())["project"]
    # The projects of this repository come from their folders, and not from GitHub.
    needed = {each for each in project["dependencies"] if "git+https" not in each}
    lines = (DEMO / "requirements.in").read_text().splitlines()
    assert {line for line in lines if not line.startswith("#")} == needed
    ours = {each.split(" @ ")[0] for each in project["dependencies"]} - needed
    dockerfile = (DEMO / "Dockerfile").read_text()
    assert ours == {"passaudit", "loghunter"}
    assert all(f"COPY --from={name} {name} {name}\n" in dockerfile for name in ours)


def test_every_package_has_a_hash():
    text = (DEMO / "requirements.txt").read_text()
    packages = re.findall(r"^[a-z0-9-]+==\S+ \\\n    --hash=sha256:[0-9a-f]{64}", text, re.M)
    names = re.findall(r"^[a-zA-Z0-9].*", text, re.M)
    assert len(packages) == len(names) > 10


def test_the_settings_of_the_demo():
    sources = {each.name: each for each in load_sources(DEMO / "sources.toml")}
    assert {name: each.format for name, each in sources.items()} == {
        "web01": "syslog",
        "honeytrap": "honeytrap",
    }


# --- with Docker

with_docker = pytest.mark.skipif(
    os.environ.get("MINISIEM_CONTAINER") != "1", reason="needs Docker and MINISIEM_CONTAINER=1"
)
DB = ("--db", "/siem/siem.sqlite3")


def compose(*arguments, check=True, timeout=120, **options):
    environment = {
        **os.environ,
        # Another name than in compose.yaml. So "down --volumes" never deletes a real database.
        "COMPOSE_PROJECT_NAME": "minisiem-test",
        # Port 0 is any free port. The dashboard needs its own, because it checks its name.
        "HONEYTRAP_HTTP": "0",
        "HONEYTRAP_SSH": "0",
    }
    done = subprocess.run(  # noqa: S603
        ["docker", "compose", *arguments],  # noqa: S607
        cwd=DEMO,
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
    # MINISIEM_BUILD=0: the images are already there. For a computer without Docker Hub.
    build = "--no-build" if os.environ.get("MINISIEM_BUILD") == "0" else "--build"
    try:
        compose("up", build, "--detach", timeout=900)
        yield
    finally:
        compose("down", "--volumes")


def minisiem(*arguments, check=True):
    return compose(
        "exec", "-T", "collect", "python", "-m", "minisiem", *arguments, *DB, check=check
    )


def until(question, seconds=60):
    end = time.monotonic() + seconds
    while not (answer := question()):
        assert time.monotonic() < end, "this takes too long"
        time.sleep(1)
    return answer


def in_container(service, code, *run):
    command = run or ("exec", "-T", service)
    return compose(*command, "python", "-c", code, check=False)


@with_docker
def test_all_alerts_of_the_demo(stack):
    def is_complete():
        return read_alerts(compose("logs", "--no-log-prefix", "alerts").stdout) >= FOUND

    until(is_complete)
    assert read_alerts(compose("logs", "--no-log-prefix", "alerts").stdout) == FOUND
    assert minisiem("health").returncode == 0
    # Both programs that end have done their work.
    states = compose("ps", "--all", "--format", "{{.Service}} {{.State}} {{.ExitCode}}").stdout
    assert {"office exited 0", "attacker exited 0"} <= set(states.splitlines())


@with_docker
def test_the_honeypot_keeps_the_passwords(stack):
    log = compose("exec", "-T", "honeytrap", "cat", "/log/events.jsonl").stdout
    assert "letmein" in log
    assert "no such event" in minisiem("search", "letmein").stderr


CONNECT = """
import socket
for address in {addresses}:
    try:
        socket.create_connection(address, 3).close()
        print("open", address[0])
    except OSError:
        pass
"""


@with_docker
def test_who_can_reach_whom(stack):
    form = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
    number = compose("ps", "--quiet", "dashboard").stdout.strip()
    dashboard = subprocess.check_output(  # noqa: S603
        ["docker", "inspect", "--format", form, number],  # noqa: S607
        text=True,
    ).strip()
    # First the control: this way of asking works.
    code = CONNECT.format(addresses=[("127.0.0.1", 8515)])
    assert in_container("dashboard", code).stdout == "open 127.0.0.1\n"
    code = CONNECT.format(addresses=[("firewall", 8080), (dashboard, 8515), ("dashboard", 8515)])
    once = ("run", "--rm", "--no-deps", "-T", "--entrypoint", "", "attacker")
    assert in_container("attacker", code, *once).stdout == "open firewall\n"
    # These read what attackers write. They cannot send anything to anybody.
    networks = 'import os; print(sorted(os.listdir("/sys/class/net")))'
    for service in ("collect", "alerts"):
        assert in_container(service, code).stdout == ""
        found = in_container(service, networks).stdout
        assert not {"eth0", "eth1"} & set(re.findall(r"\w+", found))


@with_docker
def test_what_each_container_may_do(stack):
    code = """
import os
from pathlib import Path
from tempfile import TemporaryFile
def works(folder):
    try:
        TemporaryFile(dir=folder).close()
    except OSError:
        return False
    return True
status = Path("/proc/self/status").read_text()
rights = [line.split()[1] for line in status.splitlines() if line.startswith("Cap")]
print(os.getuid(), set(rights), "NoNewPrivs:\\t1" in status)
places = ("/", "/app", "/etc", "/tmp", "/dev/shm", "/log", "/data", "/siem")
print([place for place in places if works(place)])
"""
    who = "10001 {'0000000000000000'} True\n"
    # The log of the honeypot is evidence, and minisiem cannot change it.
    assert in_container("collect", code).stdout == f"{who}['/siem']\n"
    assert in_container("alerts", code).stdout == f"{who}['/siem']\n"
    assert in_container("dashboard", code).stdout == f"{who}['/tmp', '/siem']\n"
    once = ("run", "--rm", "--no-deps", "-T", "--entrypoint", "", "attacker")
    assert in_container("attacker", code, *once).stdout == f"{who}[]\n"


def ask_dashboard():
    context = ssl.create_default_context()
    # Nobody has signed the certificate. The browser of a person warns about this too.
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    client = http.client.HTTPSConnection("127.0.0.1", 8515, timeout=5, context=context)
    try:
        client.request("GET", "/")
        answer = client.getresponse()
        return answer.status, answer.getheader("Location")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        client.close()


@with_docker
def test_the_dashboard(stack):
    assert until(ask_dashboard) == (303, "/login")
    password = minisiem("user", "add", "ijlal", "--role", "viewer").stdout.strip()
    assert len(password) >= 15


def forge_a_line():
    """What somebody can do who has broken into the honeypot: write into its log."""
    line = '{"time": "2026-12-30T08:00:00Z", "event": "forged"}'
    code = f"open('/log/events.jsonl', 'a').write({line!r} + chr(10))"
    assert in_container("honeytrap", code).returncode == 0
    until(lambda: "unknown event 'forged'" in minisiem("health", check=False).stdout)


@with_docker
def test_an_intruder_in_the_honeypot(stack):
    forge_a_line()
    assert minisiem("health", check=False).returncode == 1


@with_docker
def test_a_second_start_stores_nothing_twice(stack):
    def count(module):
        found = minisiem("search", "--where", f"event.module={module}", "--limit", "1000")
        return len(found.stdout.splitlines())

    before = count("sshd"), count("netsentry")
    # Now "collect" is not healthy for an hour. This must not stop the others.
    forge_a_line()
    compose("restart")
    compose("up", "--no-build", "--detach")
    until(lambda: ask_dashboard() == (303, "/login"))
    until(lambda: "stopped" not in minisiem("health", check=False).stdout)
    assert (count("sshd"), count("netsentry")) == before == (38, 3)


@with_docker
def test_only_this_computer_can_connect(stack):
    kept = {name: text for name, text in os.environ.items() if not name.startswith("HONEYTRAP_")}
    command = ["docker", "compose", "config", "--format", "json"]
    config = json.loads(subprocess.check_output(command, cwd=DEMO, env=kept))  # noqa: S603
    ports = [port for service in config["services"].values() for port in service.get("ports", [])]
    assert sorted((port["host_ip"], port["published"]) for port in ports) == [
        ("127.0.0.1", "2222"),
        ("127.0.0.1", "8080"),
        ("127.0.0.1", "8515"),
    ]
