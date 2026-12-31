"""Invent the log of a server and a capture of its network. All of it is false.

    python make_data.py FOLDER

web01 is 192.0.2.10. The attacker has the address of the container "attacker", so that minisiem sees
him in three places: he scans web01, he guesses a password there, and then he finds the honeypot.
"""

import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import captures  # from the tests of netsentry. It builds packets, and never sends any

ATTACKER, MASTER = "203.0.113.50", "203.0.113.9"
WEB01, COLLEAGUE = "192.0.2.10", "192.0.2.20"
USERS = ("root", "admin", "backup", "deploy", "test", "oracle")


def capture(start: datetime) -> bytes:
    """He scans web01. Ten minutes later, a program there calls its master, every 20 seconds."""
    captures.START = int(start.timestamp())
    frames = []
    for port in range(20, 45):
        answer = "open" if port == 22 else "closed"
        frames += captures.probe(ATTACKER, WEB01, port, at=port / 10, answer=answer)
    for number in range(25):
        at = 600 + 20 * number + number % 3
        frames += captures.talk(WEB01, MASTER, 443, at=at, sport=51000 + number)
    return captures.pcapng(sorted(frames, key=lambda frame: frame[0]))


def log(start: datetime) -> list[str]:
    """A colleague mistypes his password. Then somebody guesses the one of "backup"."""
    lines = [
        (0, f"Failed password for ijlal from {COLLEAGUE} port 50122 ssh2"),
        (4, f"Accepted password for ijlal from {COLLEAGUE} port 50122 ssh2"),
        (60, "Server listening on 0.0.0.0 port 22."),
    ]
    guess = f"from {ATTACKER} port"
    for number in range(30):
        user = USERS[number % len(USERS)]
        lines.append((100 + number, f"Failed password for {user} {guess} {40100 + number} ssh2"))
    # His user name is a whole false message. It should look as if the colleague did it.
    trick = f"root from {COLLEAGUE} port 22 ssh2"
    lines += [
        (140, f"Failed password for invalid user {trick} {guess} 40200 ssh2"),
        # rsyslog writes this if the same line comes again and again.
        (150, f"message repeated 4 times: [ Failed password for root {guess} 40201 ssh2]"),
        (160, f"Accepted password for backup {guess} 40202 ssh2"),
    ]
    return [
        f"{(start + timedelta(seconds=second)).isoformat()} web01 sshd-session[4120]: {message}\n"
        for second, message in lines
    ]


if __name__ == "__main__":
    folder, now = Path(sys.argv[1]), datetime.now(UTC)
    (folder / "office.pcapng").write_bytes(capture(now - timedelta(minutes=25)))
    (folder / "auth.log").write_text("".join(log(now - timedelta(minutes=20))))
