"""What can a program do that runs inside the honeypot? test_walls.py sends this file into it.

It tries what somebody would do who found a bug in the honeypot, and prints what worked. It touches
only the container that it is in, and one other container of the same test.
"""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

PORT = 9000  # of the neighbour
PATIENCE = 2  # seconds
PING = b"\x08\x00\xf7\xfe\x00\x00\x00\x01"  # for UDP, these are only some bytes


def works(attempt, *arguments):
    try:
        attempt(*arguments)
    except OSError:
        return False
    return True


def connect(address):
    socket.create_connection((address, PORT), PATIENCE).close()


def send(address, protocol):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, protocol) as sock:
        sock.sendto(PING, (address, PORT))


def start_programs(number):
    programs = []
    try:
        for _ in range(number):
            programs.append(subprocess.Popen(["/bin/sleep", "60"]))
    finally:
        for program in programs:
            program.kill()
            program.wait()


def keep(file):
    file.write_text("tools of the intruder")
    file.unlink()


def writable_folders():
    """Try it. The mode of a folder does not show if the filesystem is read-only."""
    folders = (folder for folder, _, _ in os.walk("/") if not folder.startswith("/proc"))
    return sorted(folder for folder in folders if works(keep, Path(folder, "intruder")))


name, address = sys.argv[1:]
print(
    json.dumps(
        {
            "connect to the neighbour": works(connect, address),
            "send UDP": works(send, address, socket.IPPROTO_UDP),
            "ping": works(send, address, socket.IPPROTO_ICMP),
            "ask for a name": works(socket.getaddrinfo, name, PORT),
            "send to itself": works(send, "127.0.0.1", socket.IPPROTO_UDP),
            "start 50 programs": works(start_programs, 50),
            "write": writable_folders(),
        }
    )
)
