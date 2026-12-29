"""Look from the inside if this container is closed. "run --contained" does not start without it.

The walls are not in the image. They are in compose.yaml, and nobody has to use this file. An image
that was started without them works just as well, so nobody would notice that they are missing.
"""

from __future__ import annotations

import errno
import os
import socket
from pathlib import Path

STATUS = Path("/proc/self/status")

# What the process has now (Eff), and what it or a program that it starts could still get.
CAPABILITIES = ("CapEff", "CapPrm", "CapInh", "CapBnd", "CapAmb")

# Nobody has these addresses, they are only for documentation (RFC 5737 and RFC 3849). The last one
# is this container itself: Docker answers questions about names there, and passes them on to the
# real DNS server. So this is a way out too.
OUTSIDE = ("192.0.2.1", "2001:db8::1", "127.0.0.11")
DISCARD = 9  # the port for data that nobody wants

# Only these mean "there is no way". Any other error, such as "too many open files", says nothing
# about the network, so it must not count as closed.
NO_WAY = {
    errno.EPERM,  # the firewall
    errno.ENETUNREACH,  # no network
    errno.EADDRNOTAVAIL,  # no address of our own to send from
    errno.EAFNOSUPPORT,  # no IPv6 at all
}


def open_doors(status: Path = STATUS) -> list[str]:
    """What is wrong with this container. An empty list means that it is closed."""
    doors = []
    try:
        process = read_status(status)
        if "0" in process["Uid"]:
            doors.append("it runs as root")
        if any(int(process[name][0], 16) for name in CAPABILITIES):
            doors.append("it has capabilities, or can get them")
        if process["NoNewPrivs"] != ["1"]:
            doors.append("a program in it can get more rights than it has (no-new-privileges)")
    except (OSError, ValueError, LookupError):
        doors.append(f"its rights are unknown, because {status} cannot be read")
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        doors.append("its filesystem is not read-only")
    doors += [f"it can send to {address}" for address in OUTSIDE if can_send(address)]
    return doors


def read_status(path: Path) -> dict[str, list[str]]:
    lines = path.read_text().splitlines()
    return {name: values.split() for name, _, values in (line.partition(":") for line in lines)}


def can_send(address: str) -> bool:
    """Try it with one empty UDP packet.

    Not with TCP. A firewall that drops everything looks there like a computer that does not
    answer. With UDP, the system says at once if the packet may leave.
    """
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.sendto(b"", (address, DISCARD))
    except OSError as error:
        return error.errno not in NO_WAY
    return True
