"""Read the settings of "collect": which sources there are, and how to read them.

    [web01-auth]
    file = "/var/log/auth.log"
    format = "syslog"

Everything that is not understood is an error. If a wrong name was skipped, somebody would believe
that his log is collected.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

Network = IPv4Network | IPv6Network

NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
FORMATS = ("syslog", "json", "honeytrap")
KINDS = ("file", "tcp", "udp")
KNOWN = (*KINDS, "format", "allow", "zone", "silent_minutes")
THIS_COMPUTER = (ip_network("127.0.0.0/8"), ip_network("::1"))
A_DAY = 24 * 60
A_YEAR = 365 * A_DAY


class SettingsError(Exception):
    """The settings cannot be used. The text says why, and is safe to print."""


@dataclass(frozen=True)
class Source:
    name: str
    format: str
    kind: str
    path: Path | None = None
    host: str = ""
    port: int = 0
    allow: tuple[Network, ...] = THIS_COMPUTER
    zone: ZoneInfo | None = None  # None: the zone of this computer
    silent_after: timedelta = timedelta(minutes=A_DAY)

    def describe(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.kind} {self.path or f'{host}:{self.port}'}"

    def allows(self, sender: str) -> bool:
        return any(ip_address(sender) in network for network in self.allow)


def load_sources(path: Path) -> list[Source]:
    try:
        with open(path, "rb") as file:
            settings = tomllib.load(file)
    except OSError as error:
        raise SettingsError(f"cannot read {str(path)!a}: {error.strerror}") from error
    except (ValueError, RecursionError) as error:  # ValueError: no TOML, or no UTF-8
        raise SettingsError(f"{str(path)!a} is not valid TOML: {str(error)!a}") from error
    if not settings:
        raise SettingsError(f"{str(path)!a} has no source")
    sources = []
    for name, table in settings.items():
        try:
            sources.append(_read_source(name, table))
        except SettingsError as error:
            raise SettingsError(f"[{ascii(name)[1:-1]}] {error}") from error
    _refuse_same_input(sources)
    return sources


def _read_source(name: str, table: object) -> Source:
    if not NAME.fullmatch(name):
        raise SettingsError("a name has only small letters, digits, '-' and '_'")
    if not isinstance(table, dict):
        raise SettingsError("must be a table")
    for key in table:
        if key not in KNOWN:
            raise SettingsError(f"unknown setting {key!a}. Known: {', '.join(KNOWN)}")
    kinds = [kind for kind in KINDS if kind in table]
    if len(kinds) != 1:
        raise SettingsError(f"needs exactly one of: {', '.join(KINDS)}")
    if table.get("format") not in FORMATS:
        raise SettingsError(f"needs a format, one of: {', '.join(FORMATS)}")
    [kind] = kinds
    common = {
        "name": name,
        "format": table["format"],
        "kind": kind,
        "zone": _read_zone(table),
        "silent_after": _read_minutes(table.get("silent_minutes", A_DAY)),
    }
    if kind == "file":
        if "allow" in table:
            raise SettingsError("allow is only for tcp and udp")
        if not isinstance(table["file"], str) or not table["file"] or "\0" in table["file"]:
            raise SettingsError("file must be a path")
        return Source(path=Path(table["file"]), **common)
    host, port = read_address(kind, table[kind])
    return Source(host=host, port=port, allow=_read_allow(table, host), **common)


def read_address(kind: str, value: object) -> tuple[str, int]:
    """Read where to listen. The kind is only for the message."""
    # Only a number is only for this computer. Who wants more must write it.
    if type(value) is int:
        value = f"127.0.0.1:{value}"
    host, _, port = str(value).rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        address = ip_address(host)
        if not re.fullmatch(r"[0-9]{1,5}", port) or int(port) > 65_535:
            raise ValueError("no port")
    except ValueError as error:
        raise SettingsError(
            f'{kind} must be a port, or an IP address and a port: 5514 or "192.0.2.1:5514"'
        ) from error
    return str(address), int(port)


def _read_allow(table: dict[str, object], host: str) -> tuple[Network, ...]:
    if "allow" not in table:
        if not ip_address(host).is_loopback:
            # Syslog has no password. Without a list, everybody could write false events.
            raise SettingsError(
                f"other computers can reach {host}. Write down who may send: "
                'allow = ["192.0.2.10", "198.51.100.0/24"]'
            )
        return THIS_COMPUTER
    allow = table["allow"]
    if not isinstance(allow, list) or not allow:
        raise SettingsError('allow must be a list, such as ["192.0.2.10", "198.51.100.0/24"]')
    return tuple(_read_network(each) for each in allow)


def _read_network(value: object) -> Network:
    try:
        # Not without the check: for Python, the number 7 is the address 0.0.0.7.
        network = ip_network(value if isinstance(value, str) else "")
    except ValueError as error:
        raise SettingsError(f"allow: {value!a} is no address and no network") from error
    if network.version == 6 and network.network_address.ipv4_mapped:
        # A sender is always compared as IPv4 then, so this would never fit.
        raise SettingsError(f"allow: write {value!a} as an IPv4 address")
    return network


def _read_zone(table: dict[str, object]) -> ZoneInfo | None:
    if "zone" not in table:
        return None
    if table["format"] != "syslog":
        raise SettingsError("zone is only for syslog. In JSON, every time has a zone")
    try:
        return ZoneInfo(str(table["zone"]))
    except (ZoneInfoNotFoundError, ValueError, OSError) as error:
        raise SettingsError(f"unknown zone {table['zone']!a}. Example: Asia/Karachi") from error


def _read_minutes(value: object) -> timedelta:
    # type() and not isinstance(), because for Python, true is the number 1.
    if type(value) is not int or not 1 <= value <= A_YEAR:
        raise SettingsError(f"silent_minutes must be a whole number from 1 to {A_YEAR:,}")
    return timedelta(minutes=value)


def _refuse_same_input(sources: list[Source]) -> None:
    """Two sources that read the same file would store every event twice."""
    seen: dict[str, str] = {}
    for source in sources:
        what = source.describe()
        if source.port == 0 and source.path is None:
            continue  # "any free port" is never the same one
        if what in seen:
            raise SettingsError(f"[{source.name}] and [{seen[what]}] both read {what!a}")
        seen[what] = source.name
