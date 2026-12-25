"""Read the settings file: limits and allowlist.

Strict on purpose. If a misspelled "failurs = 3" was skipped, the owner would believe in a
limit that does not exist. So everything that is not understood is an error.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv6Network, ip_network

from loghunter.detect import Limits, Network

# The smallest value that makes sense. One wrong password is not a pattern yet.
_SMALLEST = {"window_minutes": 1, "failures": 2, "accounts": 2, "quiet_minutes": 1}
# One million minutes are almost two years. Python cannot handle a time of any length.
_LARGEST = 1_000_000


class ConfigError(Exception):
    """The settings cannot be used. The text says why."""


@dataclass(frozen=True)
class Config:
    limits: Limits
    allowlist: tuple[Network, ...]


def load_config(path: str) -> Config:
    try:
        with open(path, "rb") as file:
            settings = tomllib.load(file)
    except OSError as error:
        raise ConfigError(f"cannot read {path!r}: {error.strerror}") from error
    except (ValueError, RecursionError) as error:  # ValueError: no TOML, or no UTF-8
        raise ConfigError(f"{path!r} is not valid TOML: {error}") from error

    _refuse_unknown(settings, ["limits", "allowlist"])
    return Config(
        limits=_read_limits(_table(settings, "limits", list(_SMALLEST))),
        allowlist=_read_allowlist(_table(settings, "allowlist", ["sources"])),
    )


def _table(settings: dict[str, object], name: str, known: list[str]) -> dict[str, object]:
    table = settings.get(name, {})
    if not isinstance(table, dict):
        raise ConfigError(f"{name} must be a table, written as [{name}]")
    _refuse_unknown(table, known)
    return table


def _refuse_unknown(table: dict[str, object], known: list[str]) -> None:
    for name in table:
        if name not in known:
            raise ConfigError(f"unknown setting {name!r}. Known here: {', '.join(known)}")


def _read_limits(table: dict[str, object]) -> Limits:
    for name, value in table.items():
        # type() and not isinstance(): for Python, true is also the number 1.
        if type(value) is not int or not _SMALLEST[name] <= value <= _LARGEST:
            raise ConfigError(
                f"{name} must be a whole number from {_SMALLEST[name]} to {_LARGEST:,}"
            )
    default = Limits()
    limits = Limits(
        window=_minutes(table, "window_minutes", default.window),
        failures=table.get("failures", default.failures),
        accounts=table.get("accounts", default.accounts),
        quiet=_minutes(table, "quiet_minutes", default.quiet),
    )
    if limits.quiet < limits.window:
        # A new attack would begin while the window still holds failures of the old one.
        # They would be counted in both.
        raise ConfigError("quiet_minutes must not be less than window_minutes")
    return limits


def _minutes(table: dict[str, object], name: str, default: timedelta) -> timedelta:
    return timedelta(minutes=table[name]) if name in table else default


def _read_allowlist(table: dict[str, object]) -> tuple[Network, ...]:
    sources = table.get("sources", [])
    if not isinstance(sources, list):
        raise ConfigError('sources must be a list, such as ["192.0.2.10", "2001:db8::/48"]')
    return tuple(_read_source(source) for source in sources)


def _read_source(text: object) -> Network:
    # Without this check, the number 7 would be the address 0.0.0.7.
    if not isinstance(text, str):
        raise ConfigError(f"the allowed source {text!r} must be text in quotes")
    if "%" in text:
        # Python ignores the part after "%" when it compares, so fe80::1%eth0 would also
        # allow fe80::1 on every other network card.
        raise ConfigError(f"write the allowed source {text!r} without the network card")
    try:
        network = ip_network(text)
    except ValueError as error:
        # Also for 192.0.2.10/24. It is not clear if one address or all 256 are meant.
        raise ConfigError(f"the allowed source is not valid: {error}") from error
    if network.prefixlen == 0:
        raise ConfigError(f"the allowed source {text!r} is the whole internet")
    if isinstance(network, IPv6Network) and network.network_address.ipv4_mapped:
        # The detection turns these addresses into IPv4, so this entry would do nothing.
        raise ConfigError(f"write the allowed source {text!r} as an IPv4 address")
    return network
