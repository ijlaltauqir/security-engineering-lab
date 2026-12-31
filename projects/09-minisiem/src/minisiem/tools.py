"""Turn what honeytrap (project 07) and netsentry (project 06) write into events.

They have their own names, and here they get ours. Both files are made from what attackers send. And
somebody who breaks into the honeypot can write into its log whatever he wants. So nothing in them
is trusted: a line that is not as expected is refused, and "health" or "add" shows it.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import TypeVar

from minisiem.schema import LAST_PORT, SchemaError

Fields = dict[str, object]
T = TypeVar("T")

WORDS = {str: "a text", int: "a whole number", float: "a number", bool: "true or false"}
WORDS |= {list: "a list", dict: "an object"}


def need(raw: Fields, name: str, kind: type[T]) -> T:
    """Return a value that must be there. If the other tool has changed, somebody must notice."""
    value = raw.get(name)
    # Not isinstance(), because for Python, True is an int too.
    if type(value) is not kind:
        raise SchemaError(f"{name}: missing, or not {WORDS[kind]}")
    return value


def maybe(raw: Fields, name: str, kind: type[T]) -> T | None:
    """The same for a value that can be null. But its name must be there."""
    if name in raw and raw[name] is None:
        return None
    return need(raw, name, kind)


# --- honeytrap: one line of JSON for each thing that happened

# "data" has everything that a client sent, so also passwords. "disconnect" says nothing new.
NOT_COPIED = ("data", "disconnect")
# What the honeypot says about itself. "status" comes every minute, so "health" can see if it is
# still alive. A flood that it refuses is only in these numbers.
ABOUT_ITSELF = ("started", "status", "stopped", "error")
COUNTED = (
    "open",
    "accepted",
    "refused_full",
    "refused_address",
    "refused_rate",
    "accept_errors",
    "trap_errors",
)


def from_honeytrap(raw: object) -> list[Fields]:
    """Return the event of one line, or nothing if it is not copied.

    There are real passwords in this log, from people who tried the wrong server. They stay there.
    """
    if not isinstance(raw, dict):
        raise SchemaError("not a JSON object")
    name = need(raw, "event", str)
    if name in NOT_COPIED:
        return []
    event: Fields = {
        "@timestamp": need(raw, "time", str),
        "event.module": "honeytrap",
        "event.action": name,
    }
    if name in ABOUT_ITSELF:
        event["event.kind"] = "state"
        event["labels.reason"] = raw.get("reason")
        if name == "error":  # an attacker has found a bug in a trap
            event["source.ip"] = need(raw, "source", str)
            event["labels.reason"] = f"{need(raw, 'type', str)} in {need(raw, 'function', str)}"
        return [event | {f"labels.{each}": str(raw[each]) for each in COUNTED if each in raw}]
    if name not in VISITS:
        raise SchemaError(f"unknown event {name[:60]!a}. Is this the log of honeytrap?")
    event["event.kind"] = "event"
    event["source.ip"] = need(raw, "source", str)
    event["labels.connection"] = need(raw, "id", str)
    return [event | VISITS[name](raw)]


def _connect(raw: Fields) -> Fields:
    return {
        "event.category": "network",
        "event.type": ["connection", "start"],
        "source.port": need(raw, "source_port", int),
        "destination.port": need(raw, "port", int),
        "labels.trap": need(raw, "trap", str),
    }


def _request(raw: Fields) -> Fields:
    target = maybe(raw, "target", str)
    path, question, _ = (target or "").partition("?")
    if question and maybe(raw, "password", str) is not None:
        target = f"{path}?(not copied, because there is a password in the request)"
    return {
        "event.category": "web",
        "event.type": "access",
        "http.request.method": maybe(raw, "method", str),
        "http.response.status_code": maybe(raw, "status", int),
        "url.original": target,
        "url.path": path if path.startswith("/") else None,
        "user_agent.original": maybe(raw, "agent", str),
        "user.name": maybe(raw, "username", str),
        "labels.wants": need(raw, "kind", str),  # what honeytrap thinks, such as "env" or "git"
    }


def _login(raw: Fields) -> Fields:
    return {
        "event.category": "authentication",
        "event.type": "start",
        "event.outcome": "success" if need(raw, "accepted", bool) else "failure",
        "user.name": need(raw, "username", str),
        "user_agent.original": maybe(raw, "agent", str),
        "labels.key": maybe(raw, "key", str),
    }


def _command(raw: Fields) -> Fields:
    # Not the category "process", because no process was started. The honeypot only wrote it down.
    return {
        "event.category": "intrusion_detection",
        "event.type": "info",
        "process.command_line": need(raw, "command", str),
        "labels.kind": need(raw, "kind", str),
    }


def _forward(raw: Fields) -> Fields:
    # The client chooses both. In SSH, a port can be 4,294,967,295, and a host can be any text. This
    # must not be a reason to refuse the event, or he could hide with it.
    port = need(raw, "port", int)
    return {
        "event.category": "network",
        "event.type": ["connection", "denied"],
        "destination.domain": need(raw, "host", str),
        "destination.port": port if 0 <= port <= LAST_PORT else None,
        "labels.port": str(port),
        "labels.kind": need(raw, "kind", str),
    }


VISITS: dict[str, Callable[[Fields], Fields]] = {
    "connect": _connect,
    "request": _request,
    "login": _login,
    "command": _command,
    "forward": _forward,
}


# --- netsentry: one report about a whole capture


def from_netsentry(raw: object) -> list[Fields]:
    """Return one event about the capture, and at least one for each alert in it."""
    if not isinstance(raw, dict):
        raise SchemaError("not a JSON object")
    if "alert" in raw:
        # One line for each alert does not say if the whole capture was read.
        raise SchemaError("only one alert, not a report. Use 'netsentry detect --format json'")
    capture = need(raw, "capture", str)
    problems = [need(_object(each), "reason", str) for each in need(raw, "problems", list)]
    events: list[Fields] = [
        {
            "@timestamp": need(raw, "created", str),
            "event.module": "netsentry",
            "event.kind": "state",
            "event.action": "capture_read",
            # "No alert" in a capture that nobody could read is not good news.
            "event.outcome": "success" if need(raw, "complete", bool) else "failure",
            "file.name": capture,
            "labels.problem": maybe(raw, "stopped", str) or next(iter(problems), None),
        }
    ]
    for each in need(raw, "alerts", list):
        alert = _object(each)
        kind = need(alert, "alert", str)
        if kind not in ALERTS:
            raise SchemaError(f"unknown alert {kind[:60]!a}")
        about = {
            "@timestamp": need(alert, "first", str),
            "event.module": "netsentry",
            "event.kind": "alert",
            "event.category": ["network", "intrusion_detection"],
            "event.type": "info",
            "event.action": kind,
            "file.name": capture,
            "threat.technique.id": need(alert, "technique", str),
            "labels.last": need(alert, "last", str),
            # The evidence. netsentry has already removed the passwords.
            "event.original": json.dumps(alert),
        }
        events += [about | more for more in ALERTS[kind](alert)]
    return events


def _object(raw: object) -> Fields:
    if not isinstance(raw, dict):
        raise SchemaError("a list has something in it that is not an object")
    return raw


def _port_scan(alert: Fields) -> Iterator[Fields]:
    most_ports, most_hosts = need(alert, "most_ports", dict), need(alert, "most_hosts", dict)
    source = need(alert, "source", str)
    # With IPv6, one attacker has a whole network, and this is no address.
    who = "labels.source_network" if "/" in source else "source.ip"
    yield {
        who: source,
        "message": f"ports of {need(most_ports, 'host', str)}: {need(most_ports, 'ports', int):,}, "
        f"computers with port {need(most_hosts, 'port', int)}: {need(most_hosts, 'hosts', int):,}, "
        f"open: {need(alert, 'open_total', int):,}",
    }


def _arp_spoofing(alert: Fields) -> Iterator[Fields]:
    addresses = [need(_object(a), "address", str) for a in need(alert, "addresses", list)]
    gets = "gets" if need(alert, "gets_traffic", bool) else "does not get"
    yield {
        "source.mac": need(alert, "suspect", str),
        "message": f"says that it is {', '.join(addresses)}, and {gets} their traffic",
    }


def _dns_tunnel(alert: Fields) -> Iterator[Fields]:
    domain = maybe(alert, "domain", str)
    size = f"{need(alert, 'bytes', int):,} bytes in {need(alert, 'messages', int):,} messages"
    yield from _for_each_source(
        alert,
        {
            "dns.question.name": domain,
            "message": f"{size}, {'hidden in names' if domain else 'and they are not DNS'}",
        },
    )


def _beacon(alert: Fields) -> Iterator[Fields]:
    yield {
        "source.ip": need(alert, "source", str),
        "destination.ip": need(alert, "server", str),
        "destination.port": need(alert, "port", int),
        "message": f"{need(alert, 'connections', int):,} connections, one every "
        f"{need(alert, 'interval', float)} seconds",
    }


def _cleartext_password(alert: Fields) -> Iterator[Fields]:
    yield from _for_each_source(
        alert,
        {
            "destination.ip": need(alert, "server", str),
            "destination.port": need(alert, "port", int),
            "message": f"logins without encryption: {need(alert, 'logins', int):,}",
        },
    )


def _for_each_source(alert: Fields, fields: Fields) -> Iterator[Fields]:
    """One event for each address. A rule compares addresses, and cannot look into a list."""
    sources = need(alert, "sources", list)
    if not sources:
        raise SchemaError("sources: an alert without any address")
    for source in sources:
        yield {"source.ip": source, **fields}


ALERTS: dict[str, Callable[[Fields], Iterator[Fields]]] = {
    "port_scan": _port_scan,
    "arp_spoofing": _arp_spoofing,
    "dns_tunnel": _dns_tunnel,
    "beacon": _beacon,
    "cleartext_password": _cleartext_password,
}
