"""What an event looks like: a small part of the Elastic Common Schema (ECS).

Every program has its own name for the same thing: "rhost", "src_ip", "client". A rule would have
to know all of them. So an event gets the same names and the same form before it is stored.

There are two kinds of mistakes in an event, and they are not handled in the same way:

- Names and types come from the program that sends it. If they are wrong, the program is wrong,
  and the event is refused with an error.
- Texts, such as a user name, come from the attacker. A text is never a reason to refuse the
  event. If it were, he could log in with a name that makes his own event disappear.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

Value = str | int | list[str]
Event = dict[str, Value]

# Windows has no longer command lines. A longer text is cut, and the event says so.
LONGEST_TEXT = 32_768
# In one field, and also the labels of one event.
MOST_VALUES = 100
LAST_PORT = 65_535
# No name in FIELDS has more dots.
MOST_DOTS = 2
# Clocks are never exactly the same.
ALLOWED_AHEAD = timedelta(minutes=5)

# SQLite cannot store one half of a surrogate pair, and many programs stop reading at a zero.
NOT_STORABLE = re.compile("[\0\ud800-\udfff]")
LABEL = re.compile(r"labels\.[a-z0-9_]{1,64}")
WHOLE_NUMBER = re.compile(r"[0-9]{1,19}")
MAC = re.compile(r"[0-9A-F]{12}")
SHA256 = re.compile(r"[0-9a-f]{64}")

# The words that ECS 9.5 allows in these fields.
KINDS = "alert asset enrichment event metric state pipeline_error signal"
CATEGORIES = (
    "api authentication configuration database driver email file host iam intrusion_detection "
    "library malware network package process registry session threat vulnerability web"
)
TYPES = (
    "access admin allowed change connection creation deletion denied device end error group "
    "indicator info installation protocol start user"
)
OUTCOMES = "failure success unknown"
SYSTEMS = "android ios linux macos unix windows"


class SchemaError(Exception):
    """An event that is not in the schema. The text says why, and is safe to print."""


def text(value: object) -> str:
    if not isinstance(value, str):
        raise SchemaError("not a text")
    return NOT_STORABLE.sub("\ufffd", value)


def domain(value: object) -> str:
    # For DNS, "Example.COM." and "example.com" are the same.
    name = text(value).lower()
    return name[:-1] if len(name) > 1 and name.endswith(".") else name


def time(value: object) -> str:
    try:
        moment = datetime.fromisoformat(text(value))
        if moment.tzinfo is None:
            raise ValueError("nobody knows which hour this is")
        return format_time(moment)
    except (ValueError, OverflowError) as error:
        raise SchemaError("not a time with a zone, such as 2026-12-30T18:00:00Z") from error


def format_time(moment: datetime) -> str:
    # Always the same length and the same zone. So sorting the text is sorting the time.
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def address(value: object) -> str:
    try:
        # "fe80::1%eth0": the part after "%" only has a meaning on the computer that wrote it.
        found = ip_address(text(value).partition("%")[0])
    except ValueError as error:
        raise SchemaError("not an IP address") from error
    # ::ffff:192.0.2.1 is 192.0.2.1 on a server with IPv6. With two names for one attacker, a
    # rule would count only a part of his attempts.
    return str(getattr(found, "ipv4_mapped", None) or found)


def mac(value: object) -> str:
    digits = re.sub(r"[-:.]", "", text(value)).upper()
    if not MAC.fullmatch(digits):
        raise SchemaError("not a MAC address")
    return "-".join(digits[i : i + 2] for i in range(0, 12, 2))


def sha256(value: object) -> str:
    digits = text(value).lower()
    if not SHA256.fullmatch(digits):
        raise SchemaError("not a SHA-256 hash")
    return digits


@dataclass(frozen=True)
class Number:
    low: int
    high: int

    def __call__(self, value: object) -> int:
        # Many programs write "22" and not 22.
        if isinstance(value, str) and WHOLE_NUMBER.fullmatch(value):
            value = int(value)
        # Not isinstance(), because for Python, True is an int too.
        if type(value) is not int or not self.low <= value <= self.high:
            raise SchemaError(f"not a whole number from {self.low} to {self.high}")
        return value


def one_of(words: str) -> Callable[[object], str]:
    allowed = words.split()

    def check(value: object) -> str:
        # A new word is an error, because no rule would ever look for "authentification".
        if value not in allowed:
            raise SchemaError(f"not one of: {', '.join(allowed)}")
        return str(value)

    return check


@dataclass(frozen=True)
class Field:
    check: Callable[[object], str | int]
    many: bool = False  # a list. One value without a list is fine too


port = Number(0, LAST_PORT)
process_id = Number(0, 2**32 - 1)

FIELDS = {
    "@timestamp": Field(time),
    "message": Field(text),
    "tags": Field(text, many=True),
    "ecs.version": Field(text),
    # What kind of event is it?
    "event.kind": Field(one_of(KINDS)),
    "event.category": Field(one_of(CATEGORIES), many=True),
    "event.type": Field(one_of(TYPES), many=True),
    "event.outcome": Field(one_of(OUTCOMES)),
    "event.action": Field(text),
    "event.code": Field(text),
    "event.severity": Field(Number(0, 2**63 - 1)),
    "event.original": Field(text),
    # Who reports it?
    "event.module": Field(text),
    "event.dataset": Field(text),
    "host.name": Field(domain),
    "host.ip": Field(address, many=True),
    "host.os.type": Field(one_of(SYSTEMS)),
    "observer.name": Field(domain),
    "log.level": Field(text),
    "log.file.path": Field(text),
    "log.syslog.priority": Field(Number(0, 191)),
    "log.syslog.procid": Field(text),
    "log.syslog.msgid": Field(text),
    # Who does it, and to whom?
    "user.name": Field(text),
    "user.domain": Field(text),
    "user.target.name": Field(text),
    "source.ip": Field(address),
    "source.port": Field(port),
    "source.mac": Field(mac),
    "source.domain": Field(domain),
    "destination.ip": Field(address),
    "destination.port": Field(port),
    "destination.mac": Field(mac),
    "destination.domain": Field(domain),
    "network.transport": Field(text),
    "network.protocol": Field(text),
    # What does it use?
    "process.name": Field(text),
    "process.pid": Field(process_id),
    "process.executable": Field(text),
    "process.command_line": Field(text),
    "process.parent.name": Field(text),
    "process.parent.executable": Field(text),
    "process.parent.command_line": Field(text),
    "file.name": Field(text),
    "file.path": Field(text),
    "file.hash.sha256": Field(sha256),
    "registry.path": Field(text),
    "dns.question.name": Field(domain),
    "dns.question.type": Field(text),
    "http.request.method": Field(text),
    "http.response.status_code": Field(Number(0, 999)),
    "url.original": Field(text),
    "url.domain": Field(domain),
    "url.path": Field(text),
    "user_agent.original": Field(text),
    # Which rule found it?
    "rule.id": Field(text),
    "rule.name": Field(text),
    "threat.tactic.name": Field(text, many=True),
    "threat.technique.id": Field(text, many=True),
    "threat.technique.name": Field(text, many=True),
}

# Only minisiem itself writes these. A sender who could choose the time of arrival could also
# choose when his event is deleted.
OURS = {
    "event.ingested": Field(time),
    "minisiem.claimed_time": Field(time),  # @timestamp, if it was in the future
    "minisiem.cut": Field(text, many=True),  # the names of the fields that were too long
    # From where did we get it? host.name is only what the sender says about himself.
    "minisiem.source": Field(text),  # the name in the settings of "collect"
    "minisiem.sender": Field(address),
}


def find_field(name: str) -> Field:
    if LABEL.fullmatch(name):
        return Field(text)
    field = FIELDS.get(name) or OURS.get(name)
    if field is None:
        # The name can come from anybody. ascii() makes it harmless for a terminal.
        raise SchemaError(f"unknown field {name[:60]!a}")
    return field


def parse_event(raw: object, now: datetime) -> Event:
    """Return the event with the names and the form of the schema, or raise SchemaError."""
    if not isinstance(raw, dict):
        raise SchemaError("not a JSON object")
    event: Event = {}
    for name, value in _flatten(raw):
        field = find_field(name)
        if name in OURS:
            raise SchemaError(f"{name}: only minisiem writes this field")
        if name in event:
            raise SchemaError(f"{name}: this field is there twice")
        if value is None or value == []:
            continue  # In ECS, this means that nobody knows it.
        try:
            event[name] = _check_all(field, value) if field.many else field.check(value)
        except SchemaError as error:
            raise SchemaError(f"{name}: {error}") from error
    if "@timestamp" not in event:
        raise SchemaError("@timestamp is missing")
    if sum(name.startswith("labels.") for name in event) > MOST_VALUES:
        raise SchemaError(f"more than {MOST_VALUES} labels")
    _cut_long_texts(event)
    _set_times(event, now)
    return event


def _flatten(fields: dict[str, object], prefix: str = "") -> Iterator[tuple[str, object]]:
    """In ECS, {"source": {"ip": x}} and {"source.ip": x} are the same. Return the second one."""
    for key, value in fields.items():
        name = prefix + key
        if not isinstance(value, dict):
            yield name, value
        elif name.count(".") < MOST_DOTS:
            yield from _flatten(value, name + ".")
        else:
            raise SchemaError(f"unknown field {name[:60]!a}")


def _check_all(field: Field, value: object) -> list[str]:
    values = value if isinstance(value, list) else [value]
    if len(values) > MOST_VALUES:
        raise SchemaError(f"more than {MOST_VALUES} values")
    # A dict and not a set, because a dict keeps the order.
    return list(dict.fromkeys(str(field.check(each)) for each in values))


def _cut_long_texts(event: Event) -> None:
    short = {name: _cut(value) for name, value in event.items()}
    cut = [name for name, value in event.items() if value != short[name]]
    if cut:
        event.update(short)
        event["minisiem.cut"] = cut


def _cut(value: Value) -> Value:
    if isinstance(value, list):
        return [each[:LONGEST_TEXT] for each in value]
    return value[:LONGEST_TEXT] if isinstance(value, str) else value


def _set_times(event: Event, now: datetime) -> None:
    event["event.ingested"] = format_time(now)
    # Nothing can happen after it arrives. An attacker who owns a computer can send events from the
    # year 2099. They would always be the newest ones, and cover all others. But a clock can also
    # be wrong by accident, so the event is not refused.
    if str(event["@timestamp"]) > format_time(now + ALLOWED_AHEAD):
        event["minisiem.claimed_time"] = event["@timestamp"]
        event["@timestamp"] = event["event.ingested"]
