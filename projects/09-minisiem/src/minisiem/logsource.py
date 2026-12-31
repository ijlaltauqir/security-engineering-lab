"""Which events does a rule look at?

A rule has a "logsource", for example the category "process_creation". In minisiem, this is only a
short form for conditions: event.category is "process", and event.type is "start". With the
category, a rule can also use the names that Sigma has for the fields of such events.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from minisiem.detection import RuleError, Test, all_of, read_search


@dataclass(frozen=True)
class Category:
    where: Mapping[str, object]  # what an event of this category has
    names: Mapping[str, str] = field(default_factory=dict)  # the names of Sigma, and ours


CATEGORIES = {
    "authentication": Category({"event.category": "authentication"}),
    "process_creation": Category(
        {"event.category": "process", "event.type": "start"},
        {
            "Image": "process.executable",
            "CommandLine": "process.command_line",
            "ProcessId": "process.pid",
            "ParentImage": "process.parent.executable",
            "ParentCommandLine": "process.parent.command_line",
        },
    ),
    "file_event": Category(
        {"event.category": "file", "event.type": "creation"},
        {"Image": "process.executable", "TargetFilename": "file.path"},
    ),
    "network_connection": Category(
        {"event.category": "network", "event.type": "connection"},
        {
            "Image": "process.executable",
            "SourceIp": "source.ip",
            "SourcePort": "source.port",
            "DestinationIp": "destination.ip",
            "DestinationPort": "destination.port",
            "DestinationHostname": "destination.domain",
        },
    ),
    "dns": Category(
        {"dns.question.name|exists": "true"},
        {"query": "dns.question.name", "record_type": "dns.question.type"},
    ),
    "dns_query": Category(
        {"dns.question.name|exists": "true"},
        {"Image": "process.executable", "QueryName": "dns.question.name"},
    ),
    "webserver": Category(
        {"event.category": "web"},
        {
            "c-ip": "source.ip",
            "cs-host": "url.domain",
            "cs-method": "http.request.method",
            "cs-uri-stem": "url.path",
            "cs-user-agent": "user_agent.original",
            "sc-status": "http.response.status_code",
        },
    ),
}
PRODUCTS = ("linux", "macos", "windows")
# The names that a service has in event.module, or in front of a syslog message.
SERVICES = {
    "auditd": ["auditd"],
    "cron": ["cron", "crond"],
    # Since OpenSSH 9.8, another program handles the login.
    "sshd": ["sshd", "sshd-session", "sshd-auth"],
    "sudo": ["sudo"],
    # Not from Sigma. These are other projects of this repository.
    "honeytrap": ["honeytrap"],
    "netsentry": ["netsentry"],
}


def read_logsource(raw: object) -> tuple[Test, Mapping[str, str]]:
    """Return a test for the right events, and the names of Sigma that the rule may use."""
    if not isinstance(raw, dict):
        raise RuleError("needs a category, a product or a service")
    searches: list[object] = []
    names: Mapping[str, str] = {}
    for key, value in raw.items():
        if key == "category":
            category = CATEGORIES[_known(value, CATEGORIES)]
            searches.append(category.where)
            names = category.names
        elif key == "product":
            product = _known(value, PRODUCTS)
            # Many senders do not say which system they have. If the rule ignored these events,
            # nobody would notice.
            searches.append([{"host.os.type": product}, {"host.os.type": None}])
        elif key == "service":
            service = SERVICES[_known(value, SERVICES)]
            searches.append([{"event.module": service}, {"process.name": service}])
        elif key != "definition":  # This one is a text for people.
            raise RuleError(f"{key!a} is not supported")
    if not searches:
        raise RuleError("needs a category, a product or a service")
    return all_of([read_search(search, {}) for search in searches]), names


def _known(value: object, known: Mapping[str, object] | tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in known:
        raise RuleError(f"{str(value)!a} is not supported. Supported: {', '.join(known)}")
    return value
