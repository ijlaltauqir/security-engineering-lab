"""Find password attacks in login events.

sshd never logs the password itself. So the rules can only count: how many wrong passwords
came from one source in a short time, and for which accounts.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address, IPv6Network

from loghunter.sshd import Event, Kind

Source = IPv4Address | IPv6Network


class Rule(StrEnum):
    BRUTE_FORCE = "brute_force"
    PASSWORD_SPRAYING = "password_spraying"  # noqa: S105  a name, not a password
    LOGIN_AFTER_FAILURES = "login_after_failures"


# Numbers of MITRE ATT&CK, the common list of what attackers do.
TECHNIQUES = {
    Rule.BRUTE_FORCE: "T1110.001",  # Brute Force: Password Guessing
    Rule.PASSWORD_SPRAYING: "T1110.003",  # Brute Force: Password Spraying
    Rule.LOGIN_AFTER_FAILURES: "T1078",  # Valid Accounts. The guess was right
}


@dataclass(frozen=True)
class Limits:
    """When it is an attack. The time and the 5 are also the defaults of fail2ban."""

    window: timedelta = timedelta(minutes=10)
    failures: int = 5
    accounts: int = 5


@dataclass
class Alert:
    rule: Rule
    source: Source
    first: Event
    last: Event
    failures: int = 0
    users: Counter[str] = field(default_factory=Counter)
    hosts: set[str] = field(default_factory=set)

    def add(self, failure: Event) -> None:
        self.last = failure
        self.failures += failure.count
        self.users[failure.user] += failure.count
        self.hosts.add(failure.host)


class Window:
    """The wrong passwords of the last minutes, with running totals.

    Counting everything again for each event would be simpler. But then an attacker who
    sends 100,000 wrong passwords in a few minutes would also make this program stand still.
    """

    def __init__(self, length: timedelta) -> None:
        self.length = length
        self.events: deque[Event] = deque()
        self.failures = 0
        self.users: Counter[str] = Counter()

    def slide_to(self, now: datetime) -> None:
        """Forget what is too old."""
        while self.events and now - self.events[0].time > self.length:
            old = self.events.popleft()
            self.failures -= old.count
            self.users[old.user] -= old.count
            if not self.users[old.user]:
                del self.users[old.user]  # so that len(users) is the number of accounts

    def add(self, failure: Event) -> None:
        self.events.append(failure)
        self.failures += failure.count
        self.users[failure.user] += failure.count


def detect(events: Iterable[Event], limits: Limits | None = None) -> list[Alert]:
    """Return all attacks, the oldest first."""
    limits = limits or Limits()
    by_source: defaultdict[Source, list[Event]] = defaultdict(list)
    # Sorted by time, because a log can be out of order, and one line with a false time in
    # the future would push everything else out of the window. Events of the same second
    # keep the order of the log.
    for event in sorted(filter(is_about_a_password, events), key=lambda event: event.time):
        by_source[source_of(event.address)].append(event)

    alerts: list[Alert] = []
    for source, of_source in by_source.items():
        failures = [event for event in of_source if event.kind is Kind.FAILED]
        alerts += find_brute_force(source, failures, limits)
        alerts += find_spraying(source, failures, limits)
        alerts += find_logins(source, of_source, limits)
    return sorted(alerts, key=lambda alert: alert.first.time)


def is_about_a_password(event: Event) -> bool:
    """Keys cannot be guessed. A client just offers all it has, and most of them fail."""
    method = event.method or ""
    if method == "none":
        # As a failure, this is only the question which methods the server allows. But if
        # it is accepted, the account has an empty password.
        return event.kind is Kind.ACCEPTED
    return method in ("password", "pam") or method.startswith("keyboard-interactive")


def source_of(address: IPv4Address | IPv6Address) -> Source:
    """Return what one attacker controls: an IPv4 address, or a whole IPv6 network.

    A normal IPv6 customer gets a /64, which is 2**64 addresses. An attacker can use a new
    one for every password, and would never reach a limit per address.
    """
    if isinstance(address, IPv4Address):
        return address
    # ::ffff:192.0.2.1 is an IPv4 address in the form of IPv6. All of them are in the same
    # /64, so without this line the whole IPv4 internet would be one source.
    return address.ipv4_mapped or IPv6Network((address, 64), strict=False)


def find_brute_force(source: Source, failures: list[Event], limits: Limits) -> list[Alert]:
    """Many wrong passwords for one account."""
    by_user: defaultdict[str, list[Event]] = defaultdict(list)
    for event in failures:
        by_user[event.user].append(event)

    alerts: list[Alert] = []
    for of_user in by_user.values():
        alerts += _find_runs(
            Rule.BRUTE_FORCE,
            source,
            of_user,
            limits.window,
            lambda window: window.failures >= limits.failures,
        )
    return alerts


def find_spraying(source: Source, failures: list[Event], limits: Limits) -> list[Alert]:
    """Wrong passwords for many accounts. A few for each, so that no account is locked."""
    return _find_runs(
        Rule.PASSWORD_SPRAYING,
        source,
        failures,
        limits.window,
        lambda window: len(window.users) >= limits.accounts,
    )


def _find_runs(
    rule: Rule,
    source: Source,
    failures: list[Event],
    length: timedelta,
    is_attack: Callable[[Window], bool],
) -> list[Alert]:
    """Return one alert for each run of failures that was an attack at any moment.

    A run ends when the window is empty, so when the source was quiet for that long.
    """
    alerts: list[Alert] = []
    window = Window(length)
    current: Alert | None = None
    for event in failures:
        window.slide_to(event.time)
        if not window.events:
            current = None
        window.add(event)
        if current:
            current.add(event)
        elif is_attack(window):
            current = Alert(rule, source, first=window.events[0], last=event)
            for failure in window.events:
                current.add(failure)
            alerts.append(current)
    return alerts


def find_logins(source: Source, events: list[Event], limits: Limits) -> list[Alert]:
    """A right password after many wrong ones, for any account.

    A login does not reset the count. Otherwise an attacker with one account of their own
    could log in after every fourth guess, and never be seen.
    """
    alerts: list[Alert] = []
    window = Window(limits.window)
    for event in events:
        window.slide_to(event.time)
        if event.kind is Kind.FAILED:
            window.add(event)
        elif window.failures >= limits.failures:
            alerts.append(
                Alert(
                    Rule.LOGIN_AFTER_FAILURES,
                    source,
                    first=window.events[0],
                    last=event,
                    failures=window.failures,
                    users=Counter([event.user]),
                    hosts={event.host},
                )
            )
    return alerts
