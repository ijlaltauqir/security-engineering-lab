"""Find password attacks in login events.

sshd never logs the password itself. So the rules can only count: how many wrong passwords
came from one source in a short time, and for which accounts.

One attack gives one alert, even if it breaks several rules. An attack is everything that one
source does until it is quiet for some time.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

from loghunter.sshd import Event, Kind

Address = IPv4Address | IPv6Address
Network = IPv4Network | IPv6Network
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


class Severity(StrEnum):
    """How far the attacker came. Not how loud the attack was, see Alert.severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Limits:
    """When it is an attack. The window and the 5 are also the defaults of fail2ban."""

    window: timedelta = timedelta(minutes=10)
    failures: int = 5
    accounts: int = 5
    quiet: timedelta = timedelta(minutes=60)  # after this it is a new attack. At least window


@dataclass
class Alert:
    """One attack from one source, with everything that belongs to it."""

    source: Source
    allowed: bool  # on the allowlist, so it is counted but not shown
    rules: set[Rule]
    first: Event
    last: Event
    last_failure: Event
    failures: int = 0
    users: Counter[str] = field(default_factory=Counter)
    hosts: set[str] = field(default_factory=set)
    real_account_tried: bool = False
    # The first login for each account and kind. A stolen account may log in many times.
    logins: dict[tuple[str, Kind], Event] = field(default_factory=dict)

    def add(self, event: Event) -> None:
        self.last = event
        self.hosts.add(event.host)
        if event.kind is Kind.FAILED:
            self.last_failure = event
            self.failures += event.count
            self.users[event.user] += event.count
            self.real_account_tried |= event.valid_user
        else:
            self.logins.setdefault((event.user, event.kind), event)

    @property
    def severity(self) -> Severity:
        """Judge by the result, because the attacker decides how loud the attack is.

        With the number of guesses as the measure, a million useless guesses for names
        that do not exist would stand above five guesses where the last one was right.
        """
        kinds = {kind for _, kind in self.logins}
        if Kind.ACCEPTED in kinds:
            return Severity.CRITICAL  # logged in
        if Kind.PARTIAL in kinds:
            return Severity.HIGH  # the password is known now, a second factor was missing
        if self.real_account_tried:
            return Severity.MEDIUM  # more guesses could be right one day
        return Severity.LOW  # no guess could ever be right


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


def detect(
    events: Iterable[Event], limits: Limits | None = None, allowlist: Sequence[Network] = ()
) -> list[Alert]:
    """Return all attacks, the oldest first.

    Attacks from the allowlist are in the list too, marked as allowed. The caller must
    count them, because an attack that nobody hears about is the best place to hide.
    """
    limits = limits or Limits()
    # Allowed addresses are kept apart. An IPv6 source is a whole network, and one allowed
    # address in it must not excuse its neighbours.
    by_source: defaultdict[tuple[Source, bool], list[Event]] = defaultdict(list)
    # Sorted by time, because a log can be out of order, and one line with a false time in
    # the future would push everything else out of the window. Events of the same second
    # keep the order of the log.
    for event in sorted(filter(is_about_a_password, events), key=lambda event: event.time):
        address = plain(event.address)
        allowed = any(address in network for network in allowlist)
        by_source[source_of(address), allowed].append(event)

    alerts: list[Alert] = []
    for (source, allowed), of_source in by_source.items():
        alerts += find_attacks(source, allowed, of_source, limits)
    return sorted(alerts, key=lambda alert: alert.first.time)


def is_about_a_password(event: Event) -> bool:
    """Keys cannot be guessed. A client just offers all it has, and most of them fail."""
    method = event.method or ""
    if method == "none":
        # As a failure, this is only the question which methods the server allows. But if
        # it is accepted, the account has an empty password.
        return event.kind is Kind.ACCEPTED
    return method in ("password", "pam") or method.startswith("keyboard-interactive")


def plain(address: Address) -> Address:
    """Turn ::ffff:192.0.2.1 back into 192.0.2.1. It is the same address in another form.

    All of these are in one /64, so without this the whole IPv4 internet would be one
    source. An allowlist with 192.0.2.1 would also miss it.
    """
    if isinstance(address, IPv6Address):
        return address.ipv4_mapped or address
    return address


def source_of(address: Address) -> Source:
    """Return what one attacker controls: an IPv4 address, or a whole IPv6 network.

    A normal IPv6 customer gets a /64, which is 2**64 addresses. An attacker can use a new
    one for every password, and would never reach a limit per address.
    """
    if isinstance(address, IPv4Address):
        return address
    return IPv6Network((address, 64), strict=False)


def find_attacks(source: Source, allowed: bool, events: list[Event], limits: Limits) -> list[Alert]:
    """Go through the events of one source, and put all that belong together in one alert."""
    alerts: list[Alert] = []
    window = Window(limits.window)
    attack: Alert | None = None  # the one that is going on
    for event in events:
        window.slide_to(event.time)
        # Only wrong passwords keep an attack open. If logins did too, one attack from an
        # office would never end, because somebody there logs in every hour.
        if attack and event.time - attack.last_failure.time > limits.quiet:
            attack = None
        if event.kind is Kind.FAILED:
            window.add(event)

        rules = broken_rules(event, window, limits, attack_is_on=attack is not None)
        if attack:
            attack.add(event)
            attack.rules |= rules
        elif rules:
            start = window.events[0]
            attack = Alert(source, allowed, rules, first=start, last=start, last_failure=start)
            for failure in window.events:
                attack.add(failure)
            if event.kind is not Kind.FAILED:  # a login is not in the window
                attack.add(event)
            alerts.append(attack)
    return alerts


def broken_rules(event: Event, window: Window, limits: Limits, attack_is_on: bool) -> set[Rule]:
    """Return the rules that are broken in this moment."""
    if event.kind is not Kind.FAILED:
        # A login does not reset the count. Otherwise an attacker with one account of their
        # own could log in after every fourth guess, and never be seen. While an attack is
        # on, the count does not matter: the attacker may slow down before the last guess.
        if attack_is_on or window.failures >= limits.failures:
            return {Rule.LOGIN_AFTER_FAILURES}
        return set()
    rules = set()
    # Only the account of this event can have reached the limit just now.
    if window.users[event.user] >= limits.failures:
        rules.add(Rule.BRUTE_FORCE)
    if len(window.users) >= limits.accounts:
        rules.add(Rule.PASSWORD_SPRAYING)
    return rules
