"""An event is built in one line here, so each test shows only what matters for it."""

import random
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network

import pytest

from loghunter.detect import Limits, Rule, Severity, detect
from loghunter.sshd import Event, Kind

START = datetime(2026, 1, 2, 10, 0, 0, tzinfo=UTC)
ATTACKER = "203.0.113.7"
OTHER = "198.51.100.20"

BRUTE_FORCE = {Rule.BRUTE_FORCE}
SPRAYING = {Rule.PASSWORD_SPRAYING}
LOGIN = Rule.LOGIN_AFTER_FAILURES


def event(kind, minute, user="root", source=ATTACKER, method="password", **more):
    return Event(
        line=1,
        time=START + timedelta(minutes=minute),
        pid=77,
        kind=kind,
        user=user,
        address=ip_address(source),
        port=4242,
        method=method,
        **{"host": "web1", "valid_user": True, "count": 1, **more},
    )


def failed(minute, user="root", source=ATTACKER, **more):
    return event(Kind.FAILED, minute, user, source, **more)


def accepted(minute, user="root", source=ATTACKER, **more):
    return event(Kind.ACCEPTED, minute, user, source, **more)


def rules(events, limits=None):
    """The broken rules of each attack."""
    return [alert.rules for alert in detect(events, limits)]


# Brute force


@pytest.mark.parametrize(("attempts", "expected"), [(4, []), (5, [BRUTE_FORCE])])
def test_brute_force_starts_at_the_limit(attempts, expected):
    assert rules([failed(i) for i in range(attempts)]) == expected


@pytest.mark.parametrize(("last", "expected"), [(10, [BRUTE_FORCE]), (10.01, [])])
def test_only_failures_inside_the_window_count(last, expected):
    assert rules([failed(minute) for minute in (0, 1, 2, 3, last)]) == expected


def test_the_window_slides_and_does_not_start_at_fixed_times():
    # With fixed blocks of ten minutes this would be 3 and 3.
    assert rules([failed(minute) for minute in (7, 8, 9, 11, 12, 13)]) == [BRUTE_FORCE]


def test_a_slow_attack_stays_below_the_limit():
    # A known gap, see Limits in the README.
    assert rules([failed(3 * i) for i in range(500)]) == []


def test_a_long_attack_is_one_alert_with_all_failures():
    [alert] = detect([failed(i / 10) for i in range(1000)])
    assert alert.failures == 1000
    assert (alert.first.time, alert.last.time) == (START, START + timedelta(minutes=99.9))


def test_an_attack_that_slows_down_is_still_the_same_attack():
    fast, slow, fast_again = range(5), range(8, 50, 4), range(50, 55)
    [alert] = detect([failed(minute) for minute in (*fast, *slow, *fast_again)])
    assert alert.failures == 21


def test_a_folded_line_counts_for_all_its_attempts():
    [alert] = detect([failed(0), failed(1, count=4)])
    assert (alert.rules, alert.failures) == (BRUTE_FORCE, 5)


def test_folded_lines_also_leave_the_window_completely():
    assert rules([failed(0, count=4), failed(11), failed(12), failed(13), failed(14)]) == []
    old = [failed(0, user=f"user{i}", count=3) for i in range(4)]
    assert rules([*old, failed(11, user="user4"), accepted(12)]) == []


# Password spraying


def spray(accounts, start=0, step=1):
    return [failed(start + i * step, user=f"user{i}") for i in range(accounts)]


@pytest.mark.parametrize(("accounts", "expected"), [(4, []), (5, [SPRAYING])])
def test_spraying_starts_at_the_limit(accounts, expected):
    assert rules(spray(accounts)) == expected


def test_the_same_account_again_is_not_spraying():
    assert rules([*spray(4), failed(4, user="user0"), failed(5, user="user1")]) == []


def test_accounts_that_left_the_window_do_not_count():
    assert rules(spray(20, step=3)) == []


def test_an_account_stays_while_one_of_its_failures_is_in_the_window():
    events = [failed(0, "a"), failed(5, "a"), failed(6, "b"), failed(7, "c"), failed(8, "d")]
    [alert] = detect([*events, failed(11, "e")])
    assert alert.rules == SPRAYING
    assert set(alert.users) == {"a", "b", "c", "d", "e"}


# Login after failures

FIVE = [failed(i) for i in range(5)]


@pytest.mark.parametrize(
    "login",
    [
        accepted(5),
        accepted(5, user="alice"),  # the guesses were for root, but this one was right
        accepted(5, method="keyboard-interactive/pam"),
        accepted(5, user="guest", method="none"),  # an account with an empty password
        event(Kind.PARTIAL, 5),  # the password is known now, only the second factor is missing
    ],
)
def test_a_login_after_many_failures(login):
    [alert] = detect([*FIVE, login])
    assert alert.rules == {Rule.BRUTE_FORCE, LOGIN}
    assert (alert.first, alert.last, alert.failures) == (FIVE[0], login, 5)
    assert alert.logins == {(login.user, login.kind): login}
    assert set(alert.users) == {"root"}  # guessed names and opened accounts are not mixed


@pytest.mark.parametrize(
    "events",
    [
        [*FIVE[:4], accepted(4)],  # somebody who mistyped
        [accepted(-1), *FIVE],  # the login was first
        [failed(0), *FIVE[1:4], accepted(10.5), failed(10.6)],  # never five at once
        [*FIVE, accepted(5, source=OTHER)],
        [*FIVE, accepted(5, method="publickey")],  # nobody can guess a key
        [*FIVE, accepted(64.1)],  # an hour after the attack
    ],
)
def test_other_logins_are_not_an_alert(events):
    assert all(LOGIN not in broken for broken in rules(events))


def test_a_login_alone_can_make_it_an_attack():
    # Five guesses for three names are below both other limits.
    guesses = [failed(i, user=f"user{i % 3}") for i in range(5)]
    login = accepted(5, user="user1")
    assert rules(guesses) == rules([*guesses[1:], login]) == []
    [alert] = detect([*guesses, login])
    assert alert.rules == {LOGIN}
    assert (alert.first, alert.last, alert.failures) == (guesses[0], login, 5)


def test_a_login_with_an_own_account_does_not_reset_the_count():
    # Four guesses, a normal login, four guesses, and so on. A login must not wipe this out.
    events = []
    for i in range(10):
        events += [failed(i, count=4), accepted(i + 0.5, user="attacker")]
    [alert] = detect(events)
    assert Rule.BRUTE_FORCE in alert.rules
    assert alert.failures == 40


def test_slowing_down_before_the_right_guess_does_not_help():
    # At the login, the window holds one failure only. But the attack is still going on.
    [alert] = detect([*FIVE, failed(30), failed(50), accepted(50.1)])
    assert LOGIN in alert.rules
    assert alert.failures == 7


def test_a_break_before_the_right_guess_does_not_help():
    [alert] = detect([*FIVE, accepted(4 + 60)])
    assert LOGIN in alert.rules


# One attack is one alert


def test_one_attack_that_breaks_every_rule_is_one_alert():
    guesses = [failed(i + n / 10, user=f"user{n}") for i in range(5) for n in range(6)]
    [alert] = detect([*guesses, accepted(6, user="user3")])
    assert alert.rules == set(Rule)
    assert (alert.failures, len(alert.users)) == (30, 6)


def test_failures_before_the_first_rule_and_after_the_last_belong_to_it():
    # Spraying is seen at the fifth name. The first four names must not get lost.
    [alert] = detect([*spray(5), failed(30, user="late")])
    assert (alert.failures, len(alert.users)) == (6, 6)
    assert alert.last.user == "late"


@pytest.mark.parametrize(("pause", "expected"), [(60, [10]), (60.01, [5, 5])])
def test_after_a_quiet_hour_it_is_a_new_attack(pause, expected):
    again = [failed(4 + pause + i) for i in range(5)]
    assert [alert.failures for alert in detect([*FIVE, *again])] == expected


def test_the_quiet_time_can_be_changed():
    events = [*FIVE, *(failed(20 + i) for i in range(5))]
    assert len(detect(events)) == 1
    assert len(detect(events, Limits(quiet=timedelta(minutes=10)))) == 2


def test_after_the_attack_the_same_limits_count_again():
    # Four mistakes on the next day are not a part of the old attack, and no new one.
    [alert] = detect([*FIVE, *(failed(1440 + i) for i in range(4)), accepted(1445)])
    assert (alert.failures, alert.rules) == (5, BRUTE_FORCE)


def test_logins_do_not_keep_an_attack_open():
    # In an office, somebody logs in all day. Otherwise the attack would never end.
    office = [accepted(minute, user=f"user{minute}") for minute in range(30, 600, 30)]
    [alert] = detect([*FIVE, *office])
    assert [user for user, _ in alert.logins] == ["user30", "user60"]


def test_every_account_that_was_opened_is_in_the_alert_once():
    alice, bob = accepted(5, "alice"), accepted(6, "bob")
    [alert] = detect([*FIVE, alice, bob, accepted(7, "alice")])
    assert list(alert.logins.values()) == [alice, bob]


def test_two_attackers_at_the_same_time_are_two_alerts():
    events = [failed(i, source=source) for i in range(5) for source in (ATTACKER, OTHER)]
    assert [str(alert.source) for alert in detect(events)] == [ATTACKER, OTHER]


# Severity


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([failed(i, valid_user=False) for i in range(5)], Severity.LOW),
        ([*(failed(i, "x", valid_user=False) for i in range(5)), failed(5)], Severity.MEDIUM),
        ([failed(0), *(failed(i, "x", valid_user=False) for i in range(1, 6))], Severity.MEDIUM),
        (FIVE, Severity.MEDIUM),
        ([*FIVE, event(Kind.PARTIAL, 5)], Severity.HIGH),
        ([*FIVE, event(Kind.PARTIAL, 5), accepted(6)], Severity.CRITICAL),
        ([*FIVE, accepted(5), event(Kind.PARTIAL, 6)], Severity.CRITICAL),
    ],
)
def test_severity_is_how_far_the_attacker_came(events, expected):
    [alert] = detect(events)
    assert alert.severity is expected


def test_noise_does_not_change_the_severity():
    # An attacker could try to push a real break-in down the list with a loud attack.
    loud = [failed(i / 1000, "x", source=OTHER, valid_user=False) for i in range(5000)]
    levels = {str(alert.source): alert.severity for alert in detect([*loud, *FIVE, accepted(5)])}
    assert levels == {OTHER: Severity.LOW, ATTACKER: Severity.CRITICAL}


# Allowlist


def allowed(events, *networks):
    found = detect(events, allowlist=[ip_network(network) for network in networks])
    return [alert.allowed for alert in found]


@pytest.mark.parametrize(
    ("source", "network", "expected"),
    [
        ("203.0.113.7", "203.0.113.7", True),
        ("203.0.113.7", "203.0.113.0/24", True),
        ("203.0.113.7", "203.0.113.8", False),
        ("203.0.113.7", "2001:db8::/32", False),
        ("::ffff:203.0.113.7", "203.0.113.7", True),  # the same address in another form
        ("2001:db8:bad:1::5", "2001:db8:bad:1::/64", True),
        ("2001:db8:bad:1::5", "2001:db8:bad::/48", True),
        ("2001:db8:bad:1::5", "2001:db8:bad:2::/64", False),
        ("fe80::1%eth0", "fe80::/64", True),
    ],
)
def test_the_allowlist(source, network, expected):
    # An allowed attack stays in the result, so that it can be counted.
    assert allowed([failed(i, source=source) for i in range(5)], network) == [expected]


def test_one_allowed_ipv6_address_does_not_excuse_its_neighbours():
    good, bad = "2001:db8:bad:1::5", "2001:db8:bad:1::6"
    events = [failed(i, source=source) for i in range(5) for source in (good, bad)]
    found = detect(events, allowlist=[ip_network(good)])
    assert [(alert.allowed, alert.failures) for alert in found] == [(True, 5), (False, 5)]


def test_the_second_entry_of_the_allowlist_counts_too():
    assert allowed(FIVE, "192.0.2.1", ATTACKER) == [True]


# What counts as a wrong password


@pytest.mark.parametrize(
    "noise",
    [
        # A client offers all its keys. This is a normal user, not an attack.
        failed(0, method="publickey"),
        # Only the question which methods are allowed.
        failed(0, method="none"),
        failed(0, method="gssapi-with-mic"),
        # Always comes together with a failure for the same connection.
        event(Kind.INVALID_USER, 0, method=None),
    ],
)
def test_these_are_not_wrong_passwords(noise):
    assert rules([noise] * 100 + [accepted(1)]) == []


@pytest.mark.parametrize("method", ["password", "pam", "keyboard-interactive/bsdauth"])
def test_all_ways_to_send_a_password_count(method):
    assert rules([failed(i, method=method) for i in range(5)]) == [BRUTE_FORCE]


# Who is one source


def test_two_addresses_are_not_counted_together():
    # A known gap, see Limits in the README. An attacker with many computers is not seen.
    assert rules([failed(i, source=f"203.0.113.{i}") for i in range(100)]) == []


def test_a_new_ipv6_address_for_every_guess_does_not_help():
    [alert] = detect([failed(i, source=f"2001:db8:bad:1::{i + 1:x}") for i in range(5)])
    assert (alert.rules, str(alert.source)) == (BRUTE_FORCE, "2001:db8:bad:1::/64")


def test_two_ipv6_networks_are_two_sources():
    assert rules([failed(i, source=f"2001:db8:bad:{i + 1:x}::1") for i in range(5)]) == []


def test_ipv4_addresses_written_as_ipv6_are_not_one_network():
    assert rules([failed(i, source=f"::ffff:203.0.113.{i}") for i in range(5)]) == []
    both = [failed(i, source=source) for i, source in enumerate([ATTACKER, f"::ffff:{ATTACKER}"])]
    [alert] = detect(both, Limits(failures=2))
    assert alert.source == ip_address(ATTACKER)


def test_an_ipv6_address_with_an_interface_name():
    [alert] = detect([failed(i, source="fe80::1%eth0") for i in range(5)])
    assert str(alert.source) == "fe80::/64"


def test_one_attempt_on_each_server_is_still_an_attack():
    [alert] = detect([failed(i, host=f"web{i}") for i in range(5)])
    assert alert.hosts == {"web0", "web1", "web2", "web3", "web4"}


# Time


def test_the_order_of_the_lines_does_not_matter():
    events = [failed(i) for i in range(5)] + spray(6, start=90) + [accepted(5)]
    expected = detect(events)
    assert len(expected) == 2
    for seed in range(20):
        random.Random(seed).shuffle(events)  # noqa: S311  not for secrets
        assert detect(events) == expected


def test_false_times_do_not_hide_an_attack():
    # A tool that only looks forward would forget all real failures at every false line.
    events = []
    for i in range(5):
        events += [failed(i), failed(500_000 + 100 * i), failed(-500_000 - 100 * i)]
    [alert] = detect(events)
    assert (alert.rules, alert.failures) == (BRUTE_FORCE, 5)


def test_in_the_same_second_the_order_of_the_log_counts():
    # Classic lines have no parts of a second.
    five = [failed(0)] * 5
    assert rules([*five, accepted(0)]) == [{Rule.BRUTE_FORCE, LOGIN}]
    assert rules([accepted(0), *five]) == [BRUTE_FORCE]


def test_the_oldest_alert_comes_first():
    # The first failure is not a part of an attack yet.
    events = [failed(0)] + [failed(60 + i) for i in range(5)]
    events += [failed(30 + i, source=OTHER) for i in range(5)]
    assert [str(alert.source) for alert in detect(events)] == [OTHER, ATTACKER]


# Limits and hostile amounts


def test_limits_can_be_changed():
    assert rules([failed(0), failed(1)], Limits(failures=2)) == [BRUTE_FORCE]
    assert rules(spray(2), Limits(accounts=2)) == [SPRAYING]
    assert rules(FIVE, Limits(window=timedelta(minutes=3))) == []


def test_nothing_to_look_at():
    assert detect([]) == []


@pytest.mark.parametrize("names", [1, 4, 50_000])
def test_a_flood_does_not_make_the_detection_slow(names):
    # All in one window. If each event looked at all others, this would take many minutes.
    events = [failed(i / 100_000, user=f"user{i % names}") for i in range(100_000)]
    events += [accepted(1, user=f"user{i % names}") for i in range(1000)]
    begin = time.perf_counter()
    found = detect(events)
    assert time.perf_counter() - begin < 5
    assert (len(found), found[0].failures) == (1, 100_000)
