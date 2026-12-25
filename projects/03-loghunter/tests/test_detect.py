"""An event is built in one line here, so each test shows only what matters for it."""

import random
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest

from loghunter.detect import Limits, Rule, detect
from loghunter.sshd import Event, Kind

START = datetime(2026, 1, 2, 10, 0, 0, tzinfo=UTC)
ATTACKER = "203.0.113.7"
OTHER = "198.51.100.20"


def event(kind, minute, user="root", source=ATTACKER, method="password", host="web1", count=1):
    return Event(
        line=1,
        time=START + timedelta(minutes=minute),
        host=host,
        pid=77,
        kind=kind,
        user=user,
        valid_user=True,
        address=ip_address(source),
        port=4242,
        method=method,
        count=count,
    )


def failed(minute, user="root", source=ATTACKER, **more):
    return event(Kind.FAILED, minute, user, source, **more)


def accepted(minute, user="root", source=ATTACKER, **more):
    return event(Kind.ACCEPTED, minute, user, source, **more)


def rules(events, limits=None):
    return [alert.rule for alert in detect(events, limits)]


# Brute force


@pytest.mark.parametrize(("attempts", "expected"), [(4, []), (5, [Rule.BRUTE_FORCE])])
def test_brute_force_starts_at_the_limit(attempts, expected):
    assert rules([failed(i) for i in range(attempts)]) == expected


@pytest.mark.parametrize(("last", "expected"), [(10, [Rule.BRUTE_FORCE]), (10.01, [])])
def test_only_failures_inside_the_window_count(last, expected):
    assert rules([failed(minute) for minute in (0, 1, 2, 3, last)]) == expected


def test_the_window_slides_and_does_not_start_at_fixed_times():
    # With fixed blocks of ten minutes this would be 3 and 3.
    assert rules([failed(minute) for minute in (7, 8, 9, 11, 12, 13)]) == [Rule.BRUTE_FORCE]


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


def test_after_a_quiet_time_it_is_a_new_attack():
    first = [failed(i) for i in range(6)]
    second = [failed(60 + i) for i in range(7)]
    assert [alert.failures for alert in detect(first + second)] == [6, 7]


def test_a_folded_line_counts_for_all_its_attempts():
    [alert] = detect([failed(0), failed(1, count=4)])
    assert (alert.rule, alert.failures) == (Rule.BRUTE_FORCE, 5)


def test_folded_lines_also_leave_the_window_completely():
    assert rules([failed(0, count=4), failed(11), failed(12), failed(13), failed(14)]) == []
    old = [failed(0, user=f"user{i}", count=3) for i in range(4)]
    assert rules([*old, failed(11, user="user4")]) == []


# Password spraying


def spray(accounts, start=0, step=1):
    return [failed(start + i * step, user=f"user{i}") for i in range(accounts)]


@pytest.mark.parametrize(("accounts", "expected"), [(4, []), (5, [Rule.PASSWORD_SPRAYING])])
def test_spraying_starts_at_the_limit(accounts, expected):
    assert rules(spray(accounts)) == expected


def test_the_same_account_again_is_not_spraying():
    assert rules([*spray(4), failed(4, user="user0"), failed(5, user="user1")]) == []


def test_accounts_that_left_the_window_do_not_count():
    assert rules(spray(20, step=3)) == []


def test_an_account_stays_while_one_of_its_failures_is_in_the_window():
    events = [failed(0, "a"), failed(5, "a"), failed(6, "b"), failed(7, "c"), failed(8, "d")]
    [alert] = detect([*events, failed(11, "e")])
    assert alert.rule is Rule.PASSWORD_SPRAYING
    assert set(alert.users) == {"a", "b", "c", "d", "e"}


def test_many_guesses_for_many_accounts_are_both():
    events = [failed(i, user=f"user{n}") for i in range(5) for n in range(5)]
    assert sorted(rules(events)) == [Rule.BRUTE_FORCE] * 5 + [Rule.PASSWORD_SPRAYING]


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
    alert = detect([*FIVE, login])[-1]
    assert alert.rule is Rule.LOGIN_AFTER_FAILURES
    assert (alert.first, alert.last, alert.failures) == (FIVE[0], login, 5)
    assert list(alert.users) == [login.user]


@pytest.mark.parametrize(
    "events",
    [
        [*FIVE[:4], accepted(4)],  # somebody who mistyped
        [accepted(-1), *FIVE],  # the login was first
        [*FIVE, accepted(10.5)],  # only four are still in the window
        [*FIVE, accepted(5, source=OTHER)],
        [*FIVE, accepted(5, method="publickey")],  # nobody can guess a key
    ],
)
def test_other_logins_are_not_an_alert(events):
    assert Rule.LOGIN_AFTER_FAILURES not in rules(events)


def test_a_login_with_an_own_account_does_not_reset_the_count():
    # Four guesses, a normal login, four guesses, and so on. A login must not wipe this out.
    events = []
    for i in range(10):
        events += [failed(i, count=4), accepted(i + 0.5, user="attacker")]
    found = detect(events)
    assert found[0].rule is Rule.BRUTE_FORCE
    assert found[0].failures == 40


def test_every_account_that_was_opened_is_an_alert():
    found = detect([*FIVE, accepted(5, "alice"), accepted(6, "bob")])
    assert [list(alert.users) for alert in found[1:]] == [["alice"], ["bob"]]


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
    assert rules([failed(i, method=method) for i in range(5)]) == [Rule.BRUTE_FORCE]


# Who is one source


def test_two_addresses_are_not_counted_together():
    # A known gap, see Limits in the README. An attacker with many computers is not seen.
    assert rules([failed(i, source=f"203.0.113.{i}") for i in range(100)]) == []


def test_a_new_ipv6_address_for_every_guess_does_not_help():
    [alert] = detect([failed(i, source=f"2001:db8:bad:1::{i + 1:x}") for i in range(5)])
    assert (alert.rule, str(alert.source)) == (Rule.BRUTE_FORCE, "2001:db8:bad:1::/64")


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
    events = [failed(i) for i in range(5)] + spray(6, start=60) + [accepted(5)]
    expected = detect(events)
    assert len(expected) == 3
    for seed in range(20):
        random.Random(seed).shuffle(events)  # noqa: S311  not for secrets
        assert detect(events) == expected


def test_false_times_do_not_hide_an_attack():
    # A tool that only looks forward would forget all real failures at every false line.
    events = []
    for i in range(5):
        events += [failed(i), failed(500_000 + 100 * i), failed(-500_000 - 100 * i)]
    [alert] = detect(events)
    assert (alert.rule, alert.failures) == (Rule.BRUTE_FORCE, 5)


def test_in_the_same_second_the_order_of_the_log_counts():
    # Classic lines have no parts of a second.
    five = [failed(0)] * 5
    assert Rule.LOGIN_AFTER_FAILURES in rules([*five, accepted(0)])
    assert Rule.LOGIN_AFTER_FAILURES not in rules([accepted(0), *five])


def test_the_oldest_alert_comes_first():
    # The first failure is not a part of an attack yet.
    events = [failed(0)] + [failed(60 + i) for i in range(5)]
    events += [failed(30 + i, source=OTHER) for i in range(5)]
    assert [str(alert.source) for alert in detect(events)] == [OTHER, ATTACKER]


# Limits and hostile amounts


def test_limits_can_be_changed():
    assert rules([failed(0), failed(1)], Limits(failures=2)) == [Rule.BRUTE_FORCE]
    assert rules(spray(2), Limits(accounts=2)) == [Rule.PASSWORD_SPRAYING]
    assert rules(FIVE, Limits(window=timedelta(minutes=3))) == []


def test_nothing_to_look_at():
    assert detect([]) == []


@pytest.mark.parametrize(("names", "failures"), [(1, 100_000), (4, 25_000), (50_000, 100_000)])
def test_a_flood_does_not_make_the_detection_slow(names, failures):
    # All in one window. If each event looked at all others, this would take many minutes.
    events = [failed(i / 100_000, user=f"user{i % names}") for i in range(100_000)]
    events += [accepted(1, user=f"user{i % names}") for i in range(1000)]
    begin = time.perf_counter()
    found = detect(events)
    assert time.perf_counter() - begin < 5
    assert found[0].failures == failures
