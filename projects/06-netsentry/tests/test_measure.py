"""Is the measurement of the false alerts right, and is the README still true?"""

import re
from collections import Counter
from pathlib import Path
from random import Random

import captures
import measure
import office
import pytest

README = Path(__file__).parents[1] / "README.md"
ATTACK = {
    "port_scan": 3,
    "arp_spoofing": 1,
    "dns_tunnel": 1,
    "beacon": 1,
    "cleartext_password": 3,
}


@pytest.fixture(scope="module")
def one_day():
    # The first day of the 100 days in the README. All of them would take minutes.
    return measure.measure_day(1)


def test_a_day_without_an_attack_has_no_alert_and_a_day_with_one_has_all(one_day):
    people, _, _ = one_day
    assert people == {"only people": {}, "people, and the attack": ATTACK}


def test_the_day_is_not_too_easy(one_day):
    # If smaller limits gave no false alert either, "no alert" would prove nothing.
    _, _, smaller_limits = one_day
    assert smaller_limits["port scans, 5 ports or hosts"]["alerts"] > 5
    assert smaller_limits["beacons, 10 of 20 pauses"]["alerts"] > 5


def test_the_tables_in_the_readme_fit_to_this_day(one_day):
    text = README.read_text().split("$ python tests/measure.py 100\n")[1].split("```")[0]
    shares = {
        name.strip(): int(days)
        for name, days in re.findall(r"^(.{31})(\d+) of 100 ", text, re.MULTILINE)
    }
    today = {name: alerts for part in one_day for name, alerts in part.items()}
    assert list(shares) == list(today)
    for name, days in shares.items():
        # What never or always happened in 100 days must also be true for the first one.
        if days in (0, 100):
            assert bool(today[name]) == (days == 100), name


def test_a_table_of_a_small_example():
    days = [{"a": Counter(beacon=2), "b": Counter()}, {"a": Counter(), "b": Counter()}]
    assert measure.as_table("title", days).splitlines() == [
        "title                          days with an alert  alerts for each day",
        "a                              1 of 2              beacons 1",
        "b                              0 of 2              none",
    ]


def test_a_capture_that_cannot_be_read_is_not_measured():
    bad = captures.ethernet(captures.ipv4(captures.CLIENT, captures.SERVER, 6, b""))
    with pytest.raises(AssertionError):
        measure.alerts_in([*captures.demo(), (1, bad)])


def test_the_same_seed_gives_the_same_day():
    first, second, other = (
        office.monitoring(Random(seed))  # noqa: S311  not for a secret
        for seed in (1, 1, 2)
    )
    assert first == second != other
