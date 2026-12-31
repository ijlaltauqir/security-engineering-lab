import json
import random
import sqlite3
import threading
from datetime import timedelta

import pytest
from samples import NOON, raw

from minisiem import alerts, audit
from minisiem.alerts import (
    AlertError,
    count_events,
    events_of,
    find_alert,
    last_update,
    list_alerts,
    newest_events_of,
    prune_alerts,
    read_history,
    rules_with_matches,
    to_number,
    to_time,
    update,
)
from minisiem.audit import Actor
from minisiem.rules import load_rules
from minisiem.schema import format_time, parse_event
from minisiem.storage import add, open_database, prune

LATER = NOON + timedelta(days=100)  # so that no time in a test is in the future
DAY = timedelta(days=1)
MINUTE = timedelta(minutes=1)
IDS = {
    name: f"00000000-0000-4000-8000-00000000000{number}"
    for number, name in enumerate(("failed", "worked", "many", "users", "after", "spare"))
}


def rule(name, outcome="failure", level="low"):
    selection = {"event.outcome": outcome}
    return {
        "title": f"Rule {name}",
        "name": name,
        "id": IDS[name],
        "level": level,
        "logsource": {"category": "authentication"},
        "detection": {"selection": selection, "condition": "selection"},
    }


def correlation(name="many", level="medium", **parts):
    raw = {
        "type": "event_count",
        "rules": "failed",
        "group-by": ["source.ip"],
        "timespan": "10m",
        "condition": {"gte": "5"},
        **parts,
    }
    raw = {key: value for key, value in raw.items() if value is not None}
    return {
        "title": f"Rule {name}",
        "name": name,
        "id": IDS[name],
        "level": level,
        "correlation": raw,
    }


@pytest.fixture
def load(tmp_path):
    """A function that writes rules into a folder and reads them, as the program does."""

    def write(*rules, problems=0):
        folder = tmp_path / "rules"
        folder.mkdir(exist_ok=True)
        for old in folder.iterdir():
            old.unlink()
        for number, each in enumerate(rules):
            (folder / f"{number}.yml").write_text(json.dumps(each))
        loaded = load_rules([folder])
        assert len(loaded.problems) == problems, loaded.problems
        return loaded

    return write


@pytest.fixture
def path(tmp_path):
    return tmp_path / "test.sqlite3"


@pytest.fixture
def db(path):
    db = open_database(path, create=True)
    yield db
    db.close()


def login(minute=0, outcome="failure", ip="198.51.100.7", user="root", **fields):
    names = {"source_ip": ip, "user_name": user, "event_outcome": outcome, **fields}
    names = {name: value for name, value in names.items() if value is not None}
    return parse_event(raw(minute, event_category="authentication", **names), LATER)


def store(db, *events):
    add(db, events, max_bytes=None)


def change_state(db, number, state, why, now, seen=None):
    return alerts.change_state(db, number, state, why, now, Actor("tester", "192.0.2.1"), seen)


def found(db, states=alerts.STATES):
    """What the list shows, in a short form."""
    listed = list_alerts(db, states, limit=1000)
    return [(alert.id, alert.title.removeprefix("Rule "), alert.events) for alert in listed]


# --- from events to alerts


def test_one_attack_is_one_alert(db, load):
    store(db, *(login(each / 100) for each in range(500)))
    changes = update(db, load(rule("failed"), correlation()), LATER)
    assert (changes.events, list(changes.alerts), list(changes.opened)) == (500, [1], [1])
    alert = find_alert(db, 1)
    assert alert == alerts.Alert(
        id=1,
        rule=IDS["many"],
        title="Rule many",
        level="medium",
        techniques=[],
        subject={"source.ip": "198.51.100.7"},
        state="open",
        changed=format_time(LATER),
        events=500,
        first_seen=format_time(NOON),
        last_seen=format_time(NOON + 4.99 * MINUTE),
    )
    assert [number for number, _ in events_of(db, 1)] == list(range(1, 501))
    assert read_history(db, 1) == [(format_time(LATER), "open", "new", "")]


def test_too_few_events_are_no_alert(db, load):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(4)))
    assert update(db, loaded, LATER).alerts == {}
    # The fifth one comes in another run. The first four are not forgotten.
    store(db, login(5))
    assert list(update(db, loaded, LATER).opened) == [1]
    assert find_alert(db, 1).events == 5


def test_nothing_new(db, load):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(5)))
    update(db, loaded, LATER)
    again = update(db, loaded, LATER)
    assert (again.events, again.alerts, again.opened) == (0, {}, {})
    assert found(db) == [(1, "many", 5)]


def test_one_event_can_be_enough(db, load):
    # With this, a rule can choose what belongs to one alert.
    loaded = load(rule("failed"), correlation(condition={"gte": "1"}))
    store(db, login(user="a"))
    update(db, loaded, LATER)
    assert found(db) == [(1, "many", 1)]
    store(db, login(user="b"))
    update(db, loaded, LATER)
    assert found(db) == [(1, "many", 2)]


def test_old_windows_are_not_read_again(db, load, monkeypatch):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(5)))
    update(db, loaded, LATER)
    real, spans = alerts._read_groups, []

    def count(db, correlation, begin, end):
        spans.append((to_time(begin), to_time(end)))
        return real(db, correlation, begin, end)

    monkeypatch.setattr(alerts, "_read_groups", count)
    store(db, login(5, "success"))  # nothing for this rule
    update(db, loaded, LATER)
    assert spans == []
    store(db, login(6))
    update(db, loaded, LATER)
    assert spans == [(format_time(NOON - 4 * MINUTE), format_time(NOON + 16 * MINUTE))]


def test_the_attack_goes_on(db, load):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(5)))
    update(db, loaded, LATER)
    store(db, login(6), login(7))
    changes = update(db, loaded, LATER)
    # It is the same alert, and nobody has to look at it again.
    assert (list(changes.alerts), list(changes.opened)) == ([1], [])
    assert find_alert(db, 1).events == 7
    assert find_alert(db, 1).last_seen == format_time(NOON + 7 * MINUTE)


def test_two_attackers_are_two_alerts(db, load):
    addresses = ("192.0.2.1", "192.0.2.2")
    store(db, *(login(each, ip=ip) for each in range(5) for ip in addresses))
    store(db, *(login(each, ip="192.0.2.3") for each in range(4)))
    update(db, load(rule("failed"), correlation()), LATER)
    subjects = [alert.subject["source.ip"] for alert in list_alerts(db, ["open"], 10)]
    assert sorted(subjects) == list(addresses)


def test_a_sender_that_forgets_the_address(db, load):
    # If these events were ignored, nobody would notice.
    store(db, *(login(each, ip=None) for each in range(5)))
    update(db, load(rule("failed"), correlation()), LATER)
    assert find_alert(db, 1).subject == {"source.ip": None}


def test_without_a_group(db, load):
    store(db, *(login(each, ip=f"192.0.2.{each}") for each in range(5)))
    update(db, load(rule("failed"), correlation(**{"group-by": None})), LATER)
    assert (found(db), find_alert(db, 1).subject) == ([(1, "many", 5)], {})


def test_two_fields_in_a_group(db, load):
    both = correlation(**{"group-by": ["source.ip", "user.name"]})
    store(db, *(login(each, user=user) for each in range(4) for user in ("root", "admin")))
    store(db, login(5, user="admin"))
    update(db, load(rule("failed"), both), LATER)
    assert find_alert(db, 1).subject == {"source.ip": "198.51.100.7", "user.name": "admin"}
    assert found(db) == [(1, "many", 5)]


def test_an_alert_of_a_normal_rule(db, load):
    host = {"host_name": "web01"}
    store(db, login(0, **host), login(1, **host), login(2, user="admin", **host), login(3, ip=None))
    update(db, load(rule("failed")), LATER)
    assert [(alert.subject, alert.events) for alert in list_alerts(db, ["open"], 10)] == [
        ({"user.name": "root"}, 1),
        ({"host.name": "web01", "user.name": "admin", "source.ip": "198.51.100.7"}, 1),
        ({"host.name": "web01", "user.name": "root", "source.ip": "198.51.100.7"}, 2),
    ]


def test_which_rules_give_alerts(load):
    failed, worked = rule("failed"), rule("worked", "success", level="informational")
    after = {"type": "temporal_ordered", "rules": ["many", "worked"], "condition": None}

    def names(*rules):
        return {name for name, each in IDS.items() if each in load(*rules).with_alerts()}

    assert names(failed, worked) == {"failed"}
    assert names(failed, correlation()) == {"many"}
    assert names(failed, correlation(generate="true")) == {"failed", "many"}
    assert names(failed, worked, correlation(), correlation("after", **after)) == {"after"}
    after["generate"] = "true"
    assert names(failed, worked, correlation(), correlation("after", **after)) == {"many", "after"}
    assert names(failed, correlation(level="informational")) == set()
    # One of two correlations is enough to make it silent. pySigma does the same.
    two = correlation(generate="true"), correlation("users")
    assert names(failed, *two) == {"many", "users"}


def test_a_correlation_of_a_correlation(db, load):
    after = {
        "type": "temporal_ordered",
        "rules": ["many", "worked"],
        "timespan": "1h",
        "condition": None,
        "generate": "true",
    }
    loaded = load(
        # The file names are the other way round, so that the order must be found.
        correlation("after", level="high", **after),
        correlation(),
        rule("worked", "success", level="informational"),
        rule("failed"),
    )
    store(db, login(0, "success"), *(login(each) for each in range(1, 7)))
    update(db, loaded, LATER)
    assert found(db) == [(1, "many", 6)]
    store(db, login(8, "success", user="deploy"), login(8, "success", ip="192.0.2.20"))
    update(db, loaded, LATER)
    # The fifth and the sixth attempt completed "many", and then there was the login of "deploy".
    # The first login is there too, because it was in the same hour.
    assert found(db) == [(2, "after", 4), (1, "many", 6)]
    assert [number for number, _ in events_of(db, 2)] == [1, 6, 7, 8]


def test_in_the_same_second_the_order_of_the_rules_counts(db, load):
    ordered = {"type": "temporal_ordered", "rules": ["failed", "worked"], "condition": None}
    loaded = load(rule("failed"), rule("worked", "success"), correlation("after", **ordered))
    # A syslog line has only seconds, and these two came from two computers.
    store(db, login(0, "success"), login(0))
    update(db, loaded, LATER)
    assert found(db) == [(1, "after", 2)]


def test_count_the_users(db, load):
    users = correlation("users", type="value_count", condition={"gte": "3", "field": "user.name"})
    loaded = load(rule("failed"), users)
    store(db, *(login(each, user=user) for each, user in enumerate(("a", "b", "a", None, "b"))))
    assert update(db, loaded, LATER).alerts == {}
    store(db, login(6, user="c"))
    update(db, loaded, LATER)
    assert [number for number, _ in events_of(db, 1)] == [1, 2, 3, 5, 6]


# --- the order of the events


def test_events_that_arrive_late(db, load):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in (0, 2, 6, 8)))
    assert update(db, loaded, LATER).alerts == {}
    # The computer was offline. This one completes a window that ends with an old event.
    store(db, login(4))
    update(db, loaded, LATER)
    assert found(db) == [(1, "many", 5)]
    assert find_alert(db, 1).last_seen == format_time(NOON + 8 * MINUTE)
    # People read them in the order in which they happened.
    assert [number for number, _ in events_of(db, 1)] == [1, 2, 5, 3, 4]


@pytest.mark.parametrize("minutes", [(0, 1, 2, 3, 10), (2, 4, 6, 10, 0)])
def test_the_last_event_is_at_the_other_end_of_the_window(db, load, minutes):
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in minutes[:4]))
    assert update(db, loaded, LATER).alerts == {}
    store(db, login(minutes[4]))
    update(db, loaded, LATER)
    alert = find_alert(db, 1)
    assert alert.events == 5
    # An older event does not change when it was seen last.
    store(db, login(-1))
    update(db, loaded, LATER)
    assert find_alert(db, 1).last_seen == format_time(NOON + 10 * MINUTE)


def test_a_late_event_does_not_bring_back_a_closed_alert(db, load):
    users = correlation("users", type="value_count", condition={"gte": "3", "field": "user.name"})
    loaded = load(rule("failed"), users)
    store(db, *(login(each, user=user) for each, user in enumerate("abc")))
    update(db, loaded, LATER)
    change_state(db, 1, "closed", "a test", LATER)
    # minisiem looks at the old window again, but there is nothing new in it.
    store(db, login(-5, user="a"))
    assert update(db, loaded, LATER).alerts == {}


@pytest.mark.parametrize("seed", range(12))
def test_the_order_and_the_runs_make_no_difference(tmp_path, load, monkeypatch, seed):
    choose = random.Random(seed)  # noqa: S311
    loaded = load(
        rule("failed"),
        rule("worked", "success"),
        correlation(condition={"gte": "3"}, timespan="2m"),
        correlation("users", type="value_count", condition={"gte": "3", "field": "user.name"}),
        correlation("after", type="temporal_ordered", rules=["many", "worked"], condition=None),
    )
    events = [
        login(
            choose.randrange(30),
            choose.choice(("failure", "failure", "success")),
            choose.choice(("192.0.2.1", "192.0.2.2", None)),
            choose.choice(("root", "admin", "bob", "eve")),
            message=str(number),  # so that we know it again
        )
        for number in range(60)
    ]

    def matches(events, sizes):
        with sqlite_file(tmp_path / "x.sqlite3") as db:
            while events:
                size = sizes()
                store(db, *events[:size])
                events = events[size:]
                update(db, loaded, LATER)
            return {
                (rule, json.loads(fields)["message"])
                for rule, fields in db.execute(
                    "SELECT rule, fields FROM matches JOIN events ON events.id = event"
                )
            }

    # The number of an event decides if two have the same time. So here, no two of them have it.
    for number, event in enumerate(events):
        event["@timestamp"] = to_time(to_number(event["@timestamp"]) + number * 1_000)
    expected = matches(events, lambda: 1000)
    assert len({rule for rule, _ in expected}) == 5
    choose.shuffle(events)
    monkeypatch.setattr(alerts, "CHECK_AT_ONCE", 7)
    assert matches(events, lambda: choose.randint(1, 20)) == expected


class sqlite_file:
    """A new database that is deleted at the end."""

    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self.db = open_database(self.path, create=True)
        return self.db

    def __exit__(self, *_):
        self.db.close()
        self.path.unlink()


def test_one_old_event_does_not_mean_to_look_at_everything():
    spans = alerts._spans([-1_000, 100, 115, 120, 141, 200], timespan=10)
    assert spans == [(-1_010, -990), (90, 130), (131, 151), (190, 210)]
    assert alerts._spans([100, 120], timespan=10) == [(90, 130)]
    assert alerts._spans([], timespan=10) == []


# --- an attacker


@pytest.mark.parametrize("time", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999Z"])
def test_a_time_at_the_end_of_the_calendar(db, load, time):
    # "Ten minutes before the year 1" is an error in Python. One such event would stop all rules.
    event = {
        "@timestamp": time,
        "event.category": "authentication",
        "event.outcome": "failure",
        "source.ip": "198.51.100.7",
    }
    store(db, *(parse_event(event, LATER) for _ in range(5)), *(login(each) for each in range(5)))
    update(db, load(rule("failed"), correlation(timespan="30d")), LATER)
    assert found(db) == [(1, "many", 10)]


def test_numbers_and_times():
    for time in ("0001-01-01T00:00:00.000001Z", "1969-12-31T23:59:59.999999Z", format_time(NOON)):
        assert to_time(to_number(time)) == time
    assert to_number("1970-01-01T00:00:01.000002Z") == 1_000_002


def test_a_user_name_cannot_look_like_another_subject(db, load):
    evil = 'root", "source.ip": "192.0.2.1'
    store(db, login(user=evil), login(user="root"))
    update(db, load(rule("failed")), LATER)
    assert find_alert(db, 1).subject["user.name"] == evil
    assert find_alert(db, 2).subject["user.name"] == "root"


def test_a_full_database_still_gives_alerts(db, load):
    # Or a flood of events would also switch off the alerts about it.
    size = 400_000
    with pytest.raises(sqlite3.OperationalError, match="full"):
        add(db, (login(each / 1000, message="x" * 500) for each in range(1000)), size)
    add(db, (login(each / 100, message="x" * 500) for each in range(200)), size)
    update(db, load(rule("failed"), correlation()), LATER)
    assert found(db) == [(1, "many", 200)]


# --- rules that change


def test_a_broken_rule_gets_its_events_after_the_repair(db, load):
    good, broken = correlation(), correlation(timespan="10")
    update(db, load(rule("failed"), good), LATER)
    store(db, *(login(each) for each in range(5)))
    update(db, load(rule("failed"), broken, problems=1), LATER)
    # Without the correlation, the rule gives its own alert. This is better than nothing.
    assert found(db) == [(1, "failed", 5)]
    update(db, load(rule("failed"), good), LATER)
    assert found(db) == [(2, "many", 5), (1, "failed", 5)]


def test_a_new_rule_sees_the_old_events(db, load):
    store(db, login(0), login(1, "success"))
    assert update(db, load(rule("failed")), LATER).events == 2
    changes = update(db, load(rule("failed"), rule("worked", "success")), LATER)
    # It has to read them again for the new rule. The old rule does not find them twice.
    assert changes.events == 2
    assert found(db) == [(2, "worked", 1), (1, "failed", 1)]
    # This is also true if somebody has closed the alert of the old rule.
    store(db, login(2, user="bob"))
    update(db, load(rule("failed")), LATER)
    change_state(db, 3, "closed", "a test", LATER)
    update(db, load(rule("failed"), rule("worked", "success"), rule("spare", "unknown")), LATER)
    assert found(db) == [(2, "worked", 1), (1, "failed", 1), (3, "failed", 1)]


def test_the_alert_keeps_its_title(db, load):
    store(db, login())
    update(db, load(rule("failed", level="critical")), LATER)
    changed = {**rule("failed"), "title": "Rule new"}
    store(db, login(1))
    update(db, load(changed), LATER)
    alert = find_alert(db, 1)
    assert (alert.title, alert.level, alert.events) == ("Rule failed", "critical", 2)


def test_only_a_correlation_without_its_rule(db, load):
    loaded = load(correlation(), problems=1)
    store(db, login())
    assert update(db, loaded, LATER).alerts == {}


# --- if something goes wrong


def test_it_stops_in_the_middle(db, load, monkeypatch):
    monkeypatch.setattr(alerts, "CHECK_AT_ONCE", 3)
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(8)))
    real, calls = alerts._Update.check_matches, []

    def stop(self, correlation):
        calls.append(1)
        if len(calls) == 2:
            raise KeyboardInterrupt
        real(self, correlation)

    monkeypatch.setattr(alerts._Update, "check_matches", stop)
    with pytest.raises(KeyboardInterrupt):
        update(db, loaded, LATER)
    # The first part is stored, and nothing of the second one.
    assert last_update(db) == (format_time(LATER), 5)
    monkeypatch.setattr(alerts._Update, "check_matches", real)
    assert update(db, loaded, LATER).events == 5
    assert found(db) == [(1, "many", 8)]


def test_two_updates_at_the_same_time(path, db, load, monkeypatch):
    monkeypatch.setattr(alerts, "CHECK_AT_ONCE", 10)
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each / 100) for each in range(500)))
    checked = []

    def run():
        mine = open_database(path)
        checked.append(update(mine, loaded, LATER).events)
        mine.close()

    threads = [threading.Thread(target=run) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(checked) == 500
    assert found(db) == [(1, "many", 500)]


def test_the_database_refuses_a_second_alert(db, load):
    store(db, login())
    update(db, load(rule("failed")), LATER)
    names = "rule, title, level, techniques, subject, state, changed, first_seen, last_seen"
    copy = f"INSERT INTO alerts ({names}) SELECT {names} FROM alerts"  # noqa: S608
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(copy)
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("UPDATE alerts SET state = 'clsoed'")


# --- states


@pytest.fixture
def attack(db, load):
    """A database with an alert, and a function that sends the next attempt."""
    loaded = load(rule("failed"), correlation())
    store(db, *(login(each) for each in range(5)))
    update(db, loaded, LATER)

    def go_on(minute, now):
        store(db, login(minute))
        return list(update(db, loaded, now).opened)

    return go_on


def test_a_closed_alert_never_hides_an_attack(db, attack):
    alert = change_state(db, 1, "closed", "my own test", LATER + MINUTE)
    assert (alert.state, alert.changed) == ("closed", format_time(LATER + MINUTE))
    assert attack(6, LATER + 2 * MINUTE) == [2]
    # The new alert has all events of its window, or nobody would understand it.
    assert found(db) == [(2, "many", 6), (1, "many", 5)]
    assert find_alert(db, 1).state == "closed"
    assert attack(7, LATER + 3 * MINUTE) == []
    assert found(db) == [(2, "many", 7), (1, "many", 5)]


def test_closing_gives_no_new_alert_without_a_new_event(db, attack, load):
    change_state(db, 1, "closed", "a test", LATER)
    assert update(db, load(rule("failed"), correlation()), LATER).alerts == {}
    # An event that is far away does not bring it back either.
    assert attack(60, LATER) == []


def test_somebody_works_on_it(db, attack):
    change_state(db, 1, "acknowledged", "", LATER)
    assert attack(6, LATER + DAY) == []
    assert (find_alert(db, 1).state, find_alert(db, 1).events) == ("acknowledged", 6)
    # He has not seen what happens a day later.
    assert attack(7, LATER + DAY + MINUTE) == [1]
    assert find_alert(db, 1).state == "open"
    assert [entry[1:] for entry in read_history(db, 1)] == [
        ("open", "new", ""),
        ("acknowledged", "", "tester"),
        ("open", "it goes on after more than a day", ""),
    ]


def test_an_old_open_alert_is_not_opened_again(db, attack):
    assert attack(6, LATER + 30 * DAY) == []
    assert len(read_history(db, 1)) == 1


@pytest.mark.parametrize("why", ["", "  \n"])
def test_closing_needs_a_reason(db, attack, why):
    with pytest.raises(AlertError, match="a closed alert needs a reason"):
        change_state(db, 1, "closed", why, LATER)
    assert (find_alert(db, 1).state, len(read_history(db, 1))) == ("open", 1)


def test_the_same_state_again(db, attack):
    with pytest.raises(AlertError, match="alert 1 is already open"):
        change_state(db, 1, "open", "", LATER)
    change_state(db, 1, "acknowledged", "", LATER)
    with pytest.raises(AlertError, match="alert 1 is already acknowledged"):
        # Or somebody could move the time of a day without looking at it.
        change_state(db, 1, "acknowledged", "", LATER + DAY)
    assert find_alert(db, 1).changed == format_time(LATER)


def test_closed_by_mistake(db, attack):
    change_state(db, 1, "closed", "wrong number", LATER)
    assert change_state(db, 1, "open", "", LATER).state == "open"
    change_state(db, 1, "closed", "wrong number", LATER)
    assert attack(6, LATER) == [2]
    with pytest.raises(AlertError, match="there is a newer alert about the same as alert 1"):
        change_state(db, 1, "open", "", LATER)
    assert find_alert(db, 1).state == "closed"
    assert read_history(db, 1)[-1][1] == "closed"


def test_an_alert_that_does_not_exist(db, attack):
    for number in (0, 2):
        with pytest.raises(AlertError, match=f"there is no alert {number}"):
            change_state(db, number, "closed", "x", LATER)
        with pytest.raises(AlertError, match=f"there is no alert {number}"):
            find_alert(db, number)


def test_every_change_is_in_the_audit_log(db, attack):
    change_state(db, 1, "acknowledged", "", LATER)
    with pytest.raises(AlertError):
        change_state(db, 1, "acknowledged", "", LATER)
    [entry] = audit.read(db, before=100, limit=10)
    assert (entry.who, entry.sender, entry.action) == ("tester", "192.0.2.1", "alert changed")
    assert (entry.detail, entry.time) == ("1: open to acknowledged", format_time(LATER))


def test_no_change_without_an_entry(db, attack, monkeypatch):
    def broken(*_):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(audit, "write", broken)
    with pytest.raises(sqlite3.OperationalError):
        change_state(db, 1, "closed", "nobody will know", LATER)
    assert (find_alert(db, 1).state, len(read_history(db, 1))) == ("open", 1)


def test_new_events_since_somebody_looked(db, attack):
    # He sees five events and writes his reason. In this moment, the sixth one comes.
    attack(6, LATER)
    with pytest.raises(AlertError, match="alert 1 has new events: 1"):
        change_state(db, 1, "closed", "only five", LATER, seen=5)
    assert find_alert(db, 1).state == "open"
    assert change_state(db, 1, "closed", "all six", LATER, seen=6).state == "closed"


def test_a_database_from_before_there_were_users(db, attack):
    change_state(db, 1, "acknowledged", "", LATER)
    db.execute("ALTER TABLE alert_history DROP COLUMN who")
    alerts.prepare(db)
    assert [entry[1:] for entry in read_history(db, 1)] == [
        ("open", "new", ""),
        ("acknowledged", "", ""),
    ]
    change_state(db, 1, "closed", "done", LATER)
    assert read_history(db, 1)[-1][3] == "tester"


# --- the list


def test_the_most_important_alert_is_first(db, load):
    loaded = load(rule("failed", level="low"), rule("worked", "success", level="critical"))
    # The attacker says that his events are from 1970, and wants to be at the end of the list.
    old = {"@timestamp": "1970-01-01T00:00:00Z", "event.category": "authentication"}
    store(db, login(0), login(1, user="bob"), login(2, "success"), login(3, "success", user="bob"))
    store(db, parse_event({**old, "event.outcome": "failure"}, LATER))
    update(db, loaded, LATER)
    order = [alert.id for alert in list_alerts(db, ["open"], 10)]
    assert order == [4, 3, 5, 2, 1]
    change_state(db, 4, "acknowledged", "", LATER)
    change_state(db, 2, "closed", "x", LATER)
    assert [alert.id for alert in list_alerts(db, alerts.STATES, 10)] == [3, 5, 1, 4, 2]
    assert [alert.id for alert in list_alerts(db, ["acknowledged", "closed"], 10)] == [4, 2]
    assert [alert.id for alert in list_alerts(db, ["open"], 2)] == [3, 5]
    assert alerts.count_alerts(db) == {"open": 3, "acknowledged": 1, "closed": 1}


def test_the_newest_events_of_an_alert(db, attack):
    # After many failed logins, the last event is the one that worked. So it must not be cut off.
    attack(0.5, LATER)  # it arrives last, but it happened before most of the others
    everything = [event for _, event in events_of(db, 1)]
    assert newest_events_of(db, 1, limit=2) == [everything[5], everything[4]]
    assert newest_events_of(db, 1, limit=9) == everything[::-1]
    assert newest_events_of(db, 2, limit=9) == []


def test_when_did_somebody_look(db, load):
    assert last_update(db) is None
    # The dashboard makes the tables when it starts. This is not "somebody has looked".
    alerts.prepare(db)
    assert last_update(db) is None
    store(db, login())
    assert last_update(db) is None
    update(db, load(rule("failed")), LATER)
    assert last_update(db) == (format_time(LATER), 0)
    store(db, login(), login())
    assert last_update(db) == (format_time(LATER), 2)


# --- prune


def test_prune(db, attack):
    change_state(db, 1, "closed", "done", LATER)
    assert prune_alerts(db, LATER) == (0, 0)
    assert prune_alerts(db, LATER + MINUTE) == (1, 0)
    for table in ("alerts", "alert_events", "alert_history"):
        assert db.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)  # noqa: S608


def test_an_open_alert_is_not_deleted(db, attack, load):
    # Or an attacker would only have to wait.
    assert prune_alerts(db, LATER + DAY) == (0, 1)
    prune(db, LATER + DAY)
    alert = find_alert(db, 1)
    assert (alert.events, count_events(db, 1), list(events_of(db, 1))) == (5, 0, [])
    assert rules_with_matches(db) == set()


def test_prune_without_any_alert(db):
    assert prune_alerts(db, LATER) == (0, 0)


def test_an_attack_after_prune(db, load):
    # The numbers of matches go on. If they began at 1 again, the correlation would believe that it
    # had already seen these five.
    loaded = load(rule("failed"), correlation())
    for minute in (0, 60):
        store(db, *(login(minute + each) for each in range(5)))
        assert len(update(db, loaded, LATER).opened) == 1
        change_state(db, minute // 60 + 1, "closed", "done", LATER)
        prune_alerts(db, LATER + DAY)
        prune(db, LATER + DAY)


def test_the_names_are_gone_too(path, db, load):
    evil = "qzsecretname"
    store(db, *(login(each, user=evil, ip="192.0.2.77") for each in range(5)))
    loaded = load(rule("failed", level="high"), correlation(generate="true"))
    update(db, loaded, LATER)

    def places():
        return [
            word
            for word in (evil.encode(), b"192.0.2.77", b"qzreason")
            for file in path.parent.glob("test.sqlite3*")
            if word in file.read_bytes()
        ]

    for number in (1, 2):
        change_state(db, number, "closed", "qzreason", LATER)
    assert places()
    assert prune_alerts(db, LATER + DAY) == (2, 0)
    assert prune(db, LATER + DAY).gone
    assert places() == []
