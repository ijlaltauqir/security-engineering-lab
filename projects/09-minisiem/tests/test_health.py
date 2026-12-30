from datetime import timedelta

import pytest
from samples import NOON, NOON_TEXT

from minisiem.follow import Place
from minisiem.health import (
    TABLE,
    Health,
    forget_old_trouble,
    forget_others,
    judge,
    load_health,
    save_rows,
    to_rows,
)
from minisiem.schema import format_time
from minisiem.storage import open_database


def ago(**time):
    return format_time(NOON - timedelta(**time))


def health(**values):
    normal = {"since": ago(days=5), "checked": NOON_TEXT, "last_event": ago(minutes=1)}
    return Health(**{"reads": "udp 127.0.0.1:1", "silent_minutes": 10, **normal, **values})


@pytest.mark.parametrize(
    ("values", "state", "why"),
    [
        ({}, "ok", ""),
        ({"checked": ago(seconds=59)}, "ok", ""),
        ({"checked": ago(seconds=61)}, "stopped", "nobody collects since 2026-12-30T11:58:59Z"),
        # A clock that is wrong must not look like a good sign.
        ({"checked": ago(days=-1)}, "stopped", "nobody collects"),
        ({"problem": "cannot read"}, "failing", "cannot read"),
        ({"last_event": ago(minutes=10)}, "ok", ""),
        ({"last_event": ago(minutes=11)}, "silent", "no event for 11 minutes"),
        # Never an event. Then it counts from the beginning.
        ({"last_event": "", "since": ago(minutes=9)}, "ok", ""),
        ({"last_event": "", "since": ago(minutes=2000)}, "silent", "no event for 2,000 minutes"),
        ({"trouble": "lost", "trouble_at": ago(minutes=5)}, "trouble", "lost"),
        # Of several things, the worst one.
        ({"trouble": "x", "last_event": ago(minutes=11)}, "silent", "no event"),
        ({"problem": "x", "last_event": ago(minutes=11)}, "failing", "x"),
        ({"problem": "x", "checked": ago(minutes=5)}, "stopped", "nobody"),
    ],
)
def test_the_verdict(values, state, why):
    verdict = judge(health(**values), NOON)
    assert verdict.state == state
    assert verdict.why.startswith(why) and bool(verdict.why) == bool(why)


def test_trouble_is_forgotten_after_an_hour():
    # It can have a name or an address in it, and these may not be kept for ever.
    one = health(trouble="the sender 192.0.2.1", trouble_at=ago(minutes=60))
    forget_old_trouble(one, NOON)
    assert one.trouble
    forget_old_trouble(one, NOON + timedelta(seconds=1))
    assert (one.trouble, one.trouble_at) == ("", "")


def test_save_and_load(tmp_path):
    db = open_database(tmp_path / "x.sqlite3", create=True)
    assert load_health(db) == {}  # there is no table yet
    db.execute(TABLE)
    all_health = {"b": health(), "a": health(place=Place(5, "ab"), stored=3)}
    save_rows(db, to_rows(all_health))
    save_rows(db, to_rows({"b": health(stored=9)}))
    loaded = load_health(db)
    assert list(loaded) == ["a", "b"]
    assert loaded == {"a": all_health["a"], "b": health(stored=9)}
    assert forget_others(db, ["b", "c"]) == ["a"]
    assert list(load_health(db)) == ["b"]
    db.close()
