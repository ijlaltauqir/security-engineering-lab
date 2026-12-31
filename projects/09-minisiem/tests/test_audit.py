import os
import pwd
import sqlite3
from datetime import timedelta

import pytest
from samples import NOON, NOON_TEXT

from minisiem import audit
from minisiem.audit import Actor, Entry
from minisiem.storage import open_database, writing

ME = Actor("ijlal", "192.0.2.1")


@pytest.fixture
def db(tmp_path):
    db = open_database(tmp_path / "siem.sqlite3", create=True)
    yield db
    db.close()


def test_the_newest_entry_is_first(db):
    assert audit.read(db, before=100, limit=10) == []
    for number in range(5):
        audit.write(db, ME, "search", f"number {number}", NOON)
    assert audit.read(db, before=100, limit=1) == [
        Entry(5, NOON_TEXT, "ijlal", "192.0.2.1", "search", "number 4")
    ]
    assert [entry.id for entry in audit.read(db, before=4, limit=2)] == [3, 2]
    assert audit.read(db, before=1, limit=2) == []


def test_nobody_can_change_an_entry(db):
    audit.write(db, ME, "login", "", NOON)
    with pytest.raises(sqlite3.IntegrityError, match="never changed"):
        db.execute("UPDATE audit SET who = 'somebody else'")
    assert audit.read(db, 100, 10)[0].who == "ijlal"


def test_an_entry_goes_away_with_its_change(db):
    with pytest.raises(ZeroDivisionError), writing(db, max_bytes=None):
        audit.write(db, ME, "alert changed", "", NOON)
        raise ZeroDivisionError
    assert audit.read(db, 100, 10) == []


def test_prune(db):
    for day in range(3):
        audit.write(db, ME, "login", f"day {day}", NOON + timedelta(days=day))
    assert audit.prune(db, NOON) == 0
    assert audit.prune(db, NOON + timedelta(days=2)) == 2
    assert [entry.detail for entry in audit.read(db, 100, 10)] == ["day 2"]
    # The numbers go on, so everybody can see that something was deleted.
    audit.prune(db, NOON + timedelta(days=9))
    audit.write(db, ME, "login", "", NOON)
    assert [entry.id for entry in audit.read(db, 100, 10)] == [4]


def test_who_uses_the_terminal(monkeypatch):
    name = pwd.getpwuid(os.getuid()).pw_name
    for variable in ("LOGNAME", "USER", "LNAME", "USERNAME"):
        monkeypatch.setenv(variable, "somebody-else")
    assert audit.terminal() == Actor(f"terminal:{name}", "")
    monkeypatch.setattr(os, "getuid", lambda: 4_000_000)
    assert audit.terminal() == Actor("terminal:4000000", "")
