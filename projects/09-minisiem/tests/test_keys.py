import hashlib
import re
from datetime import timedelta

import pytest
from samples import NOON, NOON_TEXT

from minisiem.keys import NameTaken, count_events, create_key, find_key, list_keys, revoke_key
from minisiem.storage import open_database


@pytest.fixture
def path(tmp_path):
    return tmp_path / "siem.sqlite3"


@pytest.fixture
def db(path):
    db = open_database(path, create=True)
    yield db
    db.close()


def test_a_key_is_found(db):
    key = create_key(db, "web01", NOON)
    other = create_key(db, "web02", NOON)
    assert re.fullmatch(r"minisiem_[0-9a-f]{64}", key)
    assert key != other
    found = find_key(db, key)
    assert (found.name, found.created, found.stored, found.last_event) == (
        "web01",
        NOON_TEXT,
        0,
        "",
    )
    assert find_key(db, other).name == "web02"


def test_the_key_is_nowhere_in_the_files(path, db):
    key = create_key(db, "web01", NOON)
    secret = key.removeprefix("minisiem_").encode()
    files = list(path.parent.iterdir())
    data = b"".join(file.read_bytes() for file in files)
    assert len(files) == 3  # the database, "-wal" and "-shm"
    assert b"web01" in data and hashlib.sha256(key.encode()).hexdigest().encode() in data
    assert secret not in data and bytes.fromhex(secret.decode()) not in data


@pytest.mark.parametrize(
    "change",
    [
        lambda key: key[:-1],
        lambda key: key + "0",
        lambda key: key + "\n",
        lambda key: " " + key,
        lambda key: key.upper(),
        lambda key: key.removeprefix("minisiem_"),
        lambda key: key[:-1] + ("1" if key[-1] == "0" else "0"),
        # Who has stolen the database has the hash. This is not enough.
        lambda key: hashlib.sha256(key.encode()).hexdigest(),
        lambda key: "minisiem_" + hashlib.sha256(key.encode()).hexdigest(),
        lambda key: "",
        lambda key: "%",
        lambda key: "' OR 1=1 --",
        lambda key: key[:-1] + "\u0661",  # for Python, this is a digit too
    ],
)
def test_a_wrong_key_is_not_found(db, change):
    key = create_key(db, "web01", NOON)
    assert find_key(db, change(key)) is None


def test_a_name_is_there_only_once(db):
    key = create_key(db, "web01", NOON)
    with pytest.raises(NameTaken):
        create_key(db, "web01", NOON)
    assert find_key(db, key).name == "web01"


def test_revoke(db):
    key = create_key(db, "web01", NOON)
    other = create_key(db, "web02", NOON)
    before = find_key(db, key)
    assert not revoke_key(db, "web03")
    assert revoke_key(db, "web01")
    assert not revoke_key(db, "web01")
    assert find_key(db, key) is None
    assert find_key(db, other).name == "web02"
    # A new key with the old name. The old one must not come back to life.
    new = create_key(db, "web01", NOON)
    assert find_key(db, key) is None
    assert not count_events(db, before, 5, NOON)
    assert find_key(db, new).stored == 0


def test_count_and_list(db):
    key = create_key(db, "web02", NOON)
    create_key(db, "web01", NOON)
    assert count_events(db, find_key(db, key), 5, NOON)
    assert count_events(db, find_key(db, key), 2, NOON + timedelta(minutes=1))
    assert [(each.name, each.stored, each.last_event) for each in list_keys(db)] == [
        ("web01", 0, ""),
        ("web02", 7, "2026-12-30T12:01:00.000000Z"),
    ]


def test_a_database_without_keys(db):
    # It was made by "add" or "collect", so there is no table.
    assert list_keys(db) == []
    assert not revoke_key(db, "web01")
