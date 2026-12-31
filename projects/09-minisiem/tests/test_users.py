import sqlite3
import statistics
import threading
import time
from datetime import timedelta

import pytest
from argon2.exceptions import InvalidHashError, VerificationError
from browsing import OPERATOR, use_fast_hashes
from samples import NOON

from minisiem import audit, users
from minisiem.storage import open_database
from minisiem.users import (
    IDLE,
    LONGEST_SESSION,
    ROLES,
    UserError,
    change_password,
    create_user,
    find_session,
    list_users,
    log_in,
    log_out,
    remove_user,
    reset_password,
    set_role,
)

ME = "192.0.2.1"
GOOD = "seven green lamps sing"
SECOND = timedelta(seconds=1)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "siem.sqlite3"


@pytest.fixture
def db(path, monkeypatch):
    use_fast_hashes(monkeypatch)
    db = open_database(path, create=True)
    users.prepare(db)
    yield db
    db.close()


@pytest.fixture
def password(db):
    return create_user(db, "ijlal", "analyst", NOON, OPERATOR)


def sessions(db):
    return db.execute("SELECT count(*) FROM sessions").fetchone()[0]


def actions(db):
    return [(entry.who, entry.action, entry.detail) for entry in audit.read(db, 1000, 1000)][::-1]


# --- users


def test_the_real_hash():
    # The other tests use a fast one. RFC 9106, section 4, "SECOND RECOMMENDED option".
    assert users._hash_password("x").startswith("$argon2id$v=19$m=65536,t=3,p=4$")


def test_a_new_user(db, password):
    assert len(password) >= 24
    [user] = list_users(db)
    assert (user.name, user.role, user.last_login) == ("ijlal", "analyst", "")
    assert log_in(db, "ijlal", password, NOON, ME)
    assert list_users(db)[0].last_login == "2026-12-30T12:00:00.000000Z"
    assert create_user(db, "boss", "admin", NOON, OPERATOR) != password


def test_a_name_that_is_taken(db, password):
    with pytest.raises(UserError, match="there is already a user 'ijlal'"):
        create_user(db, "ijlal", "admin", NOON, OPERATOR)
    # Nothing was changed, and above all not his role or his password.
    assert [user.role for user in list_users(db)] == ["analyst"]
    assert log_in(db, "ijlal", password, NOON, ME)


def test_what_a_role_may_do(db):
    allowed = {}
    for role in ROLES:
        create_user(db, role, role, NOON, OPERATOR)
    for user in list_users(db):
        allowed[user.role] = [role for role in ROLES if user.may(role)]
    assert allowed == {
        "viewer": ["viewer"],
        "analyst": ["viewer", "analyst"],
        "admin": ["viewer", "analyst", "admin"],
    }


def test_the_database_refuses_an_unknown_role(db, password):
    with pytest.raises(sqlite3.IntegrityError):
        set_role(db, "ijlal", "root", NOON, OPERATOR)
    assert list_users(db)[0].role == "analyst"


@pytest.mark.parametrize(
    "change",
    [
        lambda db: set_role(db, "nobody", "admin", NOON, OPERATOR),
        lambda db: reset_password(db, "nobody", NOON, OPERATOR),
        lambda db: remove_user(db, "nobody", NOON, OPERATOR),
    ],
)
def test_a_user_that_does_not_exist(db, change):
    with pytest.raises(UserError, match="there is no user 'nobody'"):
        change(db)
    assert actions(db) == []


def test_changes_are_in_the_audit_log(db, password):
    set_role(db, "ijlal", "admin", NOON, OPERATOR)
    reset_password(db, "ijlal", NOON, OPERATOR)
    remove_user(db, "ijlal", NOON, OPERATOR)
    assert actions(db) == [
        ("terminal:root", "user added", "ijlal as analyst"),
        ("terminal:root", "role changed", "ijlal is now admin"),
        ("terminal:root", "password reset", "ijlal"),
        ("terminal:root", "user removed", "ijlal"),
    ]


def test_the_database_has_no_password_and_no_session(path, db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    for file in path.parent.glob("siem*"):
        content = file.read_bytes()
        assert password.encode() not in content
        assert token.encode() not in content


# --- logging in


def test_a_wrong_login(db, password):
    for name, tried in [
        ("ijlal", ""),
        ("ijlal", "x"),
        ("ijlal", password + "x"),
        ("ijlal", password[:-1]),
        ("ijlal", password.swapcase()),
        ("Ijlal", password),
        ("ijlal ", password),
        ("nobody", password),
        ("", ""),
        ("' OR 1=1 --", password),
        ("%", password),
        ("\ufffd", "\ufffd"),
    ]:
        assert log_in(db, name, tried, NOON, ME) is None
    assert sessions(db) == 0
    assert list_users(db)[0].last_login == ""


def test_a_wrong_login_is_in_the_audit_log(db, password):
    log_in(db, "ijlal", "x", NOON, ME)
    # He typed the password into the field for the name. It must not be in the log.
    log_in(db, password, "", NOON, ME)
    assert actions(db)[1:] == [
        # "who" is empty, because nobody has proven who he is.
        ("", "login failed", "as ijlal"),
        ("", "login failed", "with a name that does not exist"),
    ]
    assert audit.read(db, 1000, 1)[0].sender == ME


def test_the_time_does_not_say_if_a_name_exists(db, password, monkeypatch):
    calls = []
    normal = users._is_right
    monkeypatch.setattr(users, "_is_right", lambda *args: calls.append(args) or normal(*args))
    log_in(db, "ijlal", "x", NOON, ME)
    log_in(db, "nobody", "x", NOON, ME)
    assert [tried for _, tried in calls] == ["x", "x"]
    # Both hashes have the same cost, and the second one belongs to no user.
    first, second = (stored for stored, _ in calls)
    assert first != second and first.split("$")[:4] == second.split("$")[:4]


def test_the_real_time_of_both(path, monkeypatch):
    monkeypatch.undo()  # with the slow hash
    users._nobody.cache_clear()
    db = open_database(path, create=True)
    create_user(db, "ijlal", "viewer", NOON, OPERATOR)
    log_in(db, "nobody", "x", NOON, ME)  # the first one also makes the hash of nobody
    times = {"ijlal": [], "nobody": []}
    for _ in range(3):
        for name, needed in times.items():
            begin = time.perf_counter()
            log_in(db, name, "x", NOON, ME)
            needed.append(time.perf_counter() - begin)
    db.close()
    known, unknown = (statistics.median(needed) for needed in times.values())
    assert 0.3 < known / unknown < 3  # without the hash of nobody, it is about 100


def test_a_damaged_hash_is_no_login(db, password):
    for damaged in ("$argon2id$broken", "", "plain text"):
        db.execute("UPDATE users SET password = ?", (damaged,))
        for tried in (password, damaged):
            with pytest.raises((InvalidHashError, VerificationError)):
                log_in(db, "ijlal", tried, NOON, ME)
    assert sessions(db) == 0


def test_the_password_changes_while_somebody_logs_in(db, password, monkeypatch):
    # The operator hears that the password is stolen. In this moment, the thief logs in, and his
    # check with the old password has just passed.
    normal = users._is_right

    def slow(*args):
        result = normal(*args)
        reset_password(db, "ijlal", NOON, OPERATOR)
        return result

    monkeypatch.setattr(users, "_is_right", slow)
    assert log_in(db, "ijlal", password, NOON, ME) is None
    assert sessions(db) == 0


def test_accents_are_the_same_on_every_keyboard(db, password):
    composed, combining = "caf\u00e9 lamps sing seven", "cafe\u0301 lamps sing seven"
    change_password(db, "ijlal", password, composed, NOON, ME)
    assert log_in(db, "ijlal", combining, NOON, ME)
    assert log_in(db, "ijlal", composed.replace("\u00e9", "e"), NOON, ME) is None


# --- sessions


def test_a_session(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    assert len(token) == 43
    assert find_session(db, token, NOON).name == "ijlal"
    for wrong in ("", token[:-1], token + "x", token.swapcase(), "\u00ff", "x" * 5000):
        assert find_session(db, wrong, NOON) is None
    # What is in the database is not enough to be logged in.
    stored = db.execute("SELECT hash FROM sessions").fetchone()[0]
    assert find_session(db, stored, NOON) is None


def test_each_login_has_its_own_session(db, password):
    first, second = (log_in(db, "ijlal", password, NOON, ME) for _ in range(2))
    assert first != second
    log_out(db, first, NOON, OPERATOR)
    assert find_session(db, first, NOON) is None
    assert find_session(db, second, NOON)


def test_a_session_that_nobody_uses_ends(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    assert find_session(db, token, NOON + IDLE)
    # That was a click, so the half hour begins again.
    assert find_session(db, token, NOON + 2 * IDLE)
    assert find_session(db, token, NOON + 3 * IDLE + SECOND) is None


def test_every_session_ends_after_a_day_of_work(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    now = NOON
    while now < NOON + LONGEST_SESSION:
        assert find_session(db, token, now), now
        now += timedelta(minutes=20)
    assert find_session(db, token, NOON + LONGEST_SESSION)
    assert find_session(db, token, NOON + LONGEST_SESSION + SECOND) is None


def test_not_every_page_writes(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    before = db.total_changes
    for second in range(60):
        find_session(db, token, NOON + second * SECOND)
    assert db.total_changes == before
    find_session(db, token, NOON + 61 * SECOND)
    assert db.total_changes == before + 1


def test_old_sessions_are_deleted(db, password):
    for hour in range(5):
        log_in(db, "ijlal", password, NOON + timedelta(hours=hour), ME)
        assert sessions(db) == 1


def test_a_changed_role_works_at_once(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    set_role(db, "ijlal", "viewer", NOON, OPERATOR)
    assert find_session(db, token, NOON).role == "viewer"


def test_a_removed_user_is_logged_out(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    remove_user(db, "ijlal", NOON, OPERATOR)
    assert find_session(db, token, NOON) is None
    # And not logged in again when there is a new user with this name.
    create_user(db, "ijlal", "admin", NOON, OPERATOR)
    assert find_session(db, token, NOON) is None
    assert log_in(db, "ijlal", password, NOON, ME) is None


def test_a_new_password_ends_all_sessions(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    other = log_in(db, "boss", create_user(db, "boss", "admin", NOON, OPERATOR), NOON, ME)
    new = reset_password(db, "ijlal", NOON, OPERATOR)
    assert find_session(db, token, NOON) is None
    assert find_session(db, other, NOON)  # only his own ones
    assert log_in(db, "ijlal", password, NOON, ME) is None
    assert log_in(db, "ijlal", new, NOON, ME)


# --- changing a password


def test_change_password(db, password):
    old = log_in(db, "ijlal", password, NOON, ME)
    thief = log_in(db, "ijlal", password, NOON, "198.51.100.7")
    new = change_password(db, "ijlal", password, GOOD, NOON, ME)
    assert find_session(db, new, NOON).name == "ijlal"
    assert find_session(db, old, NOON) is None and find_session(db, thief, NOON) is None
    assert log_in(db, "ijlal", password, NOON, ME) is None
    assert log_in(db, "ijlal", GOOD, NOON, ME)
    assert ("ijlal", "password changed", "") in actions(db)


def test_the_old_password_is_necessary(db, password):
    token = log_in(db, "ijlal", password, NOON, ME)
    with pytest.raises(UserError, match="the old password is wrong"):
        change_password(db, "ijlal", "x", GOOD, NOON, ME)
    assert actions(db)[-1] == ("ijlal", "password not changed", "the old one is wrong")
    assert find_session(db, token, NOON)
    assert log_in(db, "ijlal", password, NOON, ME)


@pytest.mark.parametrize(
    ("new", "why"),
    [
        ("", "needs 15 to 256 characters"),
        ("fourteen chars", "needs 15 to 256 characters"),
        ("x" * 257, "needs 15 to 256 characters"),
        ("passwordpassword", "too easy to guess. Contains a common word"),
        ("aaaaaaaaaaaaaaaa", "too easy to guess. Contains repeated characters"),
        ("123456789012345678", "too easy to guess"),
        ("ijlalijlalijlal", "too easy to guess"),
    ],
)
def test_a_bad_new_password(db, password, new, why):
    with pytest.raises(UserError, match=why):
        change_password(db, "ijlal", password, new, NOON, ME)
    assert log_in(db, "ijlal", password, NOON, ME)


URDU = "\u0633\u0628\u0632 \u0686\u0631\u0627\u063a \u062f\u0633 \u0628\u0627\u0631"


@pytest.mark.parametrize("new", ["x7Kq-fifteen-ab", GOOD, URDU])
def test_a_good_new_password(db, password, new):
    assert change_password(db, "ijlal", password, new, NOON, ME)
    assert log_in(db, "ijlal", new, NOON, ME)


def test_two_changes_at_the_same_time(db, password, monkeypatch):
    # The operator resets the password while a thief changes it. The operator must win.
    normal = users._check_new_password
    fresh = []

    def slow(*args):
        normal(*args)
        fresh.append(reset_password(db, "ijlal", NOON, OPERATOR))

    monkeypatch.setattr(users, "_check_new_password", slow)
    with pytest.raises(UserError, match="somebody else has changed this password"):
        change_password(db, "ijlal", password, GOOD, NOON, ME)
    assert log_in(db, "ijlal", GOOD, NOON, ME) is None
    assert log_in(db, "ijlal", fresh[0], NOON, ME)


# --- the audit log must work, or nothing does


def test_no_login_without_an_entry(db, password, monkeypatch):
    def broken(*_):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(audit, "write", broken)
    for change in (
        lambda: log_in(db, "ijlal", password, NOON, ME),
        lambda: change_password(db, "ijlal", password, GOOD, NOON, ME),
        lambda: create_user(db, "thief", "admin", NOON, OPERATOR),
        lambda: set_role(db, "ijlal", "admin", NOON, OPERATOR),
        lambda: remove_user(db, "ijlal", NOON, OPERATOR),
    ):
        with pytest.raises(sqlite3.OperationalError):
            change()
    monkeypatch.undo()
    use_fast_hashes(monkeypatch)
    assert sessions(db) == 0
    assert [(user.name, user.role) for user in list_users(db)] == [("ijlal", "analyst")]
    assert log_in(db, "ijlal", password, NOON, ME)


def test_many_logins_at_the_same_time(path, db, password):
    tokens = []

    def work():
        own = open_database(path)
        tokens.extend(log_in(own, "ijlal", password, NOON, ME) for _ in range(5))
        own.close()

    threads = [threading.Thread(target=work) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(set(tokens)) == 20 and all(tokens)
    assert sessions(db) == 20
