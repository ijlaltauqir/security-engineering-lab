import pytest
from argon2.exceptions import HashingError
from argon2.low_level import error_to_str

from vaultlite import kdf
from vaultlite.errors import UnusablePassword, VaultError, WrongPassword
from vaultlite.kdf import Cost, derive, same_password

CHEAP = Cost(memory_kib=19 * 1024, passes=2, lanes=1)  # the weakest that is allowed
SALT = bytes(range(16))


def test_key_and_check_match_another_program():
    # Made with hash-wasm 4 in Node.js, another implementation of Argon2id:
    #   argon2id({password: "correct horse \u00e9", salt: 00 01 ... 0f, iterations: 2,
    #             parallelism: 1, memorySize: 19456, hashLength: 64})
    key, check = derive("correct horse \u00e9", SALT, CHEAP)
    assert key.hex() == "c212cc44b868e279adca957130bf6852b23d171019d032afb8eda7e9d3aef210"
    assert check.hex() == "91abd457799a2b5e805b519d46cd696905a86ef4c654e1bb7af11c10cfe53587"


@pytest.mark.parametrize(
    ("password", "salt", "cost"),
    [
        ("Password", SALT, CHEAP),
        ("password ", SALT, CHEAP),
        ("password", SALT[::-1], CHEAP),
        ("password", SALT, Cost(19 * 1024 + 8, 2, 1)),
        ("password", SALT, Cost(19 * 1024, 3, 1)),
        ("password", SALT, Cost(19 * 1024, 2, 2)),
    ],
    ids=["capital", "space", "salt", "memory", "passes", "lanes"],
)
def test_every_input_changes_the_key_and_the_check(password, salt, cost):
    key, check = derive("password", SALT, CHEAP)
    other_key, other_check = derive(password, salt, cost)
    assert key != other_key
    assert check != other_check


def test_accents_work_on_every_keyboard():
    assert derive("caf\u00e9", SALT, CHEAP) == derive("cafe\u0301", SALT, CHEAP)


def test_similar_characters_stay_different():
    # NFKC would turn the small 2 into a normal one, and make passwords weaker.
    assert derive("x\u00b2", SALT, CHEAP) != derive("x2", SALT, CHEAP)


@pytest.mark.parametrize("start", ["a" * 200, "a\0"], ids=["long", "zero-byte"])
def test_the_whole_password_counts(start):
    # bcrypt, for example, ignores everything after 72 bytes.
    assert derive(start + "x", SALT, CHEAP) != derive(start + "y", SALT, CHEAP)


@pytest.mark.parametrize("password", ["", "secret\udcff"], ids=["empty", "not-text"])
def test_unusable_password_is_refused_without_showing_it(password):
    with pytest.raises(UnusablePassword) as caught:
        derive(password, SALT, CHEAP)
    assert "secret" not in str(caught.value)


@pytest.mark.parametrize(
    "values",
    [
        (19 * 1024 - 1, 2, 1),
        (1024 * 1024 + 1, 2, 1),
        (19 * 1024, 1, 1),
        (19 * 1024, 11, 1),
        (19 * 1024, 2, 0),
        (19 * 1024, 2, 17),
    ],
)
def test_cost_outside_the_limits_is_refused(values):
    with pytest.raises(ValueError, match="allowed is"):
        Cost(*values)


def test_cost_at_the_limits_is_allowed():
    Cost(19 * 1024, 2, 1)
    Cost(1024 * 1024, 10, 16)


def test_default_is_stronger_than_the_rfc_9106_setting_for_small_computers():
    cost = Cost()
    assert cost.memory_kib >= 64 * 1024
    assert cost.passes >= 3


@pytest.mark.parametrize(
    ("memory_kib", "passes", "expected"),
    [
        (30 * 1024, 4, Cost(30 * 1024, 4, 2)),
        (30 * 1024, 2, Cost(30 * 1024, 3, 2)),
        (19 * 1024, 4, Cost(20 * 1024, 4, 2)),
        (19 * 1024, 2, Cost(20 * 1024, 3, 2)),
    ],
)
def test_raised_cost_is_never_lower_in_any_number(memory_kib, passes, expected):
    assert Cost(20 * 1024, 3, 2).raised_to(memory_kib, passes) == expected


def test_same_password_means_the_same_key():
    assert same_password("caf\u00e9", "cafe\u0301")
    assert not same_password("x\u00b2", "x2")
    assert not same_password("password", "password ")


def test_too_little_memory_is_not_reported_as_a_wrong_password(monkeypatch):
    def fail(**_):
        raise HashingError(error_to_str(-22))  # what the library does if malloc fails

    monkeypatch.setattr(kdf, "hash_secret_raw", fail)
    with pytest.raises(VaultError, match="could not run: Memory allocation error") as caught:
        derive("password", SALT, CHEAP)
    assert not isinstance(caught.value, WrongPassword)
