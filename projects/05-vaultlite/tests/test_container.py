import secrets

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vaultlite import container, seal, unseal
from vaultlite.container import HEADER
from vaultlite.errors import BadVault, VaultError, WrongPassword
from vaultlite.kdf import Cost, derive

CHEAP = Cost(memory_kib=19 * 1024, passes=2, lanes=1)
CONTENT = b"mail: tiger-lamp"
PASSWORD = "correct horse \u00e9"

# Made with Node.js (its own AES-GCM, and hash-wasm for Argon2id) from the table in
# container.py. A mistake in seal cannot hide behind the same mistake in unseal.
FROM_NODE = bytes.fromhex(
    "7661756c746c697465" "01" "00004c00" "00000002" "00000001"
    "000102030405060708090a0b0c0d0e0f"
    "91abd457799a2b5e805b519d46cd696905a86ef4c654e1bb7af11c10cfe53587"
    "a0a1a2a3a4a5a6a7a8a9aaab"
    "38806e2fdd04afe19f26f4" "17ba42f79c7621a940f676da608b68a9"
)  # fmt: skip


@pytest.fixture(scope="module")
def sealed():
    return seal(CONTENT, PASSWORD, CHEAP)


@pytest.fixture
def no_argon2(monkeypatch):
    monkeypatch.setattr(container, "derive", lambda *_: pytest.fail("did the expensive work"))


def replace(data, offset, new):
    return data[:offset] + new + data[offset + len(new) :]


def xor(first, second):
    return bytes(a ^ b for a, b in zip(first, second, strict=True))


# --- The format


def test_opens_a_file_made_by_another_program():
    assert unseal(FROM_NODE, PASSWORD) == b"hello vault"


def test_makes_the_same_file_as_another_program(monkeypatch):
    known = {16: bytes(range(16)), 12: bytes(range(0xA0, 0xAC))}
    monkeypatch.setattr(secrets, "token_bytes", known.__getitem__)
    assert seal(b"hello vault", PASSWORD, CHEAP) == FROM_NODE


@pytest.mark.parametrize("content", [b"", b"x", bytes(range(256)) * 4096], ids=len)
def test_content_comes_back_unchanged(content):
    assert unseal(seal(content, PASSWORD, CHEAP), PASSWORD) == content


def test_cost_is_read_from_the_file_and_not_from_the_program(sealed, monkeypatch):
    monkeypatch.setattr(container, "DEFAULT_COST", Cost(passes=9))
    assert unseal(sealed, PASSWORD) == CONTENT


def test_content_is_not_readable_in_the_file(sealed):
    assert b"mail" not in sealed
    assert b"tiger" not in sealed


# --- Wrong password


@pytest.mark.parametrize("guess", ["correct horse e", "correct horse", PASSWORD + " "])
def test_wrong_password_is_refused_without_showing_it(sealed, guess):
    with pytest.raises(WrongPassword) as caught:
        unseal(sealed, guess)
    assert guess not in str(caught.value)


def test_one_file_cannot_open_with_two_passwords():
    # GCM does not promise that only one key fits. Whoever knows two keys can solve an
    # equation for one block, and then the tag is right for both. See "Partitioning
    # Oracle Attacks" (Len, Grubbs, Ristenpart, 2021). These bytes were made that way.
    encrypted = bytes.fromhex(
        "a4e18ad02825ca6b24fd53a524209d95889536e7a136969cd8b3bc11b578e10f"
        "4486375419524951a1a7ea07d949b0ee80cf56147f4ad6c340053a60d7d1177d"
    )
    salt, nonce = bytes(16), bytes(12)
    key_a, check_a = derive("password A", salt, CHEAP)
    key_b, _ = derive("password B", salt, CHEAP)
    header = HEADER.pack(b"vaultlite", 1, 19 * 1024, 2, 1, salt, check_a, nonce)

    assert b"A sees this text" in AESGCM(key_a).decrypt(nonce, encrypted, header)
    assert b"B sees this text" in AESGCM(key_b).decrypt(nonce, encrypted, header)

    assert b"A sees this text" in unseal(header + encrypted, "password A")
    with pytest.raises(WrongPassword):
        unseal(header + encrypted, "password B")


# --- Changed files


def test_changing_any_single_byte_is_noticed(sealed):
    for position in range(len(sealed)):
        # The salt and the check decide which password fits. The rest is damage.
        # A changed cost is refused at once, or it gives another key.
        if position < 10:
            expected = BadVault
        elif position < 22:
            expected = VaultError
        elif position < 70:
            expected = WrongPassword
        else:
            expected = BadVault
        changed = replace(sealed, position, bytes([sealed[position] ^ 1]))
        with pytest.raises(expected):
            unseal(changed, PASSWORD)


def test_missing_or_extra_bytes_are_noticed(sealed):
    for length in range(98, len(sealed)):
        with pytest.raises(BadVault, match="changed or damaged"):
            unseal(sealed[:length], PASSWORD)
    with pytest.raises(BadVault, match="changed or damaged"):
        unseal(sealed + b"\0", PASSWORD)


def test_file_too_short_for_header_and_tag_is_refused_at_once(sealed, no_argon2):
    for length in range(9, 98):
        with pytest.raises(BadVault, match="end of the file is missing"):
            unseal(sealed[:length], PASSWORD)


def test_header_and_content_of_two_files_do_not_mix(sealed):
    other = seal(CONTENT, PASSWORD, CHEAP)
    with pytest.raises(BadVault):
        unseal(sealed[:82] + other[82:], PASSWORD)


def test_content_that_was_encrypted_without_the_header_is_refused(sealed):
    # Same key and same nonce. Only the associated data is missing.
    key, _ = derive(PASSWORD, sealed[22:38], CHEAP)
    without_header = AESGCM(key).encrypt(sealed[70:82], CONTENT, None)
    with pytest.raises(BadVault, match="changed or damaged"):
        unseal(sealed[:82] + without_header, PASSWORD)


@pytest.mark.parametrize(
    "data",
    [b"", b"vaultlit", b"\x7fELF" + bytes(200), b"VAULTLITE" + bytes(200)],
    ids=["empty", "short", "other-type", "capitals"],
)
def test_other_files_are_refused(no_argon2, data):
    with pytest.raises(BadVault, match="not a vaultlite file"):
        unseal(data, PASSWORD)


@pytest.mark.parametrize("version", [0, 2, 255])
def test_unknown_version_is_refused_and_named(sealed, no_argon2, version):
    with pytest.raises(BadVault, match=f"version is {version}, but"):
        unseal(replace(sealed, 9, bytes([version])), PASSWORD)


@pytest.mark.parametrize("offset", [10, 14, 18], ids=["memory", "passes", "lanes"])
@pytest.mark.parametrize("value", [0, 2**32 - 1])
def test_hostile_cost_is_refused_before_any_work(sealed, no_argon2, offset, value):
    # 2**32 - 1 KiB is 4 TiB of memory.
    with pytest.raises(BadVault, match="refused before any work"):
        unseal(replace(sealed, offset, value.to_bytes(4, "big")), PASSWORD)


# --- Nonce reuse


def test_two_files_share_no_random_value():
    files = [seal(CONTENT, PASSWORD, CHEAP) for _ in range(40)]
    for start, end in ((22, 38), (38, 70), (70, 82), (82, None)):
        assert len({data[start:end] for data in files}) == len(files)


def test_the_same_key_and_nonce_twice_would_leak(monkeypatch):
    # This is why seal takes new random values. The attacker needs no key: the
    # encryption cancels out, and the difference between both contents is left.
    monkeypatch.setattr(secrets, "token_bytes", bytes)  # always zeros
    first = seal(b"pin 1111", PASSWORD, CHEAP)
    second = seal(b"pin 9999", PASSWORD, CHEAP)
    assert xor(first[82:90], second[82:90]) == xor(b"pin 1111", b"pin 9999")


@pytest.mark.parametrize("stuck", [16, 12], ids=["salt", "nonce"])
def test_one_new_random_value_is_enough(monkeypatch, stuck):
    real = secrets.token_bytes
    monkeypatch.setattr(secrets, "token_bytes", lambda n: bytes(n) if n == stuck else real(n))
    first = seal(b"pin 1111", PASSWORD, CHEAP)
    second = seal(b"pin 9999", PASSWORD, CHEAP)
    assert xor(first[82:90], second[82:90]) != xor(b"pin 1111", b"pin 9999")
