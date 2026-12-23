import hashlib
import json
import os

import pytest

from filewatch import baseline, signing
from filewatch.files import read_limited
from filewatch.signing import BadKey, UntrustedBaseline, load_key, seal, unseal

KEY = bytes(range(32))
BODY = b'{"root": "/srv", "entries": []}\n'


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    monkeypatch.delenv("FILEWATCH_KEY", raising=False)
    path = tmp_path / "key"
    path.write_text(KEY.hex() + "\n")
    path.chmod(0o600)
    return path


def test_signed_body_comes_back_unchanged():
    assert unseal(seal(BODY, KEY), KEY) == BODY


def test_signature_matches_openssl():
    # Made outside this program, so a mistake in the format cannot hide in both halves:
    #   printf 'filewatch-baseline-v1\nhello\n' |
    #   openssl dgst -sha256 -mac HMAC -macopt hexkey:000102...1f
    expected = b"1b6eee0673f68019dbdce6e0ce2ddef9ee2691e716dc896c446baa1256c10bb6"
    assert seal(b"hello\n", KEY) == b"filewatch-baseline-v1 " + expected + b"\nhello\n"


def test_changing_any_single_byte_is_noticed():
    sealed = seal(BODY, KEY)
    for position in range(len(sealed)):
        changed = bytearray(sealed)
        changed[position] ^= 1
        with pytest.raises(UntrustedBaseline):
            unseal(bytes(changed), KEY)


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s + b" ",
        lambda s: s[:-1],
        lambda s: b"",
        lambda s: s.split(b"\n", 1)[1],  # signature line removed
        lambda s: b"filewatch-baseline-v1\n" + s.split(b"\n", 1)[1],
        lambda s: b"filewatch-baseline-v1 \n" + s.split(b"\n", 1)[1],
        lambda s: b"filewatch-baseline-v1 none\n" + s.split(b"\n", 1)[1],
        lambda s: b"\xff\xfe" + s,
    ],
    ids=["longer", "shorter", "empty", "no-header", "no-mac", "empty-mac", "none-mac", "binary"],
)
def test_broken_or_unsigned_files_are_refused(change):
    with pytest.raises(UntrustedBaseline):
        unseal(change(seal(BODY, KEY)), KEY)


def test_a_plain_hash_is_not_a_signature():
    # An attacker without the key can still compute a SHA-256.
    fake = hashlib.sha256(b"filewatch-baseline-v1\n" + BODY).hexdigest().encode()
    with pytest.raises(UntrustedBaseline):
        unseal(b"filewatch-baseline-v1 " + fake + b"\n" + BODY, KEY)


def test_nothing_is_parsed_before_the_signature_is_checked(tmp_path, monkeypatch):
    path = tmp_path / "baseline"
    path.write_bytes(seal(BODY, b"x" * 32))
    monkeypatch.setattr(json, "loads", lambda _: pytest.fail("parsed an untrusted file"))
    with pytest.raises(UntrustedBaseline):
        baseline.load(path, KEY)


def test_key_comes_from_a_private_file(key_file):
    assert load_key(key_file) == KEY


def test_key_comes_from_the_environment(monkeypatch):
    monkeypatch.setenv("FILEWATCH_KEY", KEY.hex())
    assert load_key(None) == KEY


def test_bad_key_file_does_not_fall_back_to_the_environment(key_file, monkeypatch):
    monkeypatch.setenv("FILEWATCH_KEY", KEY.hex())
    key_file.unlink()
    with pytest.raises(BadKey, match="cannot read"):
        load_key(key_file)


@pytest.mark.parametrize("mode", [0o640, 0o620, 0o604, 0o602, 0o644, 0o666])
def test_key_file_open_to_others_is_refused(key_file, mode):
    key_file.chmod(mode)
    with pytest.raises(BadKey, match="chmod 600"):
        load_key(key_file)


def test_key_file_of_another_user_is_refused(key_file, monkeypatch):
    owner = key_file.stat().st_uid
    monkeypatch.setattr(signing, "read_limited", lambda *_: (b"", fake_stat(key_file, owner + 1)))
    with pytest.raises(BadKey, match="another user"):
        load_key(key_file)


def fake_stat(path, uid):
    values = list(path.stat())
    values[4] = uid
    return os.stat_result(values)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "too short"),
        ("ab" * 31, "too short"),
        ("correct horse battery staple and many more words", "hex"),
        ("abc" * 21, "hex"),  # odd number of characters
        ("\u00e9" * 64, "hex"),
    ],
)
def test_weak_or_malformed_keys_are_refused_without_showing_them(key_file, text, message):
    key_file.write_text(text, encoding="utf-8")
    with pytest.raises(BadKey, match=message) as caught:
        load_key(key_file)
    assert not text or text not in str(caught.value)


def test_a_pipe_or_folder_as_key_file_does_not_hang(tmp_path):
    os.mkfifo(tmp_path / "pipe", mode=0o600)
    for path in (tmp_path / "pipe", tmp_path):
        with pytest.raises(BadKey, match="cannot read"):
            load_key(path)


def test_reading_stops_at_the_limit(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"x" * 11)
    assert read_limited(path, 11)[0] == b"x" * 11
    with pytest.raises(OSError, match="too large"):
        read_limited(path, 10)
