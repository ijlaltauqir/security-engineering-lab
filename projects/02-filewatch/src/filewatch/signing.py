"""Sign a baseline with HMAC-SHA256, and refuse one that was changed.

A plain hash would not help: whoever edits the baseline can also compute a new
hash. An HMAC needs a secret key, so only a key holder can make a valid one.

A signed file is one header line, then the exact bytes that were signed:

    filewatch-baseline-v1 <64 hex characters>
    {"created": ...}
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path

from filewatch.files import read_limited

KEY_VARIABLE = "FILEWATCH_KEY"
MIN_KEY_BYTES = 32  # as long as the SHA-256 output, so guessing the key is hopeless
MAX_KEY_FILE_BYTES = 4096

# Names the only accepted format. The file cannot ask for a weaker algorithm.
MAGIC = b"filewatch-baseline-v1"


class BadKey(Exception):
    """No usable key. The message never contains the key itself."""


class UntrustedBaseline(Exception):
    """The baseline is not signed with this key, so nothing in it can be believed."""


def load_key(key_file: Path | None) -> bytes:
    """Read the key from ``key_file``, or from the environment if there is no file."""
    if key_file is not None:
        text = _read_key_file(key_file)
    else:
        text = os.environ.get(KEY_VARIABLE, "")
        if not text:
            raise BadKey(f"no key. Use --key-file or set {KEY_VARIABLE}.")

    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise BadKey("the key must be written in hex, as made by: openssl rand -hex 32") from None
    if len(key) < MIN_KEY_BYTES:
        # The signed text is not secret, so a short key could be guessed offline.
        raise BadKey(f"the key is too short. It needs at least {MIN_KEY_BYTES * 2} hex characters.")
    return key


def _read_key_file(path: Path) -> str:
    try:
        data, info = read_limited(path, MAX_KEY_FILE_BYTES)
    except OSError as error:
        # The path is left out, in case the key itself was typed there by mistake.
        raise BadKey(f"cannot read the key file: {error.strerror}") from None
    if info.st_mode & 0o077:
        raise BadKey("other users can access the key file. Run chmod 600 on it.")
    if info.st_uid not in (os.geteuid(), 0):
        raise BadKey("the key file belongs to another user, who could change it.")
    return data.decode("ascii", errors="replace")


def seal(body: bytes, key: bytes) -> bytes:
    return MAGIC + b" " + _signature(body, key) + b"\n" + body


def unseal(sealed: bytes, key: bytes) -> bytes:
    """Return the body, but only after its signature was found to be right."""
    header, _, body = sealed.partition(b"\n")
    magic, _, signature = header.partition(b" ")
    if magic != MAGIC:
        raise UntrustedBaseline("this is not a signed filewatch baseline")
    # compare_digest takes the same time wherever the first difference is. With ==,
    # the time could tell an attacker how much of a guess was right.
    if not hmac.compare_digest(signature, _signature(body, key)):
        raise UntrustedBaseline("wrong signature. The file was changed, or the key is different.")
    return body


def _signature(body: bytes, key: bytes) -> bytes:
    # MAGIC is signed too, so a signature made for another format is never valid here.
    return hmac.new(key, MAGIC + b"\n" + body, hashlib.sha256).hexdigest().encode("ascii")
