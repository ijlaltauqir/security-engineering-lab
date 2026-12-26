"""The vault file: a header that everybody can read, then the encrypted content.

    offset  size  content
         0     9  "vaultlite"
         9     1  format version
        10     4  Argon2id memory in KiB
        14     4  Argon2id passes
        18     4  Argon2id lanes
        22    16  salt
        38    32  password check
        70    12  nonce
        82     *  content, encrypted with AES-256-GCM
       end    16  GCM tag

Numbers are big-endian. The tag covers the header too.
"""

from __future__ import annotations

import hmac
import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vaultlite.errors import BadVault, WrongPassword
from vaultlite.kdf import SALT_BYTES, Cost, derive

HEADER = struct.Struct(">9sBIII16s32s12s")
MAGIC = b"vaultlite"
# One number for the whole recipe. The file cannot ask for another, weaker algorithm.
VERSION = 1
NONCE_BYTES = 12
TAG_BYTES = 16

DEFAULT_COST = Cost()


def seal(content: bytes, password: str, cost: Cost = DEFAULT_COST) -> bytes:
    """Encrypt ``content``. Every call gives a completely different file."""
    # GCM breaks if one key is used twice with the same nonce. A new salt gives a new
    # key every time, so this cannot happen. The nonce is random as well, and there is
    # no argument for it, so a caller cannot get it wrong.
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    key, check = derive(password, salt, cost)
    header = HEADER.pack(
        MAGIC, VERSION, cost.memory_kib, cost.passes, cost.lanes, salt, check, nonce
    )
    return header + AESGCM(key).encrypt(nonce, content, header)


def unseal(sealed: bytes, password: str) -> bytes:
    """Return the content, but only if the password is right and no bit was changed."""
    cost, salt, check, nonce = _read_header(sealed)
    header, encrypted = sealed[: HEADER.size], sealed[HEADER.size :]

    key, expected = derive(password, salt, cost)
    # GCM alone does not prove that there is only one right password: a file can be
    # built that opens with two. The check stops that, and gives a clear error.
    if not hmac.compare_digest(check, expected):
        raise WrongPassword("wrong password, or the header of the file was changed")
    try:
        return AESGCM(key).decrypt(nonce, encrypted, header)
    except InvalidTag:
        raise BadVault("the password is right, but the file was changed or damaged") from None


def cost_of(sealed: bytes) -> Cost:
    """Return the cost that the file uses. Only ``unseal`` proves that it was not changed."""
    return _read_header(sealed)[0]


def _read_header(sealed: bytes) -> tuple[Cost, bytes, bytes, bytes]:
    if not sealed.startswith(MAGIC):
        raise BadVault("this is not a vaultlite file")
    if len(sealed) < HEADER.size + TAG_BYTES:
        raise BadVault("the end of the file is missing")

    _, version, memory_kib, passes, lanes, salt, check, nonce = HEADER.unpack_from(sealed)
    if version != VERSION:
        raise BadVault(f"the format version is {version}, but this program knows only {VERSION}")
    try:
        cost = Cost(memory_kib, passes, lanes)
    except ValueError as error:
        raise BadVault(f"refused before any work was done: {error}") from None
    return cost, salt, check, nonce
