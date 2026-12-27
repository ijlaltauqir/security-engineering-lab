"""Turn the master password into a key with Argon2id.

A password is short and has patterns, so an attacker who has the file tries guesses.
Argon2id makes every guess slow and lets it use a lot of memory. A graphics card can
do many cheap things at once, but it does not have memory for many of these.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, replace

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw

from vaultlite.errors import UnusablePassword, VaultError

KEY_BYTES = 32  # AES-256
CHECK_BYTES = 32
SALT_BYTES = 16

ARGON2_VERSION = 19  # 1.3, the version in RFC 9106

# The lowest and the highest value that is allowed.
MEMORY_LIMITS_KIB = (19 * 1024, 1024 * 1024)
PASSES_LIMITS = (2, 10)
LANES_LIMITS = (1, 16)


@dataclass(frozen=True)
class Cost:
    """How much work one guess is. It is stored in the file, so it can grow later.

    The limits also hold for a file that somebody else wrote. Without a maximum, a
    file could ask for 4 TiB of memory. The minimum is the weakest setting that OWASP
    recommends, so a cheap file is never made or accepted.
    """

    memory_kib: int = 256 * 1024
    passes: int = 3
    lanes: int = 4

    def __post_init__(self) -> None:
        for name, value, (low, high) in (
            ("memory", self.memory_kib, MEMORY_LIMITS_KIB),
            ("passes", self.passes, PASSES_LIMITS),
            ("lanes", self.lanes, LANES_LIMITS),
        ):
            if not low <= value <= high:
                raise ValueError(f"Argon2id {name} is {value}, allowed is {low} to {high}")

    def raised_to(self, memory_kib: int, passes: int) -> Cost:
        """Return a cost with at least this much memory and this many passes.

        Neither number ever becomes smaller. The lanes stay: they say how many cores can
        share the work, and more of them would not make a guess more work.
        """
        return replace(
            self,
            memory_kib=max(self.memory_kib, memory_kib),
            passes=max(self.passes, passes),
        )


def derive(password: str, salt: bytes, cost: Cost) -> tuple[bytes, bytes]:
    """Return the key, and a check value that shows if a password is the right one.

    Both are halves of one Argon2id output. The check is stored in the file. It says
    nothing about the key, and to try a guess with it costs a full Argon2id run.
    """
    try:
        output = hash_secret_raw(
            secret=_password_bytes(password),
            salt=salt,
            time_cost=cost.passes,
            memory_cost=cost.memory_kib,
            parallelism=cost.lanes,
            hash_len=KEY_BYTES + CHECK_BYTES,
            type=Type.ID,
            version=ARGON2_VERSION,
        )
    except HashingError as error:
        # Not a wrong password. The user must not start to doubt the right one.
        raise VaultError(f"Argon2id could not run: {error}") from None
    return output[:KEY_BYTES], output[KEY_BYTES:]


def same_password(first: str, second: str) -> bool:
    """Tell if both open the same vault, even if an accent is stored in another way."""
    return _password_bytes(first) == _password_bytes(second)


def _password_bytes(password: str) -> bytes:
    if not password:
        raise UnusablePassword("the password is empty")
    try:
        # An "é" can be one character or an "e" with an accent behind it, and this
        # depends on the keyboard and the system. NFC makes both the same.
        return unicodedata.normalize("NFC", password).encode("utf-8")
    except UnicodeEncodeError:
        raise UnusablePassword("the password contains something that is not text") from None
