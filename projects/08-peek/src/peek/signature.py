"""Look at the signature of a Windows program. This is not a check if it is valid.

For that, somebody must also check the certificate, who gave it, and if it was withdrawn. But two
tricks are visible without this: a signature that was copied from another program, and data that
hides behind the signature.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

import pefile

from peek.tables import SIGNATURE, find_table

# The usual one first, because the others are only calculated if it does not fit.
ALGORITHMS = ("sha256", "sha1", "sha384", "sha512", "md5")
HEADER = 8  # the length, the version and the type
PADDING = 7  # the length must be a multiple of 8


@dataclass(frozen=True, slots=True)
class Signature:
    size: int
    state: str  # "fits this file", "does not fit this file" or "damaged"
    hidden: int  # bytes behind the signature


def read_signature(pe: pefile.PE, data: bytes) -> Signature | None:
    start, size = find_table(pe, SIGNATURE)
    if not start and not size:
        return None
    block = data[start : start + size]
    # 48 is the beginning of a list in the format of certificates (ASN.1). 2 is the only type that
    # Windows knows.
    if len(block) < size or size < HEADER + 2 or block[6:9] != b"\x02\x00\x30":
        return Signature(size, "damaged", 0)

    signature = block[HEADER:]
    end = _length(signature)
    if end > len(signature):
        return Signature(size, "damaged", 0)
    fits = any(
        _hash_program(pe, data, start, size, algorithm) in signature[:end]
        for algorithm in ALGORITHMS
    )
    behind = len(signature) - end
    return Signature(
        size=size,
        state="fits this file" if fits else "does not fit this file",
        hidden=behind if behind > PADDING else 0,
    )


def _length(signature: bytes) -> int:
    """Return how long the signature says it is, with its own first bytes."""
    first = signature[1]
    if first < 0x80:
        return 2 + first
    # A larger number does not fit in 7 bits. Then they say how many bytes the number has.
    count = first & 0x7F
    return 2 + count + int.from_bytes(signature[2 : 2 + count], "big")


def _hash_program(pe: pefile.PE, data: bytes, start: int, size: int, algorithm: str) -> bytes:
    """Calculate the hash that is in the signature.

    It is not the hash of the whole file. Three places change when somebody signs the file: the
    checksum, the address of the signature, and the signature.
    """
    checksum = pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
    address = pe.OPTIONAL_HEADER.DATA_DIRECTORY[SIGNATURE].get_file_offset()
    digest = hashlib.new(algorithm, usedforsecurity=False)
    view = memoryview(data)  # no copies of a large file
    digest.update(view[:checksum])
    digest.update(view[checksum + 4 : address])
    digest.update(view[address + 8 : start])
    digest.update(view[start + size :])
    return digest.digest()
