import hashlib
import struct

import pytest
from samples import RETURN, pe, signed, windows_program

from peek.pe import read_program
from peek.signature import Signature, _length

FITS, OTHER, DAMAGED = "fits this file", "does not fit this file", "damaged"
SECTIONS = [(".text", "r-x", RETURN), (".data", "rw-", b"data")]


def signature(data):
    program, _ = read_program(data)
    return program.signature


def table_of(data):
    """Return where the header keeps the address of the signature."""
    return 64 + 24 + (112 if data[88:90] == b"\x0b\x02" else 96) + 32


def test_no_signature():
    assert signature(pe()) is None


@pytest.mark.parametrize("bits", [32, 64])
def test_a_signature_for_this_file(bits):
    data = signed(windows_program(SECTIONS, bits=bits))
    size = struct.unpack_from("<I", data, table_of(data) + 4)[0]
    assert signature(data) == Signature(size, FITS, 0)


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256", "sha384", "sha512"])
def test_every_algorithm_that_windows_knows(algorithm):
    program = pe()
    table = table_of(program)
    parts = program[: 88 + 64] + program[88 + 68 : table] + program[table + 8 :]
    fingerprint = hashlib.new(algorithm, parts, usedforsecurity=False).digest()
    assert signature(signed(program, fingerprint=fingerprint)).state == FITS


def test_a_signature_from_another_file():
    assert signature(signed(pe(), fingerprint=bytes(32))).state == OTHER


def test_every_byte_of_the_program_is_protected():
    good = signed(windows_program(SECTIONS) + b"overlay!")
    table = table_of(good)
    start = struct.unpack_from("<I", good, table)[0]
    checksum = range(88 + 64, 88 + 68)  # it changes when somebody signs the file
    # Without the bytes from 60 to 110, nobody can read the file at all.
    for place in [*range(2, 60), *range(110, start)]:
        if place in range(table, table + 8):
            continue  # then the signature is at another place, see the next tests
        damaged = bytearray(good)
        damaged[place] ^= 1
        assert (signature(bytes(damaged)).state == FITS) is (place in checksum), place


def test_bytes_behind_the_signature_table_are_protected():
    assert signature(signed(pe()) + b"more").state == OTHER


@pytest.mark.parametrize(
    ("place", "value"),
    [
        (0, 1_000_000),  # begins behind the end of the file
        (0, 0),  # begins at 0, where the program is
        (4, 1_000_000),  # longer than the file
        (4, 9),  # too short for anything
        (4, 0),
    ],
)
def test_a_false_address(place, value):
    data = bytearray(signed(pe()))
    struct.pack_into("<I", data, table_of(data) + place, value)
    assert signature(bytes(data)).state == DAMAGED


@pytest.mark.parametrize(
    ("place", "value"),
    [
        (6, b"\x01"),  # another type
        (8, b"\x31"),  # no list
        (10, b"\xff\xff"),  # the list is longer than the block
        (9, b"\xff"),  # a length of 127 bytes, which is an extremely large number
    ],
)
def test_a_damaged_signature(place, value):
    data = bytearray(signed(pe()))
    start = struct.unpack_from("<I", data, table_of(data))[0]
    data[start + place : start + place + len(value)] = value
    assert signature(bytes(data)) == Signature(len(data) - start, DAMAGED, 0)


def test_data_behind_the_signature():
    # The hash leaves out the whole block, so a real signature stays valid (CVE-2013-3900).
    found = signature(signed(pe(), hidden=b"secret" * 1000))
    assert found.state == FITS
    assert found.hidden == pytest.approx(6000, abs=7)


def test_the_normal_padding_is_not_hidden_data():
    # A signature can have every length, but the block must be a multiple of 8.
    for length in range(32, 40):
        found = signature(signed(pe(), fingerprint=bytes(length)))
        assert (found.state, found.hidden) == (OTHER, 0)


def test_eight_bytes_are_more_than_padding():
    # With this fingerprint, the signature itself is a multiple of 8.
    assert signature(signed(pe(), fingerprint=bytes(34), hidden=bytes(8))).hidden == 8


def test_the_hash_behind_the_signature_does_not_count():
    # An attacker could write it there without a certificate.
    program = pe()
    table = table_of(program)
    parts = program[: 88 + 64] + program[88 + 68 : table] + program[table + 8 :]
    fingerprint = hashlib.sha256(parts).digest()
    found = signature(signed(program, fingerprint=bytes(32), hidden=fingerprint))
    assert found.state == OTHER


@pytest.mark.parametrize(
    ("beginning", "length"),
    [
        (b"\x30\x00", 2),
        (b"\x30\x7f", 129),
        (b"\x30\x80", 2),  # "the end comes later" is not allowed here
        (b"\x30\x81\x80", 131),
        (b"\x30\x82\x01\x00", 260),
        (b"\x30\x83\x01\x00\x00", 65_541),
    ],
)
def test_the_length_of_a_list(beginning, length):
    assert _length(beginning + b"\xff" * 10) == length
