import pytest
from samples import dice

from peek.entropy import HIGH, measure


@pytest.mark.parametrize(
    ("data", "bits"),
    [
        (b"", 0),
        (b"a", 0),
        (bytes(1000), 0),
        (b"ab" * 50, 1),
        (b"aaab" * 50, 0.811278),  # 3/4 * log2(4/3) + 1/4 * log2(4)
        (bytes(range(16)) * 10, 4),
        (bytes(range(256)) * 3, 8),
    ],
)
def test_entropy_that_i_can_calculate_by_hand(data, bits):
    whole, parts = measure(data)
    assert whole == pytest.approx(bits, abs=1e-6)
    assert parts == pytest.approx([bits], abs=1e-6)


@pytest.mark.parametrize(
    ("size", "count"),
    [(0, 1), (1023, 1), (1024, 1), (2047, 1), (2048, 2), (64 * 1024, 64), (10**6, 64)],
)
def test_the_number_of_parts(size, count):
    assert len(measure(bytes(size))[1]) == count


def test_no_part_is_too_small_to_judge():
    # With parts of exactly 1,024 bytes, the last one could be a single byte. Its entropy is 0.
    for size in range(1024, 9000, 7):
        _, parts = measure(dice(size))
        assert min(parts) > HIGH


def test_zeros_hide_encrypted_data_in_the_whole_but_not_in_the_parts():
    whole, parts = measure(dice(20_000) + bytes(300_000))
    assert whole < 2
    assert [part > HIGH for part in parts] == [True] * 4 + [False] * 60


def test_every_byte_is_in_one_part():
    # One different byte, once at each place. Exactly one part must see it.
    for place in range(0, 5000, 11):
        data = bytearray(5000)
        data[place] = 1
        whole, parts = measure(bytes(data))
        assert whole > 0
        assert sum(part > 0 for part in parts) == 1


def test_text_is_below_the_limit():
    text = b"The quick brown fox jumps over the lazy dog. " * 100
    assert max(measure(text)[1]) < HIGH - 2
