"""Shannon entropy: how evenly a file uses the 256 possible bytes.

The number goes from 0 (always the same byte) to 8 (every byte equally often, like dice).
Compressed and encrypted data is near 8. Machine code and text are far below.
"""

from __future__ import annotations

from collections import Counter
from itertools import pairwise
from math import log2

MOST_PARTS = 64  # as many digits as fit in one line

# The entropy of n bytes cannot be more than log2(n), and it is only near 8 if there are enough of
# them. 1,024 random bytes have about 7.8, but 256 random bytes have only 7.2.
SMALLEST_PART = 1024

# From here on it is compressed, encrypted or random. The README has the measurement.
HIGH = 7.5


def measure(data: bytes) -> tuple[float, list[float]]:
    """Return the entropy of all bytes, and the entropy of up to 64 equal parts of them.

    One number for a whole file is easy to fool: a long tail of zeros makes it small. In the
    parts, the encrypted beginning is still there.
    """
    count = min(MOST_PARTS, max(1, len(data) // SMALLEST_PART))
    edges = [len(data) * number // count for number in range(count + 1)]
    whole: Counter[int] = Counter()
    parts = []
    for start, end in pairwise(edges):
        part = Counter(data[start:end])
        whole.update(part)
        parts.append(_entropy(part))
    return _entropy(whole), parts


def _entropy(counts: Counter[int]) -> float:
    total = counts.total()
    return sum((n / total * log2(total / n) for n in counts.values()), 0.0)
