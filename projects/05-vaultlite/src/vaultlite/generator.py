"""Make random passwords.

Only the module ``secrets`` is used. ``random`` is made for games and statistics: whoever
sees enough of its output can calculate everything that comes next.
"""

from __future__ import annotations

import secrets

# Without l, I, O, 0 and 1. On a phone, somebody has to read these passwords and type them.
LOWER = "abcdefghijkmnopqrstuvwxyz"
UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
DIGITS = "23456789"
# No quotes, no backslash and no $, because many forms and scripts handle them wrongly.
SYMBOLS = "!#%*+:=?@_"

DEFAULT_LENGTH = 20
MIN_LENGTH = 12
MAX_LENGTH = 128


def generate(length: int = DEFAULT_LENGTH, symbols: bool = True) -> str:
    """Return a password with at least one character of every group."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"the length must be from {MIN_LENGTH} to {MAX_LENGTH}")
    groups = [LOWER, UPPER, DIGITS]
    if symbols:
        groups.append(SYMBOLS)
    alphabet = "".join(groups)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        # Many websites want one of each. A password without that is thrown away as a whole.
        # To put the missing character in afterwards would make some passwords more likely.
        if all(set(group) & set(password) for group in groups):
            return password
