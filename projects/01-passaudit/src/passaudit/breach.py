"""Check a password against Have I Been Pwned without revealing it.

The Pwned Passwords API uses k-anonymity: we send only the first 5 characters of
the password's SHA-1 hash and get back every known suffix for that prefix. The
comparison happens here, so the service never learns which password was checked.
"""

from __future__ import annotations

import hashlib
import http.client
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from passaudit import __version__

RANGE_URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 2_000_000

Fetcher = Callable[[str], str]


class BreachStatus(Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    # Kept apart from NOT_FOUND on purpose: a failed lookup must never look like a pass.
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class BreachResult:
    status: BreachStatus
    count: int = 0
    detail: str = ""


def fetch_range(prefix: str) -> str:
    request = urllib.request.Request(  # noqa: S310 (fixed https URL)
        RANGE_URL + prefix,
        headers={
            "User-Agent": f"passaudit/{__version__}",
            # Pads the reply with fake rows so its size does not hint at the prefix.
            "Add-Padding": "true",
        },
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        body = response.read(MAX_RESPONSE_BYTES)
        # A reply that was cut has rows missing, and a missing row looks like "not found".
        # length is what the server announced and we did not get. A reply in chunks has no
        # length, but there Python itself raises an error if the last chunk is missing.
        complete = response.length == 0 or response.chunked
        if not complete or len(body) == MAX_RESPONSE_BYTES:
            raise ValueError("the reply was cut")
        return body.decode("ascii")


def check(password: str, fetch: Fetcher = fetch_range) -> BreachResult:
    # SHA-1 is what the API requires. It is a lookup key here, not a way to store anything.
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        count = _find_suffix(fetch(prefix), suffix)
    except (OSError, ValueError, http.client.HTTPException) as error:
        return BreachResult(BreachStatus.UNKNOWN, detail=type(error).__name__)
    if count:
        return BreachResult(BreachStatus.FOUND, count=count)
    return BreachResult(BreachStatus.NOT_FOUND)


def _find_suffix(body: str, suffix: str) -> int:
    lines = body.split()
    if not lines:
        raise ValueError("empty reply")
    for line in lines:
        candidate, separator, count = line.partition(":")
        if len(candidate) != 35 or not separator:
            raise ValueError("unexpected reply format")
        if candidate.upper() == suffix:
            return int(count)  # padding rows have a count of 0
    return 0
