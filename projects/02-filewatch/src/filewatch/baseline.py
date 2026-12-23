"""Turn a scan into a signed baseline file, and read it back."""

from __future__ import annotations

import errno
import json
import os
import tempfile
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from filewatch.files import read_limited
from filewatch.scan import Entry
from filewatch.signing import seal, unseal

# About a million files. The whole baseline is held in memory to check its signature.
MAX_BASELINE_BYTES = 300_000_000


def build(root: str, entries: list[Entry]) -> dict[str, Any]:
    return {
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "root": root,
        # Fields that do not apply, such as the hash of a symlink, are left out.
        "entries": [
            {key: value for key, value in asdict(entry).items() if value is not None}
            for entry in entries
        ],
    }


def save(document: dict[str, Any], output: Path, key: bytes) -> None:
    """Write to a temporary file, then rename it, so a crash never leaves half a baseline."""
    # json escapes non-ASCII by default, which also keeps names that are not valid UTF-8.
    sealed = seal(json.dumps(document, indent=2).encode("ascii") + b"\n", key)
    if len(sealed) > MAX_BASELINE_BYTES:
        raise OSError(errno.EFBIG, "Baseline too large to be read back")
    # mkstemp creates the file with mode 0600. A baseline lists every file name and hash.
    fd, temporary = tempfile.mkstemp(dir=output.parent, prefix=".filewatch-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(sealed)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    except BaseException:
        os.unlink(temporary)
        raise


def load(path: Path, key: bytes) -> dict[str, Any]:
    """Raises OSError if it cannot be read, UntrustedBaseline if the signature is wrong."""
    sealed, _ = read_limited(path, MAX_BASELINE_BYTES)
    # The signature is checked first. The JSON parser never sees bytes an attacker wrote.
    return json.loads(unseal(sealed, key))
