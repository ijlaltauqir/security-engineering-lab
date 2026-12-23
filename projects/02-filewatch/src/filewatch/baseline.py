"""Turn a scan into a baseline file on disk."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from filewatch.scan import Entry

FORMAT_VERSION = 1


def build(root: str, entries: list[Entry]) -> dict[str, object]:
    return {
        "format": FORMAT_VERSION,
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "root": root,
        # Fields that do not apply, such as the hash of a symlink, are left out.
        "entries": [
            {key: value for key, value in asdict(entry).items() if value is not None}
            for entry in entries
        ],
    }


def save(document: dict[str, object], output: Path) -> None:
    """Write to a temporary file, then rename it, so a crash never leaves half a baseline."""
    # mkstemp creates the file with mode 0600. A baseline lists every file name and hash.
    fd, temporary = tempfile.mkstemp(dir=output.parent, prefix=".filewatch-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            # json escapes non-ASCII by default, which also keeps names that are not valid UTF-8.
            json.dump(document, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    except BaseException:
        os.unlink(temporary)
        raise
