"""Write the result as SARIF 2.1.0, the format that GitHub and many editors read.

SARIF has fields for the line with the problem, the lines around it, and where the problem ends.
All of them stay empty, because this file is uploaded and stored. The first two would hold the
secret, and the last one would say how long it is.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Sequence
from urllib.parse import quote

from secretsniff import __version__
from secretsniff.engine import Finding
from secretsniff.places import COMMIT_MESSAGE, FILE_NAME, Place
from secretsniff.rules import Rule

_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
_PROJECT = (
    "https://github.com/ijlaltauqir/security-engineering-lab/tree/main/projects/04-secretsniff"
)
_HELP = (
    "Replace this secret at the service that gave it out. Deleting the line is not enough, "
    "because Git keeps every old version."
)


def to_sarif(
    results: Iterable[tuple[Place, Finding]],
    rules: Iterable[Rule],
    problems: Sequence[tuple[str, str]],
    summary: str,
    exit_code: int,
) -> str:
    run = {
        "tool": {
            "driver": {
                "name": "secretsniff",
                "version": __version__,
                "informationUri": _PROJECT,
                "rules": [
                    {
                        "id": rule.id,
                        "shortDescription": {"text": rule.description},
                        "fullDescription": {
                            "text": f"{rule.description}. The file has a real one, "
                            "or an example that looks like one."
                        },
                        "help": {"text": _HELP},
                    }
                    for rule in rules
                ],
            }
        },
        # Who reads this file later has no terminal and no exit code. So it must say itself if
        # something was not scanned.
        "invocations": [
            {
                "executionSuccessful": not problems,
                "exitCode": exit_code,
                "toolExecutionNotifications": [
                    *(_problem(path, reason) for path, reason in problems),
                    {"level": "note", "message": {"text": summary}},
                ],
            }
        ],
        "columnKind": "unicodeCodePoints",  # as Python counts. The other choice is UTF-16
        "results": [_result(place, found) for place, found in results],
    }
    return json.dumps({"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)


def _result(place: Place, found: Finding) -> dict[str, object]:
    region = {"startLine": found.line, "startColumn": found.column}
    text = f"{found.rule.description}."
    if place.part == FILE_NAME:
        region = {"startLine": 1}  # GitHub does not show a result without a line
        text += " It is in the name of this file."
    elif place.part == COMMIT_MESSAGE:
        text += " It is in the message of this commit."
    if place.commit:
        text += f" Commit {place.commit} added it."
    return {
        "ruleId": found.rule.id,
        "level": "error",
        "message": {"text": text},
        "locations": [{"physicalLocation": {**_file(place.path), "region": region}}],
    }


def _problem(path: str, reason: str) -> dict[str, object]:
    return {
        "level": "error",
        # A viewer turns [text](address) into a link, and Git repeats file names in its messages.
        "message": {"text": f"Not scanned: {reason}".replace("](", "] (")},
        "locations": [{"physicalLocation": _file(path)}],
    }


def _file(path: str) -> dict[str, object]:
    """Write a path as a URI. This escapes every special character in a file name."""
    path = os.path.normpath(path)  # ./a.py is a.py, because GitHub compares it with its own list
    start = "file://" if os.path.isabs(path) else ""
    return {"artifactLocation": {"uri": start + quote(os.fsencode(path))}}
