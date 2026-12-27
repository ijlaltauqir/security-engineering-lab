"""What is inside the vault: names, and an entry for each name.

It is JSON, and it only exists in memory. On the disk it is always encrypted:

    {"entries": {"mail": {"password": "...", "username": "...", "url": "", "note": ""}}}
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any

from vaultlite.errors import BadVault, EntryError

# Control characters, line breaks, and characters that turn the direction of the text.
# In a list they could hide a line or make one entry look like another. This is a fixed
# list on purpose: str.isprintable() knows more characters in every new Python, so an old
# Python would refuse a whole vault because of one new emoji.
UNSAFE_IN_A_LINE = re.compile("[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]")


@dataclass(frozen=True)
class Entry:
    # repr=False: a debug print or a crash report must not show these two.
    password: str = field(repr=False)
    username: str = ""
    url: str = ""
    note: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        for label, value in vars(self).items():
            _refuse_other_than_text(label, value)
        # The password is never changed here, not even a space at the end. The website
        # wants exactly what the user chose.
        if not self.password:
            raise EntryError("the password is empty")
        refuse_unsafe_line("username", self.username)
        refuse_unsafe_line("url", self.url)


def clean_name(name: str) -> str:
    """Return the one form in which this name is stored and searched."""
    _refuse_other_than_text("name", name)
    # An "é" can be stored in two ways. Without NFC, there could be two entries that
    # look the same, or an entry that cannot be found from another computer.
    name = unicodedata.normalize("NFC", name).strip()
    if not name:
        raise EntryError("the name is empty")
    refuse_unsafe_line("name", name)
    return name


def encode(entries: dict[str, Entry]) -> bytes:
    document = {"entries": {name: asdict(entry) for name, entry in entries.items()}}
    return json.dumps(document, ensure_ascii=False).encode("utf-8")


def decode(content: bytes) -> dict[str, Entry]:
    """Read what ``encode`` wrote. Anything unknown is an error.

    To ignore an unknown field would be dangerous: the next save would delete it.
    """
    try:
        document = json.loads(content.decode("utf-8"), object_pairs_hook=_no_name_twice)
        if set(document) != {"entries"}:
            raise ValueError("unknown content")
        found = document["entries"]
        entries = {clean_name(name): Entry(**fields) for name, fields in found.items()}
        if len(entries) != len(found):
            raise ValueError("two names are the same after cleaning")
    except (ValueError, TypeError, AttributeError, RecursionError, EntryError):
        # The reason is left out, because it could quote the content.
        raise BadVault(
            "the password is right, but this program does not understand the content"
        ) from None
    return entries


def refuse_unsafe_line(label: str, value: str) -> None:
    """Raise an error if this text is dangerous in a list or in a message."""
    _refuse_other_than_text(label, value)
    if UNSAFE_IN_A_LINE.search(value):
        raise EntryError(f"the {label} has a line break or an invisible control character")


def _no_name_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # Normally, json keeps the last one and drops the others without a word.
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("a name is there twice")
    return result


def _refuse_other_than_text(label: str, value: Any) -> None:
    try:
        value.encode("utf-8")
    except (AttributeError, UnicodeEncodeError):
        # A number from a strange file, or half a character from a broken terminal.
        raise EntryError(f"the {label} is not text") from None
