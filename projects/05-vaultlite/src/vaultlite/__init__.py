"""vaultlite: an encrypted password vault."""

from vaultlite.container import seal, unseal
from vaultlite.entries import Entry
from vaultlite.generator import generate
from vaultlite.vault import add, change_master, copy, create, delete, get, names, upgrade

__version__ = "0.1.0"
__all__ = [
    "Entry",
    "add",
    "change_master",
    "copy",
    "create",
    "delete",
    "generate",
    "get",
    "names",
    "seal",
    "unseal",
    "upgrade",
]
