"""vaultlite: an encrypted password vault."""

from vaultlite.container import seal, unseal
from vaultlite.entries import Entry
from vaultlite.vault import add, create, delete, get, names

__version__ = "0.1.0"
__all__ = ["Entry", "add", "create", "delete", "get", "names", "seal", "unseal"]
