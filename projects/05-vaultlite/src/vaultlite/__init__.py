"""vaultlite: an encrypted password vault."""

from vaultlite.container import seal, unseal
from vaultlite.entries import Entry
from vaultlite.generator import generate
from vaultlite.vault import add, create, delete, get, names

__version__ = "0.1.0"
__all__ = ["Entry", "add", "create", "delete", "generate", "get", "names", "seal", "unseal"]
