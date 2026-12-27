"""Everything that can go wrong. No message ever contains a password or a key."""


class VaultError(Exception):
    """Any of the errors below, or a computer without enough memory."""


class UnusablePassword(VaultError):
    """This text cannot be a password at all, or it is not a new one."""


class PromptError(VaultError):
    """The program could not ask for a password safely, or the answer cannot be used."""


class WrongPassword(VaultError):
    """The password does not fit this file."""


class BadVault(VaultError):
    """Not a vault, a damaged or changed vault, or one from a newer version."""


class EntryError(VaultError):
    """The entry is not there, its name is taken, or it has something that is not allowed."""


class StorageError(VaultError):
    """The file could not be read, locked or saved."""
