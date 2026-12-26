"""Everything that can go wrong. No message ever contains a password or a key."""


class VaultError(Exception):
    """Any of the errors below, or a computer without enough memory."""


class UnusablePassword(VaultError):
    """This text cannot be a password at all."""


class WrongPassword(VaultError):
    """The password does not fit this file."""


class BadVault(VaultError):
    """Not a vault, a damaged or changed vault, or one from a newer version."""
