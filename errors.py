"""errors.py -- one exception hierarchy for "things the user did wrong".

Every one of these is an *expected* failure that main.py reports as a message,
not a crash. Programmer bugs (TypeError, sqlite3.ProgrammingError) deliberately
do NOT inherit from WalletError, so a real bug can never be swallowed by the
menu's except clause and mistaken for "user typed a bad amount".
"""


class WalletError(Exception):
    """Base class for failures caused by input or by business rules."""


class ValidationError(WalletError):
    """Malformed input: non-integer amount, zero, too many decimal places..."""


class DuplicateUser(WalletError):
    """Username already taken (case-insensitively)."""


class AuthError(WalletError):
    """Unknown username or wrong password -- deliberately the same message."""


class UnknownUser(WalletError):
    """No such account / recipient."""


class InsufficientFunds(WalletError):
    """Balance too low for the requested withdrawal or transfer."""


class SelfTransfer(WalletError):
    """Sender and recipient are the same account."""
