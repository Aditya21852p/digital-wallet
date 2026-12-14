"""security.py -- password hashing. bcrypt only, no homemade crypto.

Why bcrypt and not sha256:
  * SHA-256 is fast, which is exactly wrong here. A GPU tries billions of
    guesses per second; a fast hash is a liability when the database leaks.
  * bcrypt is deliberately slow (cost factor), and the cost is stored in the
    hash string, so you can raise it later without breaking old hashes.
  * bcrypt generates a random salt per hash and embeds it in the output:

        $2b$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy
         |   |  |                     |
         |   |  +-- 22 char salt ------+-- 31 char digest
         |   +-- cost factor (2^12 rounds)
         +-- algorithm version

    So that single TEXT column is salt + hash + parameters. No salt column,
    no way for them to get out of sync. Two users with the same password get
    completely different hashes.
"""

from errors import ValidationError

import bcrypt

# 12 rounds = 2^12 key expansions, roughly 200-400ms per hash on a modern CPU.
# Slow enough to be painful to brute-force, fast enough for a login form.
BCRYPT_ROUNDS = 12

# bcrypt's design limit. Newer bcrypt releases raise on longer input instead of
# silently truncating, but we check ourselves to give a clear message.
MAX_PASSWORD_BYTES = 72
MIN_PASSWORD_LENGTH = 8


def hash_password(password: str) -> str:
    """Return a fresh, salted bcrypt hash. Store this, never the password."""
    raw = _encode(password)
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    return bcrypt.hashpw(raw, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Constant-time-ish comparison performed by bcrypt itself."""
    try:
        return bcrypt.checkpw(_encode(password), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        # Corrupt or non-bcrypt hash in the row: treat as "wrong password"
        # rather than crashing the login path.
        return False


def _encode(password: str) -> bytes:
    if not isinstance(password, str):
        raise ValidationError("password must be a string")
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValidationError(
            f"password must be at most {MAX_PASSWORD_BYTES} bytes "
            "(bcrypt ignores anything beyond that)"
        )
    return raw
