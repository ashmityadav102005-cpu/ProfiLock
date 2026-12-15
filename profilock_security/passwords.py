"""Argon2id password hashing with transparent migration from the legacy PBKDF2 format.

Stored formats
--------------
* Argon2id (current): ``users.password_hash`` holds the full PHC string
  (``$argon2id$v=19$m=...``) which already embeds its own random salt. ``users.salt`` is
  stored as an empty string because the column is NOT NULL in existing databases.
* PBKDF2-HMAC-SHA256, 200,000 iterations (legacy): 64 hex characters in ``password_hash``
  with a 32 hex character salt in ``users.salt``. These still verify, and the caller is told
  to re-hash so the account is upgraded to Argon2id on the next successful login.
"""
import hashlib
import hmac
import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# argon2-cffi's defaults follow RFC 9106's second recommended option (Argon2id, t=3, m=64 MiB, p=4).
_HASHER = PasswordHasher()
_LEGACY_ITERATIONS = 200_000
_LEGACY_HASH = re.compile(r"[0-9a-f]{64}")
_LEGACY_SALT = re.compile(r"[0-9a-f]{32}")
# Verified against for unknown usernames so a missing account costs the same time as a wrong password.
_DUMMY_HASH = _HASHER.hash("profilock-timing-equaliser")

MAX_PASSWORD_LENGTH = 256   # bounds hashing cost for oversized input


def hash_password(password):
    """Return ``(password_hash, salt)`` column values for a new password."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError("Password must be 1-256 characters.")
    return _HASHER.hash(password), ""


def is_legacy(password_hash, salt):
    return bool(_LEGACY_HASH.fullmatch(password_hash or "") and _LEGACY_SALT.fullmatch(salt or ""))


def _legacy_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), _LEGACY_ITERATIONS).hex()


def verify_password(password_hash, salt, password):
    """Return ``(ok, needs_rehash)``. Never raises for malformed stored values."""
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_LENGTH:
        dummy_verify()
        return False, False
    if is_legacy(password_hash, salt):
        return hmac.compare_digest(password_hash, _legacy_digest(password, salt)), True
    try:
        _HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False
    return True, _HASHER.check_needs_rehash(password_hash)


def dummy_verify():
    """Spend the same work as a real verification (used for unknown usernames)."""
    try:
        _HASHER.verify(_DUMMY_HASH, "not-the-password")
    except VerifyMismatchError:
        pass
