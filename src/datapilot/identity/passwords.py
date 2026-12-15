"""Versioned, bounded scrypt parameters from the OWASP Password Storage Cheat Sheet."""

import base64
import hashlib
import hmac
import secrets

N, R, P = 2**15, 8, 3
MAXMEM = 64 * 1024 * 1024
PREFIX = "datapilot-scrypt-v1"
MAX_PASSWORD_BYTES = 1024
_DUMMY_SALT = b"datapilot-dummy01"


def _password(password):
    if not isinstance(password, str):
        raise ValueError("invalid password")
    raw = password.encode("utf-8")
    if not 1 <= len(raw) <= MAX_PASSWORD_BYTES:
        raise ValueError("invalid password")
    return raw


def _derive(raw, salt):
    return hashlib.scrypt(raw, salt=salt, n=N, r=R, p=P, maxmem=MAXMEM, dklen=32)


def hash_password(password: str) -> str:
    raw = _password(password)
    if len(password) < 12:
        raise ValueError("password must contain at least 12 characters")
    salt = secrets.token_bytes(16)
    key = _derive(raw, salt)
    return "$".join((PREFIX, salt.hex(), key.hex()))


def verify_password(password: str, encoded: str | None) -> bool:
    """Exactly one KDF for valid, absent, malformed and oversized credential inputs."""
    valid = True
    try:
        raw = _password(password)
    except (ValueError, UnicodeError):
        raw, valid = b"invalid-password", False
    try:
        prefix, salt_hex, key_hex = encoded.split("$")
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(key_hex)
        if prefix != PREFIX or len(salt) != 16 or len(expected) != 32:
            raise ValueError
    except (AttributeError, TypeError, ValueError):
        salt, expected, valid = _DUMMY_SALT, bytes(32), False
    actual = _derive(raw, salt)
    return hmac.compare_digest(actual, expected) and valid


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(raw: str) -> str:
    if not isinstance(raw, str) or len(raw) != 43:
        raise ValueError("invalid credential")
    try:
        decoded = base64.b64decode(raw + "=", altchars=b"-_", validate=True)
    except (ValueError, TypeError):
        raise ValueError("invalid credential") from None
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip("=") != raw:
        raise ValueError("invalid credential")
    return hashlib.sha256(raw.encode("ascii")).hexdigest()
