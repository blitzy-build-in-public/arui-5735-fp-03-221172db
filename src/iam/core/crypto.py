"""AES-256-GCM envelope encryption, hashing and bearer-handle helpers.

This is a leaf module. It imports nothing from ``iam`` and never reads settings: keys
arrive from the caller — ``Settings.key_encryption_key_bytes()`` for private key
material and ``Settings.totp_encryption_key_bytes()`` for TOTP secrets — so key custody
lives in one place and no key is derived or defaulted here.

Nothing in this module logs, prints, or places plaintext or key material into an
exception message, an f-string or a ``repr``.
"""

import base64
import binascii
import hashlib
import hmac
import secrets
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = [
    "ENVELOPE_VERSION",
    "KEY_BYTES",
    "NONCE_BYTES",
    "TAG_BYTES",
    "EnvelopeDecryptionError",
    "constant_time_compare",
    "decrypt",
    "encrypt",
    "random_token",
    "sha1_hex",
    "sha256_digest",
    "sha256_hex",
]

ENVELOPE_VERSION: Final[int] = 1
KEY_BYTES: Final[int] = 32
NONCE_BYTES: Final[int] = 12
TAG_BYTES: Final[int] = 16

# The version byte is both the first byte of the envelope and the AEAD associated data,
# so a downgrade or rewrite of the prefix fails the tag check rather than going unnoticed.
_VERSION_PREFIX: Final[bytes] = bytes([ENVELOPE_VERSION])
_HEADER_BYTES: Final[int] = len(_VERSION_PREFIX) + NONCE_BYTES
_MIN_ENVELOPE_BYTES: Final[int] = _HEADER_BYTES + TAG_BYTES

# 16 bytes is the shortest value that is still a safe bearer handle; the default 32 bytes
# is the plan's 256-bit handle.
_MIN_TOKEN_BYTES: Final[int] = 16

_DECRYPT_FAILURE_MESSAGE: Final[str] = "envelope could not be decrypted"
_KEY_LENGTH_MESSAGE: Final[str] = "key must be 32 bytes"

_URLSAFE_ALPHABET: Final[frozenset[int]] = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


class EnvelopeDecryptionError(Exception):
    """Raised when an envelope cannot be authenticated or decoded.

    Every failure mode — a wrong key, a tampered nonce, ciphertext or tag, a truncated or
    over-long envelope, an unknown version byte, malformed base64 — raises this exception.
    Partial plaintext is never returned, and the message is a fixed string carrying no
    plaintext, key, nonce or ciphertext.
    """

    def __init__(self, message: str = _DECRYPT_FAILURE_MESSAGE) -> None:
        super().__init__(message)


def _require_key(key: bytes) -> None:
    """Reject any AES key that is not exactly 32 bytes."""
    if not isinstance(key, bytes) or len(key) != KEY_BYTES:
        raise ValueError(_KEY_LENGTH_MESSAGE)


def _as_bytes(data: str | bytes) -> bytes:
    """Return ``data`` as bytes, UTF-8 encoding a string input."""
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def _decode_envelope(token: str) -> bytes:
    """Decode a URL-safe envelope token to its raw bytes, or raise on anything malformed.

    The alphabet and length are validated before decoding so that a malformed token raises
    :class:`EnvelopeDecryptionError` rather than letting a decoder error escape.
    """
    if not isinstance(token, str) or not token:
        raise EnvelopeDecryptionError()
    try:
        encoded = token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise EnvelopeDecryptionError() from exc
    if any(byte not in _URLSAFE_ALPHABET for byte in encoded):
        raise EnvelopeDecryptionError()
    if len(encoded) % 4 == 1:
        # No base64 string of length 4n + 1 is valid.
        raise EnvelopeDecryptionError()
    padded = encoded + b"=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except binascii.Error as exc:
        # The alphabet and length checks above already reject anything the decoder can
        # refuse, so this branch is a backstop: a decoder error must never escape.
        raise EnvelopeDecryptionError() from exc
    if len(raw) < _MIN_ENVELOPE_BYTES:
        raise EnvelopeDecryptionError()
    if raw[0] != ENVELOPE_VERSION:
        raise EnvelopeDecryptionError()
    return raw


def encrypt(plaintext: bytes | str, key: bytes) -> str:
    """Seal ``plaintext`` under ``key`` and return the envelope as a URL-safe token.

    A string plaintext is UTF-8 encoded; an empty plaintext is allowed. Each call draws a
    fresh 12-byte nonce, so two envelopes of the same plaintext under the same key always
    differ. The returned string is ``base64url(version || nonce || ciphertext || tag)``
    with the padding stripped: it is safe in a ``TEXT`` column and in JSON.

    Args:
        plaintext: The secret bytes or string to seal.
        key: Exactly 32 bytes (AES-256).

    Raises:
        ValueError: If ``key`` is not exactly 32 bytes.
    """
    _require_key(key)
    data = _as_bytes(plaintext)
    nonce = secrets.token_bytes(NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, data, _VERSION_PREFIX)
    return base64.urlsafe_b64encode(_VERSION_PREFIX + nonce + sealed).decode("ascii").rstrip("=")


def decrypt(token: str, key: bytes) -> bytes:
    """Open an envelope produced by :func:`encrypt` and return its plaintext bytes.

    Args:
        token: The URL-safe envelope token shaped by :func:`encrypt`.
        key: Exactly 32 bytes, the key the envelope was sealed under.

    Returns:
        The original plaintext bytes (``b""`` only when that is what was encrypted).

    Raises:
        ValueError: If ``key`` is not exactly 32 bytes.
        EnvelopeDecryptionError: If the envelope is malformed, was sealed under another
            key, or was altered in any byte. No partial plaintext is returned.
    """
    _require_key(key)
    raw = _decode_envelope(token)
    nonce = raw[len(_VERSION_PREFIX) : _HEADER_BYTES]
    sealed = raw[_HEADER_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, sealed, _VERSION_PREFIX)
    except InvalidTag as exc:
        raise EnvelopeDecryptionError() from exc


def sha256_hex(data: str | bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``.

    Used for refresh-token and magic-link token hashes, client-secret hashes, recovery-code
    hashes, the ``kid`` derivation in ``core/keys.py``, the audit hash chain in
    ``audit/service.py`` and the Redis key subjects in ``core/ratelimit.py``.
    """
    return hashlib.sha256(_as_bytes(data)).hexdigest()


def sha256_digest(data: str | bytes) -> bytes:
    """Return the raw 32-byte SHA-256 digest of ``data``.

    Needed where the digest is not hex-encoded, notably the ``at_hash`` claim of
    ``tokens/id_token.py``: the left 128 bits of SHA-256 over the access token.
    """
    return hashlib.sha256(_as_bytes(data)).digest()


def sha1_hex(data: str | bytes) -> str:
    """Return the lowercase hex SHA-1 digest of ``data``.

    This exists for exactly one purpose: the five-hex-character prefix of the password's
    SHA-1 that the HaveIBeenPwned Pwned Passwords range API is queried with, so the
    password itself never leaves the process. SHA-1 is never used for a signature, a
    digest of a document, or any integrity check in this product; every SAML signature
    and digest position rejects it in favour of SHA-256.
    """
    # Non-security use (a k-anonymity range prefix), stated so a FIPS-enabled runtime
    # does not refuse the call.
    return hashlib.sha1(_as_bytes(data), usedforsecurity=False).hexdigest()


def random_token(nbytes: int = 32) -> str:
    """Return a URL-safe random bearer handle of ``nbytes`` bytes of entropy.

    The default 32 bytes is the 256-bit handle used for refresh tokens, authorization
    codes, magic links, MFA tokens and pending-authorization handles; a larger value is
    allowed where more entropy is wanted, such as a 64-byte client secret.

    The returned string is a secret: it is never logged and never placed in an audit
    metadata field.

    Raises:
        ValueError: If ``nbytes`` is below 16, too short to be a safe bearer handle.
    """
    if nbytes < _MIN_TOKEN_BYTES:
        raise ValueError("nbytes must be at least 16")
    return secrets.token_urlsafe(nbytes)


def constant_time_compare(a: str | bytes, b: str | bytes) -> bool:
    """Compare two secrets without leaking where they differ.

    Use this for token hashes, client secrets, CSRF values and any other secret; ``==`` on
    a secret is forbidden. Strings are UTF-8 encoded first, so non-ASCII input compares
    rather than raising ``TypeError``. Returns ``False`` when the lengths differ.
    """
    left = _as_bytes(a)
    right = _as_bytes(b)
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)
