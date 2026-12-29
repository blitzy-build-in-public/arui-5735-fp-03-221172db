"""Unit tests for ``src/iam/core/crypto.py``: the AES-256-GCM envelope, digests and handles.

The unit under test is the leaf utility module that owns envelope encryption, the SHA-256
and SHA-1 hex helpers, the random bearer handle and the constant-time comparison. These
tests serve the plan row for ``tests/unit/test_crypto.py`` in §0.13.1 (envelope encryption
round trip) and the §0.16.2 coverage floor of 85% over ``src/iam``.

Every helper is a pure synchronous function, so this module requests no fixture and needs
no PostgreSQL, Redis, network or environment variable. Keys are derived at run time from a
domain-separated label so no credential-shaped literal sits in the source (plan §0.11), and
every assertion is made against ``hashlib``, the module's own constants or the documented
envelope layout rather than a hand-copied value.

The application clock is deliberately not exercised here: ``iam.core.clock`` is one call to
``datetime.now`` whose contract is that freezing it freezes the whole suite, so the tests of
§0.7 that freeze the clock for token lifetimes, lockout, password age and key rotation are
what cover it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

import pytest

from iam.core import crypto
from iam.core.crypto import (
    ENVELOPE_VERSION,
    KEY_BYTES,
    NONCE_BYTES,
    TAG_BYTES,
    EnvelopeDecryptionError,
)

_URLSAFE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

# A bearer handle is drawn from the URL-safe alphabet: no padding, no "+", no "/", no space.
_URLSAFE_PATTERN = re.compile(r"\A[A-Za-z0-9_-]+\Z")

# Header layout: one version byte followed by the 12-byte nonce; ciphertext and tag follow.
_HEADER_BYTES = 1 + NONCE_BYTES

# ``secrets.token_urlsafe`` encodes 3 bytes as 4 characters, so the 32-byte default is 43.
_DEFAULT_TOKEN_CHARS = 43


def _key(label: str = "primary") -> bytes:
    """Return a deterministic 32-byte AES key derived from a label."""
    return hashlib.sha256(f"unit-test-key:{label}".encode()).digest()


def _raw(token: str) -> bytes:
    """Decode an unpadded base64url envelope token back to its raw bytes."""
    return base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))


def _encode(raw: bytes) -> str:
    """Encode raw envelope bytes as an unpadded base64url token."""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def test_envelope_constants_match_aes_256_gcm():
    assert ENVELOPE_VERSION == 1
    assert KEY_BYTES == 32
    assert NONCE_BYTES == 12
    assert TAG_BYTES == 16


@pytest.mark.parametrize(
    ("plaintext", "expected"),
    [
        pytest.param(b"", b"", id="empty-bytes"),
        pytest.param("", b"", id="empty-str"),
        pytest.param(b"sealed-bytes", b"sealed-bytes", id="ascii-bytes"),
        pytest.param(bytes(range(256)), bytes(range(256)), id="every-byte-value"),
        pytest.param("sealed str", b"sealed str", id="ascii-str"),
        pytest.param("pässwörd-✓", "pässwörd-✓".encode(), id="non-ascii-str"),
        pytest.param("x" * 4096, b"x" * 4096, id="long-str"),
    ],
)
def test_encrypt_decrypt_round_trip(plaintext: bytes | str, expected: bytes) -> None:
    key = _key()
    token = crypto.encrypt(plaintext, key)
    assert isinstance(token, str)
    opened = crypto.decrypt(token, key)
    assert isinstance(opened, bytes)
    assert opened == expected


def test_two_envelopes_of_the_same_plaintext_differ() -> None:
    key = _key()
    first = crypto.encrypt("identical plaintext", key)
    second = crypto.encrypt("identical plaintext", key)
    assert first != second
    assert _raw(first)[1:_HEADER_BYTES] != _raw(second)[1:_HEADER_BYTES]


def test_each_encrypt_draws_a_fresh_nonce() -> None:
    key = _key()
    nonces = {_raw(crypto.encrypt(b"same", key))[1:_HEADER_BYTES] for _ in range(64)}
    assert len(nonces) == 64
    assert all(len(nonce) == NONCE_BYTES for nonce in nonces)


@pytest.mark.parametrize("plaintext_length", [0, 1, 15, 16, 31, 32, 100])
def test_envelope_is_version_nonce_ciphertext_and_tag(plaintext_length: int) -> None:
    raw = _raw(crypto.encrypt(b"\xab" * plaintext_length, _key()))
    assert raw[0] == ENVELOPE_VERSION
    assert len(raw) == 1 + NONCE_BYTES + plaintext_length + TAG_BYTES


def test_envelope_is_canonical_unpadded_base64url() -> None:
    token = crypto.encrypt("safe in a TEXT column and in JSON", _key())
    assert isinstance(token, str)
    assert token
    assert set(token) <= _URLSAFE_CHARS
    assert "=" not in token
    assert "+" not in token
    assert "/" not in token
    assert len(token) % 4 != 1
    assert _encode(_raw(token)) == token


def test_decrypt_with_a_wrong_key_raises_envelope_decryption_error() -> None:
    token = crypto.encrypt("sealed under the primary key", _key("primary"))
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(token, _key("secondary"))


@pytest.mark.parametrize("region", ["nonce", "ciphertext", "tag"])
def test_decrypt_rejects_every_tampered_byte(region: str) -> None:
    key = _key()
    plaintext = b"twelve-bytes"
    raw = _raw(crypto.encrypt(plaintext, key))
    spans = {
        "nonce": (1, _HEADER_BYTES),
        "ciphertext": (_HEADER_BYTES, _HEADER_BYTES + len(plaintext)),
        "tag": (_HEADER_BYTES + len(plaintext), len(raw)),
    }
    start, end = spans[region]
    for index in range(start, end):
        tampered = bytearray(raw)
        tampered[index] ^= 0x01
        with pytest.raises(EnvelopeDecryptionError):
            crypto.decrypt(_encode(bytes(tampered)), key)


@pytest.mark.parametrize("version", [0, 2, 3, 255])
def test_decrypt_rejects_an_unknown_version_byte(version: int) -> None:
    key = _key()
    raw = bytearray(_raw(crypto.encrypt("versioned", key)))
    raw[0] = version
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(_encode(bytes(raw)), key)


@pytest.mark.parametrize("raw_length", [1, 2, NONCE_BYTES, _HEADER_BYTES, _HEADER_BYTES + 15])
def test_decrypt_rejects_a_truncated_envelope(raw_length: int) -> None:
    key = _key()
    raw = _raw(crypto.encrypt("truncated", key))
    assert raw_length < len(raw)
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(_encode(raw[:raw_length]), key)


@pytest.mark.parametrize("dropped_chars", [1, 2, 3, 4, 12, 20])
def test_decrypt_rejects_a_token_truncated_in_transit(dropped_chars: int) -> None:
    key = _key()
    token = crypto.encrypt("truncated in transit", key)
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(token[:-dropped_chars], key)


def test_decrypt_rejects_an_over_long_envelope() -> None:
    key = _key()
    raw = _raw(crypto.encrypt("extended", key))
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(_encode(raw + b"\x00"), key)


def test_a_decoder_error_never_escapes_decrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    key = _key()
    token = crypto.encrypt("decoder backstop", key)

    def _raise(*args: object, **kwargs: object) -> bytes:
        raise binascii.Error("simulated decoder failure")

    monkeypatch.setattr(base64, "urlsafe_b64decode", _raise)
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(token, key)


@pytest.mark.parametrize("character", ["!", "+", "/", "=", " ", "*", ".", "~", "\n"])
@pytest.mark.parametrize("position", ["middle", "end"])
def test_decrypt_rejects_characters_outside_the_urlsafe_alphabet(
    character: str, position: str
) -> None:
    key = _key()
    token = crypto.encrypt("base64url only", key)
    if position == "middle":
        crafted = token[: len(token) // 2] + character + token[len(token) // 2 + 1 :]
    else:
        crafted = token + character
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(crafted, key)


@pytest.mark.parametrize("character", ["é", "ü", "✓", "\u00ff", "０"])
def test_decrypt_rejects_non_ascii_input(character: str) -> None:
    key = _key()
    token = crypto.encrypt("ascii envelope", key)
    for crafted in (character + token[1:], token + character):
        with pytest.raises(EnvelopeDecryptionError):
            crypto.decrypt(crafted, key)


def test_decrypt_rejects_a_token_of_impossible_base64_length() -> None:
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt("A" * 9, _key())


def test_decrypt_rejects_an_empty_token() -> None:
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt("", _key())


@pytest.mark.parametrize(
    "token",
    [
        pytest.param(None, id="none"),
        pytest.param(b"bytes-are-not-a-token", id="bytes"),
        pytest.param(12345, id="integer"),
        pytest.param([], id="list"),
    ],
)
def test_decrypt_rejects_a_token_that_is_not_a_string(token: object) -> None:
    with pytest.raises(EnvelopeDecryptionError):
        crypto.decrypt(token, _key())  # type: ignore[arg-type]


@pytest.mark.parametrize("length", [0, 1, 16, KEY_BYTES - 1, KEY_BYTES + 1, 64, 128])
def test_encrypt_and_decrypt_reject_a_key_of_the_wrong_length(length: int) -> None:
    key = b"k" * length
    with pytest.raises(ValueError):
        crypto.encrypt("plaintext", key)
    with pytest.raises(ValueError):
        crypto.decrypt(crypto.encrypt("plaintext", _key()), key)


@pytest.mark.parametrize(
    "bad_key",
    [
        pytest.param("k" * KEY_BYTES, id="str"),
        pytest.param(bytearray(KEY_BYTES), id="bytearray"),
        pytest.param(memoryview(b"k" * KEY_BYTES), id="memoryview"),
        pytest.param([107] * KEY_BYTES, id="list"),
        pytest.param(None, id="none"),
    ],
)
def test_encrypt_and_decrypt_reject_a_non_bytes_key(bad_key: object) -> None:
    with pytest.raises(ValueError):
        crypto.encrypt("plaintext", bad_key)  # type: ignore[arg-type]
    token = crypto.encrypt("plaintext", _key())
    with pytest.raises(ValueError):
        crypto.decrypt(token, bad_key)  # type: ignore[arg-type]


_HASH_INPUTS = [
    pytest.param("", b"", id="empty-str"),
    pytest.param(b"", b"", id="empty-bytes"),
    pytest.param("password", b"password", id="ascii-str"),
    pytest.param(b"password", b"password", id="ascii-bytes"),
    pytest.param("pässwörd", "pässwörd".encode(), id="non-ascii-str"),
    pytest.param(bytes(range(256)), bytes(range(256)), id="every-byte-value"),
    pytest.param("x" * 1000, b"x" * 1000, id="long-str"),
]


@pytest.mark.parametrize(("data", "raw"), _HASH_INPUTS)
def test_sha256_hex_matches_hashlib(data: bytes | str, raw: bytes) -> None:
    digest = crypto.sha256_hex(data)
    assert digest == hashlib.sha256(raw).hexdigest()
    assert digest == digest.lower()
    assert len(digest) == 64
    assert digest == crypto.sha256_hex(raw)


@pytest.mark.parametrize(("data", "raw"), _HASH_INPUTS)
def test_sha256_digest_matches_hashlib(data: bytes | str, raw: bytes) -> None:
    digest = crypto.sha256_digest(data)
    assert digest == hashlib.sha256(raw).digest()
    assert len(digest) == 32
    assert digest.hex() == crypto.sha256_hex(data)


@pytest.mark.parametrize(("data", "raw"), _HASH_INPUTS)
def test_sha1_hex_matches_hashlib(data: bytes | str, raw: bytes) -> None:
    digest = crypto.sha1_hex(data)
    assert digest == hashlib.sha1(raw).hexdigest()
    assert digest == digest.lower()
    assert len(digest) == 40
    assert digest == crypto.sha1_hex(raw)


def test_sha1_hex_prefix_feeds_the_breach_lookup() -> None:
    digest = crypto.sha1_hex("range-prefix-subject")
    prefix = digest[:5]
    assert len(prefix) == 5
    assert set(prefix) <= set("0123456789abcdef")


def test_random_token_defaults_to_a_256_bit_handle() -> None:
    token = crypto.random_token()
    assert isinstance(token, str)
    assert len(token) == _DEFAULT_TOKEN_CHARS
    assert _URLSAFE_PATTERN.fullmatch(token)
    assert not set(token) & set("=+/")
    assert token == token.strip()
    assert len(_raw(token)) == 32
    assert len(token) == len(crypto.random_token(32))


@pytest.mark.parametrize("nbytes", [16, 32, 64, 128])
def test_random_token_returns_the_requested_entropy(nbytes: int) -> None:
    token = crypto.random_token(nbytes)
    assert _URLSAFE_PATTERN.fullmatch(token)
    assert len(_raw(token)) == nbytes
    assert len(token) == len(base64.urlsafe_b64encode(b"\x00" * nbytes).rstrip(b"="))


def test_random_token_has_no_upper_cap_on_the_requested_entropy() -> None:
    token = crypto.random_token(1024)
    assert _URLSAFE_PATTERN.fullmatch(token)
    assert len(_raw(token)) == 1024


def test_random_token_never_repeats() -> None:
    tokens = {crypto.random_token() for _ in range(100)}
    assert len(tokens) == 100


@pytest.mark.parametrize("nbytes", [15, 8, 1, 0, -1])
def test_random_token_rejects_fewer_than_16_bytes(nbytes: int) -> None:
    with pytest.raises(ValueError):
        crypto.random_token(nbytes)


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        pytest.param("compare-value", "compare-value", True, id="equal-str"),
        pytest.param(b"compare-value", b"compare-value", True, id="equal-bytes"),
        pytest.param("compare-value", "compare-valuf", False, id="unequal-str"),
        pytest.param(b"compare-value", b"compare-valuf", False, id="unequal-bytes"),
        pytest.param("compare-value", "compare-values", False, id="longer-right"),
        pytest.param("compare-values", "compare-value", False, id="longer-left"),
        pytest.param("", "", True, id="empty-str"),
        pytest.param(b"", b"", True, id="empty-bytes"),
        pytest.param("pässwörd", "pässwörd", True, id="non-ascii-equal"),
        pytest.param("pässwörd", "pässwöre", False, id="non-ascii-unequal"),
        pytest.param("pässwörd", "pässwörd!", False, id="non-ascii-different-length"),
        pytest.param("pässwörd", "pässwörd".encode(), True, id="non-ascii-str-and-bytes"),
        pytest.param(b"\xc3\xa4", b"\xc3\xa5", False, id="non-ascii-bytes"),
    ],
)
def test_constant_time_compare(left: bytes | str, right: bytes | str, expected: bool) -> None:
    assert crypto.constant_time_compare(left, right) is expected


def test_every_decryption_failure_raises_one_fixed_error_carrying_no_secret() -> None:
    """Each failure mode is indistinguishable to a caller and leaks nothing it was given."""
    assert issubclass(EnvelopeDecryptionError, Exception)
    key = _key()
    plaintext = "plaintext that must never surface"
    token = crypto.encrypt(plaintext, key)
    raw = _raw(token)
    failures = {
        "wrong-key": lambda: crypto.decrypt(token, _key("secondary")),
        "tampered-tag": lambda: crypto.decrypt(_encode(raw[:-1] + bytes([raw[-1] ^ 0x01])), key),
        "tampered-nonce": lambda: crypto.decrypt(
            _encode(raw[:1] + bytes([raw[1] ^ 0x01]) + raw[2:]), key
        ),
        "truncated": lambda: crypto.decrypt(_encode(raw[:28]), key),
        "unknown-version": lambda: crypto.decrypt(_encode(bytes([9]) + raw[1:]), key),
        "malformed": lambda: crypto.decrypt("not+base64url", key),
    }
    default_message = str(EnvelopeDecryptionError())
    assert default_message
    messages: set[str] = set()
    for label, attempt in failures.items():
        with pytest.raises(EnvelopeDecryptionError) as excinfo:
            attempt()
        message = str(excinfo.value)
        messages.add(message)
        assert message == default_message, label
        assert excinfo.value.args == (default_message,), label
        assert plaintext not in message, label
        assert key.hex() not in message, label
        assert token not in message, label
    assert messages == {default_message}
