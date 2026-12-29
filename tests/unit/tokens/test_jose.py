"""Unit tests for the python-jose wrapper, the product's only JOSE boundary.

These tests are pure: no database, no Redis, no network. Key pairs are generated at run
time with ``cryptography`` — python-jose 3.5.0 cannot generate them — and every signed token
is built from a generated key, so no credential-shaped literal sits in the source.

The tests pin the guarantees ``src/iam/tokens/jose.py`` makes (AAP §0.4.4, §0.7.13): RS256 is
the only algorithm accepted, the verification key is resolved only by the token's ``kid`` and
is always an RSA public key of at least 2048 bits, and ``exp``, ``iat``, ``iss`` and ``aud``
are required on every decode.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from jose import jwt as jose_jwt
from jose.exceptions import JWSError

from iam.tokens import jose as jose_module
from iam.tokens.jose import (
    ALLOWED_ALGORITHMS,
    RS256,
    JoseError,
    JoseExpiredError,
    decode_jwt,
    encode_jwt,
    jwk_from_public_key,
)

ISSUER = "https://iam.example.test"
AUDIENCE = "iam-api"
KID = "key-2026-01"
JOSE_HEADER: dict[str, Any] = {"alg": "RS256", "typ": "JWT", "kid": KID}

# A plain string offered as key material: the HMAC-secret shape the wrapper must never accept.
HMAC_SECRET = "unit-test-shared-secret"


def _b64url(octets: bytes) -> str:
    """Encode octets as unpadded base64url, as RFC 7518 §6.3 and JOSE headers require."""
    return base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii")


def _b64url_int(value: int) -> str:
    """Encode a non-negative integer as unpadded base64url big-endian octets."""
    return _b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def _b64url_int_value(segment: str) -> int:
    """Decode an unpadded base64url unsigned integer back to an ``int``."""
    octets = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    return int.from_bytes(octets, "big")


def _public_pem(key: Any, *, pkcs1: bool = False) -> bytes:
    """Return the PEM encoding of a public key, SPKI by default or PKCS#1 on request."""
    fmt = (
        serialization.PublicFormat.PKCS1
        if pkcs1
        else serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return key.public_bytes(serialization.Encoding.PEM, fmt)


def _private_pem(key: Any, *, pkcs1: bool = False) -> bytes:
    """Return an unencrypted PEM encoding of a private key, PKCS#8 by default."""
    fmt = (
        serialization.PrivateFormat.TraditionalOpenSSL
        if pkcs1
        else serialization.PrivateFormat.PKCS8
    )
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())


def _self_signed_certificate_pem(key: Any) -> bytes:
    """Return a self-signed certificate PEM for ``key``, a shape that is not a public key."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iam-test")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


# Key material generated once per module: the 2048-bit pair the product signs with, a second
# pair to prove a signature from another key is refused, a 1024-bit pair to prove the minimum
# modulus is enforced, and an EC key to prove a non-RSA key is never accepted.
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SMALL_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)
EC_KEY = ec.generate_private_key(ec.SECP256R1())

RSA_PUBLIC_KEY = RSA_KEY.public_key()
SMALL_RSA_PUBLIC_KEY = SMALL_RSA_KEY.public_key()
EC_PUBLIC_KEY = EC_KEY.public_key()

PUBLIC_PEM_BYTES = _public_pem(RSA_PUBLIC_KEY)
PUBLIC_PEM = PUBLIC_PEM_BYTES.decode("ascii")
PKCS1_PUBLIC_PEM = _public_pem(RSA_PUBLIC_KEY, pkcs1=True).decode("ascii")
DER_BLOB = RSA_PUBLIC_KEY.public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
)
PRIVATE_PEM_BYTES = _private_pem(RSA_KEY)
PRIVATE_PEM = PRIVATE_PEM_BYTES.decode("ascii")
PKCS1_PRIVATE_PEM = _private_pem(RSA_KEY, pkcs1=True).decode("ascii")
SMALL_RSA_PUBLIC_PEM = _public_pem(SMALL_RSA_PUBLIC_KEY).decode("ascii")
SMALL_RSA_PRIVATE_PEM = _private_pem(SMALL_RSA_KEY).decode("ascii")
EC_PUBLIC_PEM = _public_pem(EC_PUBLIC_KEY).decode("ascii")
EC_PRIVATE_PEM = _private_pem(EC_KEY).decode("ascii")
CERT_PEM = _self_signed_certificate_pem(RSA_KEY).decode("ascii")

# PEMs whose header is on the allowlist but whose body no parser can read: they pass the
# header check and must be refused by the parse step instead.
GARBAGE_PUBLIC_PEM = "-----BEGIN PUBLIC KEY-----\nnot-a-key\n-----END PUBLIC KEY-----\n"
GARBAGE_PRIVATE_PEM = "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n"

RSA_NUMBERS = RSA_PUBLIC_KEY.public_numbers()
SMALL_RSA_NUMBERS = SMALL_RSA_PUBLIC_KEY.public_numbers()
EC_NUMBERS = EC_PUBLIC_KEY.public_numbers()

RSA_JWK: dict[str, str] = {
    "kty": "RSA",
    "n": _b64url_int(RSA_NUMBERS.n),
    "e": _b64url_int(RSA_NUMBERS.e),
}
SMALL_RSA_JWK: dict[str, str] = {
    "kty": "RSA",
    "n": _b64url_int(SMALL_RSA_NUMBERS.n),
    "e": _b64url_int(SMALL_RSA_NUMBERS.e),
}
EC_JWK: dict[str, str] = {
    "kty": "EC",
    "crv": "P-256",
    "x": _b64url_int(EC_NUMBERS.x),
    "y": _b64url_int(EC_NUMBERS.y),
}

# A NumericDate comfortably in the past, for a token that is already valid.
PAST = int(datetime.now(UTC).timestamp()) - 3600


def _now() -> int:
    """Return the current UTC time as an integer NumericDate."""
    return int(datetime.now(UTC).timestamp())


def _claims(**overrides: Any) -> dict[str, Any]:
    """Return a valid claim set for this issuer, with any overrides applied."""
    now = _now()
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "sub": "user-1",
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + 900,
    }
    claims.update(overrides)
    return claims


def _claims_without(*names: str, **overrides: Any) -> dict[str, Any]:
    """Return a valid claim set with the named claims removed."""
    claims = _claims(**overrides)
    for name in names:
        claims.pop(name, None)
    return claims


def _signed_token(
    header: Mapping[str, Any],
    claims: Mapping[str, Any],
    *,
    key: rsa.RSAPrivateKey = RSA_KEY,
) -> str:
    """Sign ``claims`` with RSA-SHA256 under exactly the JOSE header the test names.

    Signing with the cryptography key directly lets a test put any header it needs — no
    ``typ``, a non-string ``kid``, no ``alg`` — on a token whose signature is otherwise
    valid, so every refusal is attributable to the header alone.
    """
    header_segment = _b64url(json.dumps(dict(header), separators=(",", ":")).encode("utf-8"))
    payload_segment = _b64url(json.dumps(dict(claims), separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_segment}.{payload_segment}.{_b64url(signature)}"


def _valid_token(claims: Mapping[str, Any] | None = None) -> str:
    """Return a token this issuer signs, valid against :func:`_decode`'s defaults."""
    return _signed_token(JOSE_HEADER, _claims() if claims is None else claims)


def _unsecured_token(header: Mapping[str, Any], claims: Mapping[str, Any]) -> str:
    """Return an ``alg=none`` token: a well-formed header and payload with no signature."""
    header_segment = _b64url(json.dumps(dict(header), separators=(",", ":")).encode("utf-8"))
    payload_segment = _b64url(json.dumps(dict(claims), separators=(",", ":")).encode("utf-8"))
    return f"{header_segment}.{payload_segment}."


def _hmac_token(
    algorithm: str,
    secret: str,
    header: Mapping[str, Any],
    claims: Mapping[str, Any],
) -> str:
    """Forge an HMAC token with ``secret`` as the shared key, as CVE-2026-85394 does.

    python-jose refuses to *sign* with a PEM-shaped key, so a forgery that offers this
    issuer's public key as the HMAC secret has to be computed directly from the header and
    payload segments — which is exactly what an attacker holding only the public key can do.
    """
    header_segment = _b64url(json.dumps(dict(header), separators=(",", ":")).encode("utf-8"))
    payload_segment = _b64url(json.dumps(dict(claims), separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    digest = {
        "HS256": hashlib.sha256,
        "HS384": hashlib.sha384,
        "HS512": hashlib.sha512,
    }[algorithm]
    signature = hmac.new(secret.encode("utf-8"), signing_input, digest).digest()
    return f"{header_segment}.{payload_segment}.{_b64url(signature)}"


def _decode(token: Any, **overrides: Any) -> dict[str, Any]:
    """Decode ``token`` with the product's defaults, overriding any argument a test names."""
    kwargs: dict[str, Any] = {
        "public_keys": {KID: RSA_PUBLIC_KEY},
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "leeway": 30,
    }
    kwargs.update(overrides)
    return decode_jwt(token, **kwargs)


def test_jose_errors_carry_a_stable_reason_and_optional_detail() -> None:
    """The error vocabulary is stable and carries the library message for logs only."""
    base = JoseError("malformed")
    assert base.reason == "malformed"
    assert base.detail is None
    assert str(base) == "malformed"

    detailed = JoseError("invalid_token", detail="library message")
    assert detailed.reason == "invalid_token"
    assert detailed.detail == "library message"

    expired = JoseExpiredError()
    assert isinstance(expired, JoseError)
    assert expired.reason == "expired"
    assert expired.detail is None
    assert JoseExpiredError(detail="Signature has expired.").detail == "Signature has expired."


def test_public_surface_exports_no_jose_object() -> None:
    """Callers see plain Python types and the wrapper's own errors, never a jose object."""
    assert jose_module.__all__ == [
        "ALLOWED_ALGORITHMS",
        "RS256",
        "JoseError",
        "JoseExpiredError",
        "decode_jwt",
        "encode_jwt",
        "jwk_from_public_key",
    ]
    for name in ("jose", "jwt", "jws", "exceptions"):
        assert not hasattr(jose_module, name)
    for exported in jose_module.__all__:
        assert getattr(jose_module, exported) is not None


def test_rs256_is_the_only_allowed_algorithm() -> None:
    """The allowlist holds RS256 and nothing else."""
    assert RS256 == "RS256"
    assert ALLOWED_ALGORITHMS == ("RS256",)


def test_encode_then_decode_round_trip_returns_the_claims_as_a_dict() -> None:
    """A token signed by encode_jwt verifies and carries its kid in the header."""
    claims = _claims(jti="jti-1", scope="openid profile", roles=["admin", "auditor"])
    token = encode_jwt(claims, private_key=RSA_KEY, kid=KID)

    assert isinstance(token, str)
    assert token.count(".") == 2
    assert jose_jwt.get_unverified_header(token) == {"alg": "RS256", "kid": KID, "typ": "JWT"}

    decoded = _decode(token)
    assert isinstance(decoded, dict)
    assert decoded == claims


@pytest.mark.parametrize(
    "private_key",
    [RSA_KEY, PRIVATE_PEM, PRIVATE_PEM_BYTES, PKCS1_PRIVATE_PEM],
    ids=["cryptography_key", "pkcs8_pem_str", "pkcs8_pem_bytes", "pkcs1_pem_str"],
)
def test_encode_jwt_accepts_every_rsa_private_key_representation(private_key: object) -> None:
    """A cryptography RSA private key or an RSA private-key PEM signs and round trips."""
    claims = _claims()
    token = encode_jwt(claims, private_key=private_key, kid=KID)
    assert _decode(token) == claims


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512", "none"])
def test_hs256_hs384_none_tokens_rejected(algorithm: str) -> None:
    """An HMAC or unsecured token is refused before any key is selected (CVE-2026-85394).

    The HMAC tokens are signed with this issuer's public key PEM as the shared secret: the
    key-confusion forgery the advisory describes. All four are rejected for their algorithm,
    not for a missing key or a bad signature.
    """
    if algorithm == "none":
        token = _unsecured_token({"alg": "none", "typ": "JWT", "kid": KID}, _claims())
        assert token.endswith(".")  # an unsecured token carries no signature
    else:
        token = _hmac_token(
            algorithm, PUBLIC_PEM, {"alg": algorithm, "typ": "JWT", "kid": KID}, _claims()
        )
        assert token.rsplit(".", 1)[1]  # the forgery carries an HMAC signature

    # The token is well formed and names a kid this issuer publishes: only its alg is wrong.
    assert jose_jwt.get_unverified_header(token) == {"alg": algorithm, "kid": KID, "typ": "JWT"}

    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "unsupported_algorithm"


@pytest.mark.parametrize(
    "algorithm",
    ["HS256", "HS384", "HS512", "none", "RS384", "PS256", "rs256", ""],
    ids=["HS256", "HS384", "HS512", "none", "RS384", "PS256", "lowercase", "empty"],
)
def test_encode_refuses_any_algorithm_but_rs256(algorithm: str) -> None:
    """The signing entry point refuses an algorithm rather than selecting it."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(), private_key=RSA_KEY, kid=KID, alg=algorithm)
    assert excinfo.value.reason == "unsupported_algorithm"


@pytest.mark.parametrize(
    "typ",
    ["at+jwt", "JOSE", "jwt ", "", 1],
    ids=["at+jwt", "JOSE", "trailing-space", "empty", "integer"],
)
def test_token_with_a_foreign_typ_header_rejected(typ: object) -> None:
    """A ``typ`` header other than JWT is refused, as a token for another purpose must be."""
    token = _signed_token({"alg": "RS256", "typ": typ, "kid": KID}, _claims())
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "unsupported_algorithm"


@pytest.mark.parametrize("typ", [None, "JWT", "jwt"], ids=["absent", "uppercase", "lowercase"])
def test_token_with_jwt_or_no_typ_header_verifies(typ: object) -> None:
    """A token with no ``typ`` header, or the JWT media type in any case, still verifies."""
    header: dict[str, Any] = {"alg": "RS256", "kid": KID}
    if typ is not None:
        header["typ"] = typ
    token = _signed_token(header, _claims())
    assert _decode(token)["iss"] == ISSUER


def test_token_without_an_alg_header_is_refused() -> None:
    """A header naming no algorithm is not RS256, so the token is refused."""
    token = _signed_token({"typ": "JWT", "kid": KID}, _claims())
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "unsupported_algorithm"


@pytest.mark.parametrize(
    "header",
    [
        {"alg": "RS256", "typ": "JWT"},
        {"alg": "RS256", "typ": "JWT", "kid": ""},
        {"alg": "RS256", "typ": "JWT", "kid": "   "},
        {"alg": "RS256", "typ": "JWT", "kid": 123},
        {"alg": "RS256", "typ": "JWT", "kid": None},
    ],
    ids=["absent", "empty", "blank", "integer", "null"],
)
def test_missing_blank_or_non_string_kid_is_refused(header: dict[str, Any]) -> None:
    """No verification key can be selected without a usable ``kid``."""
    token = _signed_token(header, _claims())
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "missing_kid"


def test_kid_absent_from_public_keys_is_refused_without_trying_another_key() -> None:
    """Only the entry the token's ``kid`` names may verify it: no fallback key is tried."""
    token = _signed_token({**JOSE_HEADER, "kid": "retired-key"}, _claims())
    with pytest.raises(JoseError) as excinfo:
        _decode(token, public_keys={KID: RSA_PUBLIC_KEY})
    assert excinfo.value.reason == "unknown_kid"


@pytest.mark.parametrize(
    "value",
    [None, "", "   ", b"", b"  "],
    ids=["none", "empty-str", "blank-str", "empty-bytes", "blank-bytes"],
)
def test_empty_key_material_for_a_known_kid_is_refused(value: object) -> None:
    """A ``kid`` present in the mapping with empty material is refused, not passed on."""
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, public_keys={KID: value})
    assert excinfo.value.reason == "empty_secret"


@pytest.mark.parametrize(
    "verification_key",
    [RSA_PUBLIC_KEY, PUBLIC_PEM, PUBLIC_PEM_BYTES, PKCS1_PUBLIC_PEM, RSA_JWK],
    ids=["cryptography_key", "spki_pem_str", "spki_pem_bytes", "pkcs1_pem_str", "jwk_mapping"],
)
def test_verification_key_accepts_rsa_public_key_representations(
    verification_key: object,
) -> None:
    """A cryptography RSA public key, an RSA public-key PEM or an RSA JWK verifies."""
    token = _valid_token()
    assert _decode(token, public_keys={KID: verification_key})["iss"] == ISSUER


def test_verification_key_pem_with_surrounding_whitespace_is_accepted() -> None:
    """Whitespace around a PEM does not turn a usable public key into an unusable one."""
    token = _valid_token()
    padded = f"\n{PUBLIC_PEM}\n"
    assert _decode(token, public_keys={KID: padded})["iss"] == ISSUER


@pytest.mark.parametrize(
    "verification_key",
    [
        DER_BLOB,
        CERT_PEM,
        EC_PUBLIC_PEM,
        EC_PUBLIC_KEY,
        EC_JWK,
        {"kty": "oct", "k": _b64url(b"unit-test-shared-secret")},
        HMAC_SECRET,
        PRIVATE_PEM,
        GARBAGE_PUBLIC_PEM,
        SMALL_RSA_PUBLIC_KEY,
        SMALL_RSA_PUBLIC_PEM,
        SMALL_RSA_JWK,
        {"kty": "RSA", "n": RSA_NUMBERS.n, "e": RSA_JWK["e"]},
        {"kty": "RSA", "n": RSA_JWK["n"], "e": RSA_NUMBERS.e},
        {"kty": "RSA", "n": RSA_JWK["n"]},
        {"kty": "RSA", "e": RSA_JWK["e"]},
        {"kty": "RSA", "n": "", "e": RSA_JWK["e"]},
        {"kty": "RSA", "n": "A", "e": RSA_JWK["e"]},
        {"kty": "RSA", "n": RSA_JWK["n"], "e": "A"},
        {"kty": "RSA", "n": RSA_JWK["n"], "e": ""},
        5,
    ],
    ids=[
        "der_blob",
        "certificate_pem",
        "ec_public_pem",
        "ec_public_key",
        "ec_jwk",
        "oct_jwk",
        "hmac_secret",
        "private_pem",
        "garbage_pem",
        "small_modulus_key",
        "small_modulus_pem",
        "small_modulus_jwk",
        "jwk_integer_n",
        "jwk_integer_e",
        "jwk_without_e",
        "jwk_without_n",
        "jwk_empty_n",
        "jwk_undecodable_n",
        "jwk_undecodable_e",
        "jwk_empty_e",
        "integer",
    ],
)
def test_verification_key_refuses_any_unusable_key(verification_key: object) -> None:
    """Nothing but an RSA public key of at least 2048 bits is ever handed to the library."""
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, public_keys={KID: verification_key})
    assert excinfo.value.reason == "unsupported_key"


def test_signature_from_another_key_is_refused() -> None:
    """A token signed by a key other than the one its ``kid`` names does not verify."""
    token = _signed_token(JOSE_HEADER, _claims(), key=OTHER_RSA_KEY)
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


def test_a_jwk_mapping_the_library_cannot_construct_is_invalid_token() -> None:
    """A JWK the library cannot construct surfaces as invalid_token, not as a jose error.

    The pinned release only accepts a plain ``dict`` JWK: a read-only mapping of the same
    numbers passes this module's own JWK validation and then fails inside python-jose with
    ``JWKError``, which is a ``JOSEError`` and not a ``JWTError``. It must not escape.
    """
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, public_keys={KID: MappingProxyType(RSA_JWK)})
    assert excinfo.value.reason == "invalid_token"


@pytest.mark.parametrize(
    "private_key",
    [
        DER_BLOB,
        CERT_PEM,
        EC_PRIVATE_PEM,
        EC_KEY,
        EC_PUBLIC_PEM,
        HMAC_SECRET,
        PUBLIC_PEM,
        GARBAGE_PRIVATE_PEM,
        SMALL_RSA_KEY,
        SMALL_RSA_PRIVATE_PEM,
        RSA_JWK,
        None,
        5,
    ],
    ids=[
        "der_blob",
        "certificate_pem",
        "ec_private_pem",
        "ec_private_key",
        "ec_public_pem",
        "hmac_secret",
        "public_pem",
        "garbage_pem",
        "small_modulus_key",
        "small_modulus_pem",
        "jwk_mapping",
        "none",
        "integer",
    ],
)
def test_encode_jwt_refuses_an_unusable_signing_key(private_key: object) -> None:
    """Only an RSA private key of at least 2048 bits may sign."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(), private_key=private_key, kid=KID)
    assert excinfo.value.reason == "unsupported_key"


@pytest.mark.parametrize("kid", ["", "   ", None, 123], ids=["empty", "blank", "none", "integer"])
def test_encode_jwt_refuses_missing_or_blank_kid(kid: object) -> None:
    """A token is never signed without the key identifier its verifier resolves."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(), private_key=RSA_KEY, kid=kid)
    assert excinfo.value.reason == "missing_kid"


@pytest.mark.parametrize(
    "claims",
    [None, ["exp", "iat"], "claims", 5],
    ids=["none", "list", "string", "integer"],
)
def test_encode_jwt_refuses_claims_that_are_not_a_mapping(claims: object) -> None:
    """A claim set is a mapping; anything else is malformed input."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(claims, private_key=RSA_KEY, kid=KID)
    assert excinfo.value.reason == "malformed"


def test_encode_jwt_refuses_non_string_claim_names() -> None:
    """Claim names are JSON object keys, so a non-string name is malformed."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt({1: "value", **_claims()}, private_key=RSA_KEY, kid=KID)
    assert excinfo.value.reason == "malformed"


def test_encode_jwt_refuses_claims_that_cannot_be_serialised() -> None:
    """A claim value the encoder cannot serialise is malformed, not a library error."""
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(extra=object()), private_key=RSA_KEY, kid=KID)
    assert excinfo.value.reason == "malformed"


@pytest.mark.parametrize("claim", ["exp", "iat", "iss", "aud"])
def test_jwt_requires_exp_iss_aud_iat(claim: str) -> None:
    """Every one of the four baseline claims is required by default, not optional."""
    token = _signed_token(JOSE_HEADER, _claims_without(claim))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


@pytest.mark.parametrize("claim", ["exp", "iat", "iss", "aud"])
def test_baseline_claims_remain_required_when_required_is_empty(claim: str) -> None:
    """The caller's ``required`` list adds to the baseline; it cannot remove from it."""
    token = _signed_token(JOSE_HEADER, _claims_without(claim))
    with pytest.raises(JoseError) as excinfo:
        _decode(token, required=())
    assert excinfo.value.reason == "invalid_token"


@pytest.mark.parametrize(
    "claim,value",
    [("nbf", PAST), ("sub", "user-2"), ("jti", "jti-1")],
    ids=["nbf", "sub", "jti"],
)
def test_required_may_add_nbf_sub_jti(claim: str, value: object) -> None:
    """``required`` may add nbf, sub and jti, each then demanded of the token."""
    required = ["exp", "iat", "iss", "aud", claim]

    missing = _signed_token(JOSE_HEADER, _claims_without(claim))
    with pytest.raises(JoseError) as excinfo:
        _decode(missing, required=required)
    assert excinfo.value.reason == "invalid_token"

    present = _signed_token(JOSE_HEADER, _claims(**{claim: value}))
    assert _decode(present, required=required)[claim] == value


@pytest.mark.parametrize("claim", ["foo", "tid", 1], ids=["unknown", "product-claim", "non-string"])
def test_required_refuses_a_claim_outside_the_allowlist(claim: object) -> None:
    """Any claim name outside the closed set raises unsupported_required_claim."""
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, required=("exp", "iat", "iss", "aud", claim))
    assert excinfo.value.reason == "unsupported_required_claim"


def test_expired_token_raises_jose_expired_error() -> None:
    """A token past its expiry beyond the leeway raises the distinct expired error."""
    token = _signed_token(JOSE_HEADER, _claims(exp=_now() - 600))
    with pytest.raises(JoseExpiredError) as excinfo:
        _decode(token, leeway=30)
    assert excinfo.value.reason == "expired"


def test_token_expired_within_leeway_still_verifies() -> None:
    """A token whose expiry is inside the caller's clock-skew allowance verifies."""
    expires = _now() - 5
    token = _signed_token(JOSE_HEADER, _claims(exp=expires))
    assert _decode(token, leeway=120)["exp"] == expires


def test_token_expired_beyond_leeway_raises_jose_expired_error() -> None:
    """The same token outside the allowance is expired."""
    token = _signed_token(JOSE_HEADER, _claims(exp=_now() - 120))
    with pytest.raises(JoseExpiredError):
        _decode(token, leeway=30)


def test_token_not_yet_valid_is_refused() -> None:
    """A token whose ``nbf`` is in the future is refused."""
    token = _signed_token(JOSE_HEADER, _claims(nbf=_now() + 600))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


def test_token_for_another_issuer_is_refused() -> None:
    """The issuer is compared for exact equality, not as a prefix or substring."""
    token = _signed_token(JOSE_HEADER, _claims(iss=f"{ISSUER}/other"))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


def test_token_for_another_audience_is_refused() -> None:
    """A token minted for another audience does not verify."""
    token = _signed_token(JOSE_HEADER, _claims(aud="another-api"))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


def test_audience_list_containing_the_expected_value_verifies() -> None:
    """An ``aud`` list is accepted when it contains the expected audience."""
    audiences = [AUDIENCE, "another-api"]
    token = _signed_token(JOSE_HEADER, _claims(aud=audiences))
    assert _decode(token)["aud"] == audiences


def test_audience_list_without_the_expected_value_is_refused() -> None:
    """An ``aud`` list that does not name the expected audience is refused."""
    token = _signed_token(JOSE_HEADER, _claims(aud=["another-api", "third-api"]))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "invalid_token"


@pytest.mark.parametrize(
    "overrides",
    [
        {"leeway": -1},
        {"leeway": True},
        {"leeway": "30"},
        {"leeway": 1.5},
        {"issuer": ""},
        {"issuer": None},
        {"issuer": 5},
        {"audience": ""},
        {"audience": None},
        {"audience": 5},
    ],
    ids=[
        "negative_leeway",
        "bool_leeway",
        "string_leeway",
        "float_leeway",
        "empty_issuer",
        "none_issuer",
        "integer_issuer",
        "empty_audience",
        "none_audience",
        "integer_audience",
    ],
)
def test_invalid_decode_arguments_are_refused(overrides: dict[str, Any]) -> None:
    """A blank, non-string or negative argument cannot quietly disable a claim check."""
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, **overrides)
    assert excinfo.value.reason == "invalid_token"


@pytest.mark.parametrize(
    "token",
    ["", "   ", None, 123, "not-a-token", "a.b.c", b"eyJhbGciOiJSUzI1NiJ9.e30.sig"],
    ids=[
        "empty",
        "blank",
        "none",
        "integer",
        "no-segments",
        "unreadable-header",
        "bytes",
    ],
)
def test_malformed_token_is_refused(token: object) -> None:
    """Anything that is not a readable compact JWS is malformed input."""
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == "malformed"


@pytest.mark.parametrize(
    "issued_at,reason",
    [("not-a-number", "invalid_token"), (["unit-test"], "malformed")],
    ids=["non-numeric-string", "list"],
)
def test_an_iat_that_is_not_a_numeric_date_is_refused(issued_at: object, reason: str) -> None:
    """An ``iat`` the library cannot read as a number leaves as a wrapper error, not a crash."""
    token = _signed_token(JOSE_HEADER, _claims(iat=issued_at))
    with pytest.raises(JoseError) as excinfo:
        _decode(token)
    assert excinfo.value.reason == reason


@pytest.mark.parametrize(
    "public_keys",
    [None, [], [RSA_PUBLIC_KEY], "keyring"],
    ids=["none", "empty-list", "list-of-keys", "string"],
)
def test_public_keys_that_are_not_a_mapping_are_refused(public_keys: object) -> None:
    """The key set must be a mapping, so no key can be resolved from anything else."""
    token = _valid_token()
    with pytest.raises(JoseError) as excinfo:
        _decode(token, public_keys=public_keys)
    assert excinfo.value.reason == "unknown_kid"


def test_jwk_from_public_key_publishes_exactly_the_published_field_set() -> None:
    """The JWK carries kty, alg, use, kid, n and e, and nothing else."""
    jwk = jwk_from_public_key(RSA_PUBLIC_KEY, KID)
    assert set(jwk) == {"kty", "alg", "use", "kid", "n", "e"}
    assert jwk["kty"] == "RSA"
    assert jwk["alg"] == "RS256"
    assert jwk["use"] == "sig"
    assert jwk["kid"] == KID
    assert all(isinstance(value, str) for value in jwk.values())


def test_jwk_from_public_key_encodes_n_and_e_as_unpadded_base64url() -> None:
    """n and e are unpadded base64url big-endian octets holding the key's own numbers."""
    jwk = jwk_from_public_key(RSA_PUBLIC_KEY, KID)
    numbers = RSA_PUBLIC_KEY.public_numbers()

    n_octets = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e_octets = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    assert jwk["n"] == _b64url(n_octets)
    assert jwk["e"] == _b64url(e_octets)
    assert jwk["e"] == "AQAB"  # the 65537 public exponent every key here is generated with
    assert "=" not in jwk["n"]
    assert "=" not in jwk["e"]
    assert _b64url_int_value(jwk["n"]) == numbers.n
    assert _b64url_int_value(jwk["e"]) == numbers.e
    assert len(n_octets) == 256  # a 2048-bit modulus, big-endian
    assert not {"d", "p", "q", "dp", "dq", "qi"} & set(jwk)


@pytest.mark.parametrize(
    "public_key",
    [PUBLIC_PEM, PUBLIC_PEM_BYTES, PKCS1_PUBLIC_PEM],
    ids=["spki_pem_str", "spki_pem_bytes", "pkcs1_pem_str"],
)
def test_jwk_from_public_key_accepts_pem_representations(public_key: object) -> None:
    """A PEM public key produces the same JWK as the cryptography key object."""
    assert jwk_from_public_key(public_key, KID) == jwk_from_public_key(RSA_PUBLIC_KEY, KID)


@pytest.mark.parametrize("kid", ["", "   ", None, 123], ids=["empty", "blank", "none", "integer"])
def test_jwk_from_public_key_refuses_missing_or_blank_kid(kid: object) -> None:
    """A published JWK without a usable kid is refused."""
    with pytest.raises(JoseError) as excinfo:
        jwk_from_public_key(RSA_PUBLIC_KEY, kid)
    assert excinfo.value.reason == "missing_kid"


@pytest.mark.parametrize(
    "public_key",
    [
        DER_BLOB,
        CERT_PEM,
        EC_PUBLIC_PEM,
        EC_PUBLIC_KEY,
        SMALL_RSA_PUBLIC_KEY,
        SMALL_RSA_PUBLIC_PEM,
        HMAC_SECRET,
        RSA_JWK,
        None,
    ],
    ids=[
        "der_blob",
        "certificate_pem",
        "ec_public_pem",
        "ec_public_key",
        "small_modulus_key",
        "small_modulus_pem",
        "hmac_secret",
        "jwk_mapping",
        "none",
    ],
)
def test_jwk_from_public_key_refuses_an_unusable_key(public_key: object) -> None:
    """Only an RSA public key of at least 2048 bits can be published."""
    with pytest.raises(JoseError) as excinfo:
        jwk_from_public_key(public_key, KID)
    assert excinfo.value.reason == "unsupported_key"


def test_published_jwk_verifies_a_token_signed_by_the_module() -> None:
    """The JWK this module publishes is itself a usable verification key."""
    jwk = jwk_from_public_key(RSA_PUBLIC_KEY, KID)
    token = encode_jwt(_claims(), private_key=RSA_KEY, kid=KID)
    assert _decode(token, public_keys={KID: jwk})["iss"] == ISSUER


# The pinned python-jose release cannot produce the shapes the tests below hand it: its
# ``jwt.encode`` always returns a str, its ``get_unverified_header`` always returns a mapping
# and its ``jwt.decode`` always returns a dict with JSON object keys. The wrapper validates
# each of them anyway, so a library upgrade cannot turn an unexpected return value into a
# token that escapes these checks or a claim set a caller does not expect. Stubbing the
# library call is the only way to reach those guards.


def test_encode_jwt_refuses_a_library_token_that_is_not_a_string(monkeypatch: Any) -> None:
    """A signing call that returns bytes rather than a str is refused."""
    monkeypatch.setattr(jose_jwt, "encode", lambda *args, **kwargs: b"not-a-token-string")
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(), private_key=RSA_KEY, kid=KID)
    assert excinfo.value.reason == "invalid_token"


def test_encode_jwt_maps_a_jose_error_from_the_library_to_invalid_token(
    monkeypatch: Any,
) -> None:
    """No python-jose exception escapes encode_jwt: it becomes invalid_token."""
    raised = JWSError("the library refused the claims")

    def _raise(*args: Any, **kwargs: Any) -> str:
        raise raised

    monkeypatch.setattr(jose_jwt, "encode", _raise)
    with pytest.raises(JoseError) as excinfo:
        encode_jwt(_claims(), private_key=RSA_KEY, kid=KID)
    assert excinfo.value.reason == "invalid_token"


def test_decode_jwt_refuses_a_library_header_that_is_not_a_mapping(
    monkeypatch: Any,
) -> None:
    """A header the library returns in any other shape is malformed input."""
    monkeypatch.setattr(jose_jwt, "get_unverified_header", lambda token: ["alg", "RS256"])
    with pytest.raises(JoseError) as excinfo:
        _decode(_valid_token())
    assert excinfo.value.reason == "malformed"


@pytest.mark.parametrize(
    "payload", [["exp"], {1: "exp"}], ids=["not-a-mapping", "non-string-claim-name"]
)
def test_decode_jwt_refuses_a_library_payload_that_is_not_a_string_keyed_mapping(
    monkeypatch: Any, payload: Any
) -> None:
    """Claims come back as a string-keyed mapping or the decode is malformed."""
    monkeypatch.setattr(jose_jwt, "decode", lambda *args, **kwargs: payload)
    with pytest.raises(JoseError) as excinfo:
        _decode(_valid_token())
    assert excinfo.value.reason == "malformed"
