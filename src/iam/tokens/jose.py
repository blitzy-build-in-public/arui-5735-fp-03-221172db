"""The single python-jose boundary for the platform.

python-jose 3.5.0 is fixed by the technology directive, so every JWS operation in the
product passes through this module and nothing else in ``src/iam`` imports ``jose``
(AAP §0.6.1, §0.16.1). The wrapper exists because the pinned release leaves guarantees
off that this product depends on: ``jwt.decode`` defaults to ``algorithms=None``, which
accepts whatever algorithm the token header names, and it leaves the required-claim checks
disabled. Two advisories against python-jose 3.5.0 are reachable through those defaults —
CVE-2026-85394, where a DER-encoded public key is accepted as an HMAC secret so a public
key can forge HS256 tokens, and CVE-2026-120459, where a zero-length HMAC secret is
accepted.

This module closes both (AAP §0.4.4, §0.7.13):

* RS256 is the only algorithm it signs with or accepts. The token header's ``alg`` is
  compared to RS256 before any key is selected, so ``HS256``, ``HS384``, ``HS512`` and
  ``none`` never reach key selection.
* A verification key is resolved only by the token's ``kid`` from a mapping the caller
  supplies, and it is validated as an RSA public key of at least 2048 bits before the
  library sees it. No opaque blob, no DER bytes, no certificate, no HMAC secret and no
  JWK of another ``kty`` is ever handed over.
* ``exp``, ``iat``, ``iss`` and ``aud`` are required and verified on every decode, the
  issuer is compared for exact equality and the audience must contain the expected value,
  and the clock-skew allowance is the caller's (``Settings.TOKEN_LEEWAY_SECONDS``) rather
  than a literal here.

No ``jose`` object is exported: callers see ``JoseError`` or ``JoseExpiredError`` with a
stable ``reason`` and plain Python types. This module imports nothing from ``iam`` — it
stays a leaf so ``iam.core.keys`` can build JWK documents without a cycle — and it
performs no I/O and emits no log record.
"""

import base64
from collections.abc import Mapping, Sequence
from typing import Any, Final

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Imported under private aliases so that no name from ``jose`` (and no ``jose`` attribute)
# is reachable through this module. This is the only occurrence of the import in src/iam.
from jose import exceptions as _jose_exceptions
from jose import jwt as _jose_jwt

__all__ = [
    "ALLOWED_ALGORITHMS",
    "RS256",
    "JoseError",
    "JoseExpiredError",
    "decode_jwt",
    "encode_jwt",
    "jwk_from_public_key",
]

RS256: Final = "RS256"
ALLOWED_ALGORITHMS: Final = ("RS256",)

# The floor for a signing or verification key: RFC 7518 §3.3 and the product's key service
# generate 2048-bit RSA keys; anything shorter is refused here rather than accepted silently.
_MIN_RSA_MODULUS_BITS: Final = 2048

# PEM headers accepted for public and private keys. ``-----BEGIN CERTIFICATE-----`` is
# deliberately absent: a certificate is not a public key input, and neither is a DER blob.
_PUBLIC_KEY_PEM_HEADERS: Final[tuple[str, ...]] = (
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN RSA PUBLIC KEY-----",
)
_PRIVATE_KEY_PEM_HEADERS: Final[tuple[str, ...]] = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
)

# Claims that every token this issuer accepts must carry, whatever the caller passes.
_BASELINE_REQUIRED_CLAIMS: Final[frozenset[str]] = frozenset({"exp", "iat", "iss", "aud"})
# Claims the ``required`` argument is allowed to add to that baseline.
_REQUIRABLE_CLAIMS: Final[frozenset[str]] = _BASELINE_REQUIRED_CLAIMS | {"nbf", "sub", "jti"}

# Distinguishes a ``kid`` absent from the key mapping (unknown_kid) from one mapped to None
# (empty_secret), which plain ``Mapping.get`` cannot tell apart.
_MISSING: Final = object()


class JoseError(Exception):
    """Base error raised by this wrapper.

    ``reason`` is a stable, machine-readable identifier drawn from a closed vocabulary —
    ``malformed``, ``unsupported_algorithm``, ``missing_kid``, ``unknown_kid``,
    ``unsupported_key``, ``empty_secret``, ``expired``, ``invalid_token`` or
    ``unsupported_required_claim`` — which callers map onto the product's error envelope.
    ``detail`` carries the underlying library message for logs only and must never be
    returned to a caller.
    """

    reason: str

    def __init__(self, reason: str, *, detail: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


class JoseExpiredError(JoseError):
    """Raised when a token's ``exp`` claim has passed beyond the caller's leeway."""

    def __init__(self, detail: str | None = None) -> None:
        super().__init__("expired", detail=detail)


def _require_kid(kid: object) -> str:
    """Return the key identifier, refusing a missing, blank or non-string one."""
    if not isinstance(kid, str) or not kid.strip():
        raise JoseError("missing_kid")
    return kid


def _pem_text(value: str | bytes) -> str | None:
    """Decode a PEM candidate to text, or ``None`` when it is not decodable text.

    A raw DER blob is binary and therefore fails here, which is what keeps it from ever
    reaching the library as a key.
    """
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    else:
        text = value
    return text.strip()


def _load_pem_public_key(value: str | bytes) -> rsa.RSAPublicKey:
    """Load an RSA public key from a PEM string or bytes, refusing everything else."""
    text = _pem_text(value)
    if text is None or not text.startswith(_PUBLIC_KEY_PEM_HEADERS):
        raise JoseError("unsupported_key")
    try:
        loaded = serialization.load_pem_public_key(text.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise JoseError("unsupported_key", detail=str(exc)) from exc
    if not isinstance(loaded, rsa.RSAPublicKey):
        raise JoseError("unsupported_key")
    return loaded


def _load_pem_private_key(value: str | bytes) -> rsa.RSAPrivateKey:
    """Load an RSA private key from a PEM string or bytes, refusing everything else."""
    text = _pem_text(value)
    if text is None or not text.startswith(_PRIVATE_KEY_PEM_HEADERS):
        raise JoseError("unsupported_key")
    try:
        loaded = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise JoseError("unsupported_key", detail=str(exc)) from exc
    if not isinstance(loaded, rsa.RSAPrivateKey):
        raise JoseError("unsupported_key")
    return loaded


def _as_rsa_public_key(value: object) -> rsa.RSAPublicKey:
    """Validate any accepted public-key representation as an RSA key of usable size."""
    if isinstance(value, rsa.RSAPublicKey):
        key = value
    elif isinstance(value, (str, bytes)):
        key = _load_pem_public_key(value)
    else:
        raise JoseError("unsupported_key")
    if key.key_size < _MIN_RSA_MODULUS_BITS:
        raise JoseError("unsupported_key")
    return key


def _as_rsa_private_key(value: object) -> rsa.RSAPrivateKey:
    """Validate the signing key as an RSA private key of usable size.

    Only a cryptography ``RSAPrivateKey`` or an RSA private-key PEM is accepted, so a
    plain string, an empty mapping or a symmetric secret can never be used to sign.
    """
    if isinstance(value, rsa.RSAPrivateKey):
        key = value
    elif isinstance(value, (str, bytes)):
        key = _load_pem_private_key(value)
    else:
        raise JoseError("unsupported_key")
    if key.key_size < _MIN_RSA_MODULUS_BITS:
        raise JoseError("unsupported_key")
    return key


def _b64url_uint(value: int) -> str:
    """Encode a non-negative integer as unpadded base64url big-endian octets (RFC 7518 §6.3)."""
    octets = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(octets).rstrip(b"=").decode("ascii")


def _b64url_uint_value(value: str) -> int | None:
    """Decode an unpadded base64url unsigned integer, or ``None`` when it is not one."""
    padded = value + "=" * (-len(value) % 4)
    try:
        octets = base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError:
        return None
    if not octets:
        return None
    return int.from_bytes(octets, "big")


def _validated_rsa_jwk(jwk: Mapping[str, object]) -> Mapping[str, object]:
    """Validate a JWK mapping as a usable RSA verification key and return it unchanged."""
    if jwk.get("kty") != "RSA":
        raise JoseError("unsupported_key")
    modulus = jwk.get("n")
    exponent = jwk.get("e")
    if not isinstance(modulus, str) or not isinstance(exponent, str):
        raise JoseError("unsupported_key")
    n = _b64url_uint_value(modulus)
    if n is None or _b64url_uint_value(exponent) is None:
        raise JoseError("unsupported_key")
    if n.bit_length() < _MIN_RSA_MODULUS_BITS:
        raise JoseError("unsupported_key")
    return jwk


def _verification_key(value: object) -> object:
    """Return what python-jose may verify with: a validated RSA key or RSA JWK mapping."""
    if isinstance(value, Mapping):
        return _validated_rsa_jwk(value)
    return _as_rsa_public_key(value)


def encode_jwt(
    claims: Mapping[str, Any],
    *,
    private_key: object,
    kid: str,
    alg: str = "RS256",
) -> str:
    """Sign ``claims`` into a compact JWS with RS256 and a ``kid`` header.

    The algorithm allowlist is one-way: RS256 is the only value ``alg`` may take, and the
    parameter exists so an unsupported algorithm is refused rather than selected (AAP
    §0.4.4). ``private_key`` must be a cryptography RSA private key or an RSA private-key
    PEM string/bytes of at least 2048 bits; the key is parsed and validated here rather
    than passed to the library as an opaque blob. The library call names the module
    constant, never the caller's argument.

    Raises ``JoseError`` with reason ``unsupported_algorithm``, ``missing_kid``,
    ``unsupported_key``, ``malformed`` or ``invalid_token``. No python-jose exception
    escapes this function.
    """
    if alg not in ALLOWED_ALGORITHMS:
        raise JoseError("unsupported_algorithm")
    signing_kid = _require_kid(kid)
    if not isinstance(claims, Mapping):
        raise JoseError("malformed")
    if not all(isinstance(name, str) for name in claims):
        raise JoseError("malformed")
    signing_key = _as_rsa_private_key(private_key)
    try:
        token = _jose_jwt.encode(
            dict(claims),
            signing_key,
            algorithm=RS256,
            headers={"kid": signing_kid},
        )
    except _jose_exceptions.JOSEError as exc:
        raise JoseError("invalid_token", detail=str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise JoseError("malformed", detail=str(exc)) from exc
    if not isinstance(token, str):
        raise JoseError("invalid_token")
    return token


def decode_jwt(
    token: str,
    *,
    public_keys: Mapping[str, object],
    issuer: str,
    audience: str,
    leeway: int,
    required: Sequence[str] = ("exp", "iat", "iss", "aud"),
) -> dict[str, Any]:
    """Verify a compact JWS and return its claims.

    Guarantees, in the order they are enforced (AAP §0.4.4, §0.7.13):

    * The library call passes the literal ``["RS256"]``, and the token header's ``alg`` is
      checked against RS256 before any key is looked up — so ``HS256``, ``HS384``,
      ``HS512`` and ``none``, the HMAC-confusion path of CVE-2026-85394, never reach key
      selection. A ``typ`` header, when present, must be ``JWT``.
    * The verification key is resolved only by the token's ``kid`` in ``public_keys``: an
      absent ``kid`` or one with no entry is refused, and no single available key is ever
      tried as a fallback. The resolved value must be an RSA public key of at least 2048
      bits — a PEM, a cryptography key or an RSA JWK mapping — so a bare DER blob, a
      certificate, an HMAC secret, an empty value or a JWK of another ``kty`` is refused
      before the library sees it.
    * ``exp``, ``iat``, ``iss`` and ``aud`` are always required, whatever ``required``
      holds. ``required`` may add any of ``nbf``, ``sub`` and ``jti``; any other claim
      name raises ``unsupported_required_claim``. ``iss`` is compared for exact equality
      against ``issuer`` and ``aud`` must contain ``audience``.
    * ``leeway`` is the caller's clock-skew allowance in seconds (the product passes
      ``Settings.TOKEN_LEEWAY_SECONDS``); this module carries no lifetime of its own. A
      token whose ``exp`` is within that allowance still verifies.

    Raises ``JoseExpiredError`` (reason ``expired``) for an expired token and ``JoseError``
    with another reason otherwise. No python-jose exception escapes this function.
    """
    if not isinstance(token, str) or not token.strip():
        raise JoseError("malformed")
    try:
        header = _jose_jwt.get_unverified_header(token)
    except _jose_exceptions.JWTError as exc:
        raise JoseError("malformed", detail=str(exc)) from exc
    if not isinstance(header, Mapping):
        raise JoseError("malformed")
    if header.get("alg") != RS256:
        raise JoseError("unsupported_algorithm")
    kid = _require_kid(header.get("kid"))
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise JoseError("unsupported_algorithm")

    if not isinstance(public_keys, Mapping):
        raise JoseError("unknown_kid")
    candidate = public_keys.get(kid, _MISSING)
    if candidate is _MISSING:
        raise JoseError("unknown_kid")
    if candidate is None:
        raise JoseError("empty_secret")
    if isinstance(candidate, (str, bytes)) and not candidate.strip():
        raise JoseError("empty_secret")
    verification_key = _verification_key(candidate)

    for claim in required:
        if not isinstance(claim, str) or claim not in _REQUIRABLE_CLAIMS:
            raise JoseError("unsupported_required_claim")

    if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
        raise JoseError("invalid_token")
    # python-jose skips the issuer comparison entirely when it is handed None, so a
    # non-string or empty value is refused here rather than quietly disabling the check;
    # the audience comparison needs the same guard.
    if not isinstance(issuer, str) or not issuer:
        raise JoseError("invalid_token")
    if not isinstance(audience, str) or not audience:
        raise JoseError("invalid_token")

    # python-jose 3.5.0 takes no ``leeway`` argument; the claim checks read it from the
    # options mapping, which the library also mutates — so this mapping is built fresh for
    # every call and never shared.
    options: dict[str, object] = {
        "verify_signature": True,
        "verify_aud": True,
        "verify_iat": True,
        "verify_exp": True,
        "verify_nbf": True,
        "verify_iss": True,
        "verify_sub": True,
        "verify_jti": True,
        "verify_at_hash": False,  # at_hash is checked by the relying party, never here
        "require_exp": True,
        "require_iat": True,
        "require_iss": True,
        "require_aud": True,
        "require_nbf": False,
        "require_sub": False,
        "require_jti": False,
        "require_at_hash": False,
        "leeway": leeway,
    }
    for claim in required:
        options[f"require_{claim}"] = True

    try:
        payload = _jose_jwt.decode(
            token,
            verification_key,
            algorithms=["RS256"],
            audience=audience,
            issuer=issuer,
            options=options,
        )
    except _jose_exceptions.ExpiredSignatureError as exc:
        raise JoseExpiredError(detail=str(exc)) from exc
    except _jose_exceptions.JWTError as exc:
        raise JoseError("invalid_token", detail=str(exc)) from exc
    except _jose_exceptions.JOSEError as exc:
        raise JoseError("invalid_token", detail=str(exc)) from exc
    except (ValueError, TypeError) as exc:
        raise JoseError("malformed", detail=str(exc)) from exc

    if not isinstance(payload, dict) or not all(isinstance(name, str) for name in payload):
        raise JoseError("malformed")
    return payload


def jwk_from_public_key(public_key: object, kid: str) -> dict[str, str]:
    """Build the RFC 7517 JWK for an RSA public key, with exactly the published field set.

    Accepts a cryptography ``RSAPublicKey`` or an RSA public-key PEM string/bytes of at
    least 2048 bits. The result carries ``kty``, ``alg``, ``use``, ``kid``, ``n`` and ``e``
    and nothing else — the field set the JWKS endpoint publishes — with ``n`` and ``e``
    encoded as unpadded base64url big-endian octets (RFC 7518 §6.3). Private material is
    never returned. Raises ``JoseError`` with reason ``missing_kid`` for a missing or blank
    ``kid`` and ``unsupported_key`` for anything that is not a usable RSA public key.
    """
    key_kid = _require_kid(kid)
    key = _as_rsa_public_key(public_key)
    numbers = key.public_numbers()
    return {
        "kty": "RSA",
        "alg": RS256,
        "use": "sig",
        "kid": key_kid,
        "n": _b64url_uint(numbers.n),
        "e": _b64url_uint(numbers.e),
    }
