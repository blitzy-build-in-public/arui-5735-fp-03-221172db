"""Request and response models for the authentication endpoints.

Covers the six unauthenticated routes of ``/api/v1/auth`` — password login, TOTP
challenge completion, magic-link request and redemption, refresh and logout —
plus the token response and the RFC 6749 section 5.2 error envelope shared with
the OAuth 2.0 token endpoint.

Request and response shapes are declared separately, so no request model is
reused as a response. Passwords and one-time handles are plain strings, because
the service layer and the console form handlers pass strings rather than
``SecretStr``; each such field is instead marked ``writeOnly`` in the generated
schema and kept out of ``repr`` and ``model_dump``, so a logged or dumped request
body cannot carry a credential. Request models also set ``hide_input_in_errors``,
so a validation error rendered into a log line never echoes what was submitted.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator

__all__ = [
    "LoginRequest",
    "LogoutResponse",
    "MagicLinkConsumeRequest",
    "MagicLinkRequest",
    "MagicLinkRequestedResponse",
    "MfaChallengeResponse",
    "MfaTotpRequest",
    "OAuthErrorResponse",
    "PasswordExpiredResponse",
    "RefreshRequest",
    "TokenResponse",
]


class LoginRequest(BaseModel):
    """Request body for ``POST /api/v1/auth/login`` and the browser sign-in form.

    Serves the JSON login endpoint and the pages at ``/login`` and
    ``/t/{tenant_slug}/login``; those pages take the slug from the path segment
    and build this model with it, so the form itself submits email and password
    only. No password rule is evaluated here: length, composition and the 72-byte
    bcrypt ceiling belong to the password policy, and a rejected password must
    answer the single uniform ``invalid_credentials`` outcome rather than a
    validation error that would disclose a length rule.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    tenant_slug: str = Field(
        pattern=r"^[a-z0-9][a-z0-9-]{2,31}$",
        description="The tenant the attempt belongs to.",
    )
    email: EmailStr = Field(description="The address identifying the account within the tenant.")
    password: str = Field(
        min_length=1,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="The submitted password, verified against the stored bcrypt hash.",
    )
    captcha_token: str | None = Field(
        default=None,
        max_length=2048,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description=(
            "CAPTCHA solution demanded once the identity reaches the failure threshold; "
            "2048 characters is the provider's documented token ceiling, so an over-long "
            "token fails validation without a provider round trip."
        ),
    )


class MfaTotpRequest(BaseModel):
    """Request body for ``POST /api/v1/auth/mfa/totp`` and the browser MFA form.

    Completes a TOTP challenge with a six-digit RFC 6238 code or a single-use
    recovery code, exactly one of the two. The ``mfa_token`` is a self-describing
    single-use handle, so the request carries no tenant or account identifier;
    the monotonic-step guard, the failure counter and the lockout live in the
    TOTP and brute-force modules behind it.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    mfa_token: str = Field(
        min_length=1,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="The single-use challenge handle issued when the first factor succeeded.",
    )
    code: str | None = Field(
        default=None,
        pattern=r"^[0-9]{6}$",
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="Six-digit code for the current 30-second time step.",
    )
    recovery_code: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="One-time recovery code issued at enrolment.",
    )

    @model_validator(mode="after")
    def _exactly_one_factor(self) -> MfaTotpRequest:
        """Require a code or a recovery code, and refuse both or neither.

        The message names the rule and never echoes the submitted values.
        """
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("supply exactly one of code or recovery_code")
        return self


class MagicLinkRequest(BaseModel):
    """Request body for ``POST /api/v1/auth/magic-link`` and the sign-in page form.

    Requests a single-use sign-in link. The model carries no field beyond the
    tenant and the address, so nothing in the request shape can hint at whether
    an account exists and the endpoint answers the same body in either case.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    tenant_slug: str = Field(
        pattern=r"^[a-z0-9][a-z0-9-]{2,31}$",
        description="The tenant the link request belongs to.",
    )
    email: EmailStr = Field(description="The address the sign-in link is sent to.")


class MagicLinkRequestedResponse(BaseModel):
    """The fixed 202 body of ``POST /api/v1/auth/magic-link``.

    Byte-for-byte the same for a known and an unknown address, which is what
    keeps the endpoint from enumerating accounts; the service must never vary
    the sentence.
    """

    status: Literal["accepted"] = "accepted"
    message: str = "If the address has an account, a sign-in link has been sent."


class MagicLinkConsumeRequest(BaseModel):
    """Request body for ``POST /api/v1/auth/magic-link/consume``.

    Carries the single-use token from the emailed link and nothing else: the
    tenant is resolved from the stored token record, so no tenant slug travels
    in the body and a caller cannot steer the redemption at another tenant.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token: str = Field(
        min_length=1,
        max_length=512,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="The single-use token taken from the emailed sign-in link.",
    )


class RefreshRequest(BaseModel):
    """Request body for ``POST /api/v1/auth/refresh``.

    Carries ``refresh_token`` alone: the tenant comes from the stored token
    hash. The endpoint accepts a first-party token whose ``client_id`` is NULL
    and refuses a client-issued token, which redeems only at ``/oauth2/token``
    with client authentication. No ``scope`` field is offered, because refresh
    does not narrow scopes.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    refresh_token: str = Field(
        min_length=1,
        repr=False,
        exclude=True,
        json_schema_extra={"writeOnly": True},
        description="The opaque refresh token issued to the first-party session.",
    )


class LogoutResponse(BaseModel):
    """Response body for ``POST /api/v1/auth/logout``.

    The logout request carries no body: the session is identified by the
    presented bearer access token, and this reports whether the call revoked it.
    """

    revoked: bool = Field(
        description=(
            "True when this call revoked the session; False when it was already revoked or expired."
        )
    )


class TokenResponse(BaseModel):
    """Successful token response of the sign-in endpoints and ``POST /oauth2/token``.

    Shared by ``POST /api/v1/auth/login``, ``/api/v1/auth/mfa/totp``,
    ``/api/v1/auth/magic-link/consume``, ``/api/v1/auth/refresh`` and the OAuth
    token endpoint. It is the one response model carrying an access token, a
    refresh token and an ID token: it goes only to the client that authenticated
    and must never be logged or copied into audit metadata.
    """

    access_token: str = Field(description="RS256-signed JWT access token.")
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int = Field(
        description=(
            "Access-token lifetime in seconds: the effective TTL (client override, else "
            "tenant, else 900), never the refresh lifetime."
        )
    )
    refresh_token: str | None = Field(
        default=None,
        description="Opaque refresh token; present when offline_access was requested or on "
        "a first-party sign-in.",
    )
    id_token: str | None = Field(
        default=None,
        description="Signed ID token, present only when openid was among the granted scopes.",
    )
    scope: str = Field(
        default="",
        description="Granted scopes as one space-delimited string (RFC 6749 section 5.1).",
    )


class MfaChallengeResponse(BaseModel):
    """The 202 body of a sign-in that still owes a TOTP challenge.

    Returned by ``POST /api/v1/auth/login`` and
    ``POST /api/v1/auth/magic-link/consume`` when the user has TOTP enrolled,
    naming the single-use ``mfa_token`` to present at ``POST /api/v1/auth/mfa/totp``.
    """

    mfa_required: Literal[True] = True
    mfa_token: str = Field(description="Single-use 256-bit handle for the pending challenge.")
    expires_in: int = Field(description="Seconds of validity of the challenge handle.")


class PasswordExpiredResponse(BaseModel):
    """The 400 body returned by a sign-in attempt against an expired password.

    The plan reads two ways here: the error envelope fixes two keys, while the
    forced-rotation control requires the short-lived ``purpose=password_change``
    token to reach the client. This shape is the resolution — the envelope keys
    plus the token, which only the password-change endpoint accepts — and no
    other error response extends the envelope.
    """

    error: Literal["password_expired"] = "password_expired"
    error_description: str = Field(
        description="Fixed description from the error catalogue, never built from user input."
    )
    password_change_token: str = Field(
        description="Short-lived JWT carrying purpose=password_change."
    )
    expires_in: int = Field(description="Seconds of validity of the password-change token.")


class OAuthErrorResponse(BaseModel):
    """Error response of the OAuth 2.0 endpoints, reused by the rest of the API.

    RFC 6749 section 5.2 shape for ``POST /oauth2/token``, ``POST /oauth2/revoke``
    and ``POST /oauth2/introspect``, with exactly these two keys. The authorization
    endpoint's ``state`` echo lives in its redirect query string rather than in
    this body, and the code strings themselves belong to the error catalogue.
    """

    error: str = Field(description="Stable error code from the error catalogue.")
    error_description: str | None = Field(
        default=None, description="Human-readable description that discloses no account detail."
    )
