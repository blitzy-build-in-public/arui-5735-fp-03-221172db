"""The authoritative error-code set and the single error envelope.

Every failure this application reports to a client is one of the codes in :data:`ERROR_CODES`,
rendered through one envelope::

    {"error": "<code>", "error_description": "<fixed text>"}

The shape matches RFC 6749 section 5.2 for the OAuth 2.0 endpoints and is reused for the REST,
browser and console surfaces, so a client parses one shape everywhere. Descriptions are fixed,
module-authored strings: nothing in this module interpolates user input, request data or
exception text, and no code or message discloses whether an account exists.

The module imports the standard library and Starlette only, so it stays usable from scripts and
tests without an application instance; ``iam.main.create_app`` registers the three handlers with
``app.add_exception_handler``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from types import MappingProxyType
from typing import ClassVar, Final

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

__all__ = [
    "ERROR_CLASSES",
    "ERROR_CODES",
    "PASSWORD_POLICY_RULES",
    "SAFE_DESCRIPTIONS",
    "SAML_REJECTION_REASONS",
    "AccountLockedError",
    "AuditUnavailableError",
    "CaptchaRequiredError",
    "CaptchaVerificationFailedError",
    "ConflictError",
    "CsrfValidationError",
    "ForbiddenError",
    "IamError",
    "InsufficientScopeError",
    "InternalError",
    "InvalidCredentialsError",
    "InvalidGrantError",
    "InvalidRequestError",
    "InvalidScopeError",
    "MethodNotAllowedError",
    "MfaRequiredError",
    "NotFoundError",
    "PasswordBreachedError",
    "PasswordExpiredError",
    "PasswordPolicyViolationError",
    "RateLimitedError",
    "SamlAssertionRejectedError",
    "ServiceUnavailableError",
    "SessionTerminatedError",
    "TokenExpiredError",
    "TokenRevokedError",
    "UnauthorizedClientError",
    "UnsupportedGrantTypeError",
    "UnsupportedResponseTypeError",
    "code_for_status",
    "error_for",
    "error_payload",
    "error_response",
    "http_exception_handler",
    "iam_error_handler",
    "to_response",
    "unhandled_exception_handler",
]

#: The password rules a policy violation may name. Closed, because the rule name is the only
#: tenant or password detail that reaches a client (never the policy value, never the password).
PASSWORD_POLICY_RULES: Final[frozenset[str]] = frozenset(
    {"min_length", "classes_required", "max_bytes", "reused"}
)

#: The reasons a SAML message may be rejected. Closed, and used as audit metadata only: the
#: client receives the error's fixed message.
SAML_REJECTION_REASONS: Final[frozenset[str]] = frozenset(
    {
        "signature_missing",
        "algorithm_not_allowed",
        "signature_does_not_cover",
        "destination_missing",
        "destination_mismatch",
        "audience_mismatch",
        "recipient_mismatch",
        "assertion_replayed",
        "response_unsolicited",
        "in_response_to_unknown",
        "expired",
        "not_yet_valid",
        "request_invalid",
        "entity_unknown",
    }
)

#: RFC 6750 section 3 challenge for a protected resource that rejected a bearer credential.
_BEARER_CHALLENGE: Final[Mapping[str, str]] = MappingProxyType({"WWW-Authenticate": "Bearer"})

#: RFC 6750 section 3 challenge for a token that lacks the scope the resource requires.
_INSUFFICIENT_SCOPE_CHALLENGE: Final[Mapping[str, str]] = MappingProxyType(
    {"WWW-Authenticate": 'Bearer error="insufficient_scope"'}
)


def _envelope(code: str, description: str) -> dict[str, str]:
    """Build the error envelope. The two-key shape exists here and nowhere else."""
    return {"error": code, "error_description": description}


def _retry_headers(retry_after: int | None, headers: Mapping[str, str] | None) -> dict[str, str]:
    """Combine a ``Retry-After`` value with caller-supplied headers, the caller's winning."""
    merged: dict[str, str] = {}
    if retry_after is not None:
        merged["Retry-After"] = str(retry_after)
    if headers is not None:
        merged.update(headers)
    return merged


class IamError(Exception):
    """Base class of every failure this service reports to a client.

    Subclasses fix ``code``, ``http_status`` and ``safe_message`` as class attributes and may
    narrow ``default_headers``. ``description`` defaults to ``safe_message``; a caller that
    overrides it must pass a fixed, module-authored string, because the description is sent to
    the client verbatim. Nothing here may carry a password, TOTP secret, recovery code, refresh
    token, authorization code, client secret or private key.
    """

    code: ClassVar[str] = "internal_error"
    http_status: ClassVar[int] = 500
    safe_message: ClassVar[str] = "An unexpected error occurred."
    default_headers: ClassVar[Mapping[str, str]] = MappingProxyType({})

    def __init__(
        self,
        description: str | None = None,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self.description: str = type(self).safe_message if description is None else description
        merged = dict(type(self).default_headers)
        if headers is not None:
            merged.update(headers)
        self.headers: dict[str, str] = merged
        super().__init__(self.description)

    def __str__(self) -> str:
        return f"{self.code}: {self.description}"


class InvalidCredentialsError(IamError):
    """A credential did not verify: wrong password, wrong TOTP code, dead magic link, bad token.

    One fixed text for every case, so a failed authentication never hints whether an account
    exists.
    """

    code = "invalid_credentials"
    http_status = 401
    safe_message = "Authentication failed."
    default_headers = _BEARER_CHALLENGE


class AccountLockedError(IamError):
    """The identity is locked after its fifth consecutive failure.

    ``retry_after`` is the seconds remaining until the lock expires and becomes the
    ``Retry-After`` header. Zero is accepted because a lock can be inside its final second; a
    negative value is a caller defect. The message says nothing about the password.
    """

    code = "account_locked"
    http_status = 423
    safe_message = "The account is locked."

    def __init__(
        self,
        description: str | None = None,
        *,
        retry_after: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if retry_after is not None and retry_after < 0:
            raise ValueError("retry_after must not be negative")
        self.retry_after: int | None = retry_after
        super().__init__(description, headers=_retry_headers(retry_after, headers))


class CaptchaRequiredError(IamError):
    """The failure counter reached the CAPTCHA threshold and no valid CAPTCHA token came with it."""

    code = "captcha_required"
    http_status = 400
    safe_message = "A CAPTCHA challenge is required."


class CaptchaVerificationFailedError(IamError):
    """The CAPTCHA token was rejected, or the verifier was unreachable and the gate fails closed."""

    code = "captcha_verification_failed"
    http_status = 400
    safe_message = "CAPTCHA verification failed."


class PasswordExpiredError(IamError):
    """The password is older than the tenant's maximum age, evaluated at session issuance."""

    code = "password_expired"
    http_status = 400
    safe_message = "The password has expired and must be changed."


class PasswordPolicyViolationError(IamError):
    """The password failed one rule of the tenant's policy; the description names that rule.

    ``rule`` is validated against :data:`PASSWORD_POLICY_RULES` before it appears in the
    description, so neither the policy's values nor the submitted password can reach a client.
    """

    code = "password_policy_violation"
    http_status = 400
    safe_message = "The password does not satisfy the password policy."

    def __init__(
        self,
        rule: str | None = None,
        *,
        description: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if rule is not None and rule not in PASSWORD_POLICY_RULES:
            # The offered value is left out on purpose: a mis-call could pass a password.
            raise ValueError("unknown password policy rule")
        self.rule: str | None = rule
        if description is None and rule is not None:
            description = f"{type(self).safe_message} Rule: {rule}."
        super().__init__(description, headers=headers)


class PasswordBreachedError(IamError):
    """The password matched a known data breach with a non-zero count."""

    code = "password_breached"
    http_status = 400
    safe_message = "The password appears in a known data breach and cannot be used."


class MfaRequiredError(IamError):
    """A credential has not completed the TOTP second factor the account requires.

    The interactive login path answers 202 with an ``mfa_token`` rather than this error.
    """

    code = "mfa_required"
    http_status = 401
    safe_message = "Multi-factor authentication is required."
    default_headers = _BEARER_CHALLENGE


class SessionTerminatedError(IamError):
    """The session ended: revoked, or evicted for exceeding the tenant's concurrent-session cap."""

    code = "session_terminated"
    http_status = 401
    safe_message = "The session has ended."
    default_headers = _BEARER_CHALLENGE


class TokenExpiredError(IamError):
    """An access token's ``exp`` passed, beyond the 30-second leeway."""

    code = "token_expired"
    http_status = 401
    safe_message = "The access token has expired."
    default_headers = _BEARER_CHALLENGE


class TokenRevokedError(IamError):
    """A token sits on its ``jti`` denylist, or its ``sid`` session carries a revocation marker."""

    code = "token_revoked"
    http_status = 401
    safe_message = "The token has been revoked."
    default_headers = _BEARER_CHALLENGE


class InvalidGrantError(IamError):
    """An authorization code or refresh token is replayed, expired or revoked."""

    code = "invalid_grant"
    http_status = 400
    safe_message = "The authorization grant is invalid."


class InvalidScopeError(IamError):
    """A requested scope is not a subset of the scopes the client is registered for."""

    code = "invalid_scope"
    http_status = 400
    safe_message = (
        "The requested scope is invalid, unknown, or exceeds the scope granted to the client."
    )


class UnauthorizedClientError(IamError):
    """The authenticated client may not use the grant type it asked for."""

    code = "unauthorized_client"
    http_status = 401
    safe_message = "The client is not authorized to use this authorization grant type."
    default_headers = _BEARER_CHALLENGE


class InsufficientScopeError(IamError):
    """An access token verified, but without the scope the protected resource requires."""

    code = "insufficient_scope"
    http_status = 403
    safe_message = "The access token does not carry the required scope."
    default_headers = _INSUFFICIENT_SCOPE_CHALLENGE


class ForbiddenError(IamError):
    """The principal lacks the permission a route or console action requires.

    The permission name goes to the ``authorization.denied`` audit event, never to the client.
    """

    code = "forbidden"
    http_status = 403
    safe_message = "The request is not permitted."


class NotFoundError(IamError):
    """An unknown identifier, and any cross-tenant mismatch.

    A token from another tenant, a session whose tenant differs from the client's and a slug
    that disagrees with the magic-link record all answer this code rather than ``forbidden``, so
    the response never confirms that another tenant's resource exists.
    """

    code = "not_found"
    http_status = 404
    safe_message = "The requested resource was not found."


class AuditUnavailableError(IamError):
    """An audit append failed, so the audited change did not happen either.

    The control fails closed: a change is never committed without its audit entry.
    """

    code = "audit_unavailable"
    http_status = 500
    safe_message = "The action could not be recorded and was not performed."


class ServiceUnavailableError(IamError):
    """PostgreSQL or Redis is unreachable, the audit lock timed out, or no signing key is usable."""

    code = "service_unavailable"
    http_status = 503
    safe_message = "The service is temporarily unavailable."


class InvalidRequestError(IamError):
    """A malformed payload, a refused parameter, or a framework-level 406/413/415/422."""

    code = "invalid_request"
    http_status = 400
    safe_message = "The request is invalid."


class MethodNotAllowedError(IamError):
    """The route exists but not for this HTTP method."""

    code = "method_not_allowed"
    http_status = 405
    safe_message = "The method is not allowed for this resource."


class InternalError(IamError):
    """An unhandled exception. The one class whose name does not end in ``Error``."""

    code = "internal_error"
    http_status = 500
    safe_message = "An unexpected error occurred."


class RateLimitedError(IamError):
    """A sliding-window limit was exceeded.

    ``retry_after`` is the seconds until the window frees and becomes the ``Retry-After``
    header; it must be at least one second, because a zero-length window is a caller defect.
    """

    code = "rate_limited"
    http_status = 429
    safe_message = "Too many requests. Retry later."

    def __init__(
        self,
        description: str | None = None,
        *,
        retry_after: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if retry_after is not None and retry_after < 1:
            raise ValueError("retry_after must be at least one second")
        self.retry_after: int | None = retry_after
        super().__init__(description, headers=_retry_headers(retry_after, headers))


class CsrfValidationError(IamError):
    """A console or sign-in form post arrived without a valid CSRF token."""

    code = "csrf_validation_failed"
    http_status = 403
    safe_message = "The form could not be verified."


class ConflictError(IamError):
    """A globally unique identifier collided on registration, or a role deletion was refused."""

    code = "conflict"
    http_status = 409
    safe_message = "The resource already exists."


class SamlAssertionRejectedError(IamError):
    """A SAML message failed an intake check.

    ``reason`` is validated against :data:`SAML_REJECTION_REASONS` and kept on the instance for
    the audit metadata only: the client receives the fixed message.
    """

    code = "saml_assertion_rejected"
    http_status = 400
    safe_message = "The SAML message was rejected."

    def __init__(
        self,
        reason: str | None = None,
        *,
        description: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        if reason is not None and reason not in SAML_REJECTION_REASONS:
            raise ValueError("unknown SAML rejection reason")
        self.reason: str | None = reason
        super().__init__(description, headers=headers)


class UnsupportedGrantTypeError(IamError):
    """A token request named a grant this server does not implement."""

    code = "unsupported_grant_type"
    http_status = 400
    safe_message = "The authorization grant type is not supported."


class UnsupportedResponseTypeError(IamError):
    """An authorization request whose ``response_type`` is anything but ``code``."""

    code = "unsupported_response_type"
    http_status = 400
    safe_message = "The authorization response type is not supported."


_ALL_CLASSES: Final[tuple[type[IamError], ...]] = (
    InvalidCredentialsError,
    AccountLockedError,
    CaptchaRequiredError,
    CaptchaVerificationFailedError,
    PasswordExpiredError,
    PasswordPolicyViolationError,
    PasswordBreachedError,
    MfaRequiredError,
    SessionTerminatedError,
    TokenExpiredError,
    TokenRevokedError,
    InvalidGrantError,
    InvalidScopeError,
    UnauthorizedClientError,
    InsufficientScopeError,
    ForbiddenError,
    NotFoundError,
    AuditUnavailableError,
    ServiceUnavailableError,
    InvalidRequestError,
    MethodNotAllowedError,
    InternalError,
    RateLimitedError,
    CsrfValidationError,
    ConflictError,
    SamlAssertionRejectedError,
    UnsupportedGrantTypeError,
    UnsupportedResponseTypeError,
)

#: Every code this service can report, and the complete set ``docs/api.md`` enumerates.
ERROR_CODES: Final[frozenset[str]] = frozenset(error_class.code for error_class in _ALL_CLASSES)

#: The exception class to raise for each code, keyed by that code.
ERROR_CLASSES: Final[Mapping[str, type[IamError]]] = MappingProxyType(
    {error_class.code: error_class for error_class in _ALL_CLASSES}
)

#: The fixed description each code carries, keyed by that code.
SAFE_DESCRIPTIONS: Final[Mapping[str, str]] = MappingProxyType(
    {error_class.code: error_class.safe_message for error_class in _ALL_CLASSES}
)

_STATUS_CODE_MAP: Final[Mapping[int, str]] = MappingProxyType(
    {
        400: InvalidRequestError.code,
        401: InvalidCredentialsError.code,
        403: ForbiddenError.code,
        404: NotFoundError.code,
        405: MethodNotAllowedError.code,
        406: InvalidRequestError.code,
        409: ConflictError.code,
        413: InvalidRequestError.code,
        415: InvalidRequestError.code,
        422: InvalidRequestError.code,
        429: RateLimitedError.code,
        500: InternalError.code,
        503: ServiceUnavailableError.code,
    }
)

_LOGGER: Final[logging.Logger] = logging.getLogger("iam.errors")


def error_for(
    code: str,
    description: str | None = None,
    *,
    headers: Mapping[str, str] | None = None,
) -> IamError:
    """Build the exception for ``code``, for a caller that knows only the code string.

    Raises:
        KeyError: ``code`` is not one of :data:`ERROR_CODES`. A development-time failure, so an
            invented code can never reach a client.
    """
    return ERROR_CLASSES[code](description=description, headers=headers)


def error_payload(code: str, description: str | None = None) -> dict[str, str]:
    """Return the error envelope for ``code``, defaulting the description to its fixed text.

    Raises:
        ValueError: ``code`` is not one of :data:`ERROR_CODES`.
    """
    safe_message = SAFE_DESCRIPTIONS.get(code)
    if safe_message is None:
        raise ValueError("unknown error code")
    return _envelope(code, safe_message if description is None else description)


def error_response(
    code: str,
    description: str | None = None,
    *,
    http_status: int | None = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Serialise ``code`` as the error envelope without raising.

    ``http_status`` defaults to the status the code carries; a caller overrides it only to
    preserve the framework's own status for a mapped 4xx.

    Raises:
        ValueError: ``code`` is not one of :data:`ERROR_CODES`.
    """
    error_class = ERROR_CLASSES.get(code)
    if error_class is None:
        raise ValueError("unknown error code")
    return JSONResponse(
        content=error_payload(code, description),
        status_code=error_class.http_status if http_status is None else http_status,
        headers=None if headers is None else dict(headers),
    )


def to_response(exc: IamError) -> JSONResponse:
    """Serialise an :class:`IamError`, passing its headers through to the client.

    This is how ``Retry-After`` and ``WWW-Authenticate`` reach the caller.
    """
    return JSONResponse(
        content=_envelope(exc.code, exc.description),
        status_code=exc.http_status,
        headers=exc.headers or None,
    )


def code_for_status(status_code: int) -> str:
    """Map a framework-level HTTP status to the stable code reported for it."""
    mapped = _STATUS_CODE_MAP.get(status_code)
    if mapped is not None:
        return mapped
    return InternalError.code if status_code >= 500 else InvalidRequestError.code


def _request_target(request: Request) -> str:
    """Return a loggable request target: the method plus the matched route template.

    The raw path is left out on purpose, because a path segment can itself be a bearer
    credential; the matched route's template names the endpoint without naming its values.
    """
    template = getattr(request.scope.get("route"), "path", None)
    if isinstance(template, str):
        return f"{request.method} {template}"
    return request.method


async def iam_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Serialise an :class:`IamError`; anything else is treated as an unhandled failure."""
    if isinstance(exc, IamError):
        return to_response(exc)
    return await unhandled_exception_handler(request, exc)


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Translate a framework :class:`~starlette.exceptions.HTTPException` into the envelope.

    ``exc.detail`` is discarded: a framework detail can echo a path or a parameter back to the
    caller. The status is preserved, mapped to its stable code, and any headers are kept.
    """
    if not isinstance(exc, HTTPException):
        return await unhandled_exception_handler(request, exc)
    return error_response(
        code_for_status(exc.status_code),
        http_status=exc.status_code,
        headers=exc.headers,
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Log an unhandled failure once and answer ``internal_error``.

    ``str(exc)`` never reaches the caller: the response carries the fixed description, and the
    traceback goes to the ``iam.errors`` logger, whose formatter renders it alongside the
    request identifier.
    """
    _LOGGER.error(
        "unhandled error processing %s",
        _request_target(request),
        exc_info=exc,
    )
    return error_response(InternalError.code)
