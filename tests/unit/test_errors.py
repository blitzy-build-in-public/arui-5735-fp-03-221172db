"""Unit tests for the error catalogue, the error envelope and the three ASGI handlers.

``src/iam/core/errors.py`` is the one place an error code and the two-key envelope
``{"error": ..., "error_description": ...}`` exist, so these tests pin the catalogue's
consistency, the fixed descriptions (no user input ever interpolated) and the wire shape the
handlers return.
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest
from starlette.exceptions import HTTPException
from starlette.requests import Request

from iam.core.errors import (
    ERROR_CLASSES,
    ERROR_CODES,
    PASSWORD_POLICY_RULES,
    SAFE_DESCRIPTIONS,
    SAML_REJECTION_REASONS,
    AccountLockedError,
    AuditUnavailableError,
    CaptchaRequiredError,
    CaptchaVerificationFailedError,
    ConflictError,
    CsrfValidationError,
    ForbiddenError,
    IamError,
    InsufficientScopeError,
    InternalError,
    InvalidCredentialsError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    MethodNotAllowedError,
    MfaRequiredError,
    NotFoundError,
    PasswordBreachedError,
    PasswordExpiredError,
    PasswordPolicyViolationError,
    RateLimitedError,
    SamlAssertionRejectedError,
    ServiceUnavailableError,
    SessionTerminatedError,
    TokenExpiredError,
    TokenRevokedError,
    UnauthorizedClientError,
    UnsupportedGrantTypeError,
    UnsupportedResponseTypeError,
    code_for_status,
    error_for,
    error_payload,
    error_response,
    http_exception_handler,
    iam_error_handler,
    to_response,
    unhandled_exception_handler,
)

EXPECTED_STATUSES: dict[str, int] = {
    "invalid_credentials": 401,
    "account_locked": 423,
    "captcha_required": 400,
    "captcha_verification_failed": 400,
    "password_expired": 400,
    "password_policy_violation": 400,
    "password_breached": 400,
    "mfa_required": 401,
    "session_terminated": 401,
    "token_expired": 401,
    "token_revoked": 401,
    "invalid_grant": 400,
    "invalid_scope": 400,
    "unauthorized_client": 401,
    "insufficient_scope": 403,
    "forbidden": 403,
    "not_found": 404,
    "audit_unavailable": 500,
    "service_unavailable": 503,
    "invalid_request": 400,
    "method_not_allowed": 405,
    "internal_error": 500,
    "rate_limited": 429,
    "csrf_validation_failed": 403,
    "conflict": 409,
    "saml_assertion_rejected": 400,
    "unsupported_grant_type": 400,
    "unsupported_response_type": 400,
}

STATUS_CODES: dict[int, str] = {
    400: "invalid_request",
    401: "invalid_credentials",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    406: "invalid_request",
    409: "conflict",
    413: "invalid_request",
    415: "invalid_request",
    422: "invalid_request",
    429: "rate_limited",
    500: "internal_error",
    503: "service_unavailable",
}


def _request(route_path: str | None = None) -> Request:
    scope: dict[str, object] = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/auth/login",
        "raw_path": b"/api/v1/auth/login",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    if route_path is not None:
        scope["route"] = SimpleNamespace(path=route_path)
    return Request(scope)


def _body(response: object) -> dict[str, str]:
    return json.loads(response.body)  # type: ignore[attr-defined]


def test_the_catalogue_holds_the_expected_codes_and_statuses() -> None:
    assert set(EXPECTED_STATUSES) == ERROR_CODES
    assert set(ERROR_CLASSES) == set(EXPECTED_STATUSES)
    assert set(SAFE_DESCRIPTIONS) == set(EXPECTED_STATUSES)
    for code, error_class in ERROR_CLASSES.items():
        assert error_class.code == code
        assert error_class.http_status == EXPECTED_STATUSES[code]
        assert error_class.safe_message == SAFE_DESCRIPTIONS[code]


def test_every_code_is_a_lowercase_snake_case_identifier_and_unique() -> None:
    assert len(ERROR_CLASSES) == len(EXPECTED_STATUSES)
    for code in ERROR_CODES:
        assert code
        assert code == code.lower()
        assert " " not in code
        assert "-" not in code
        assert code.replace("_", "").isalpha()


def test_every_error_class_defaults_its_description_to_the_fixed_text() -> None:
    for code, error_class in ERROR_CLASSES.items():
        error = error_class()
        assert isinstance(error, IamError)
        assert error.description == SAFE_DESCRIPTIONS[code]
        assert error.code == code
        assert error.http_status == EXPECTED_STATUSES[code]
        assert str(error) == f"{code}: {SAFE_DESCRIPTIONS[code]}"


def test_an_explicit_description_replaces_the_fixed_text() -> None:
    assert InvalidRequestError("Field is required.").description == "Field is required."
    assert str(NotFoundError("Nothing here.")) == "not_found: Nothing here."


def test_each_named_error_class_is_in_the_catalogue() -> None:
    named = (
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
    assert frozenset(error.code for error in named) == ERROR_CODES


def test_bearer_challenge_headers_reach_the_wire() -> None:
    for error_class in (
        InvalidCredentialsError,
        MfaRequiredError,
        SessionTerminatedError,
        TokenExpiredError,
        TokenRevokedError,
        UnauthorizedClientError,
    ):
        assert error_class().headers == {"WWW-Authenticate": "Bearer"}
    assert InsufficientScopeError().headers == {
        "WWW-Authenticate": 'Bearer error="insufficient_scope"'
    }
    assert ForbiddenError().headers == {}


def test_caller_headers_merge_with_the_defaults_and_the_callers_win() -> None:
    error = TokenExpiredError(headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    assert error.headers == {"WWW-Authenticate": 'Bearer error="invalid_token"'}
    error = ForbiddenError(headers={"X-Request-Id": "abc"})
    assert error.headers == {"X-Request-Id": "abc"}


def test_account_locked_error_carries_and_validates_the_retry_after() -> None:
    locked = AccountLockedError(retry_after=900)
    assert locked.retry_after == 900
    assert locked.headers == {"Retry-After": "900"}
    assert locked.http_status == 423
    assert AccountLockedError(retry_after=0).retry_after == 0
    assert AccountLockedError(retry_after=0).headers == {"Retry-After": "0"}
    assert AccountLockedError().headers == {}
    assert AccountLockedError(retry_after=30, headers={"Retry-After": "5"}).headers == {
        "Retry-After": "5"
    }
    with pytest.raises(ValueError):
        AccountLockedError(retry_after=-1)


def test_rate_limited_error_carries_and_validates_the_retry_after() -> None:
    limited = RateLimitedError(retry_after=30)
    assert limited.retry_after == 30
    assert limited.headers == {"Retry-After": "30"}
    assert limited.http_status == 429
    assert RateLimitedError().retry_after is None
    assert RateLimitedError().headers == {}
    with pytest.raises(ValueError):
        RateLimitedError(retry_after=0)
    with pytest.raises(ValueError):
        RateLimitedError(retry_after=-5)


def test_password_policy_violation_names_only_a_catalogue_rule() -> None:
    for rule in PASSWORD_POLICY_RULES:
        error = PasswordPolicyViolationError(rule)
        assert error.rule == rule
        assert error.description.endswith(f"Rule: {rule}.")
        assert error.description.startswith(PasswordPolicyViolationError.safe_message)
    assert PasswordPolicyViolationError().rule is None
    assert PasswordPolicyViolationError().description == (PasswordPolicyViolationError.safe_message)
    explicit = PasswordPolicyViolationError("min_length", description="Fixed text.")
    assert explicit.description == "Fixed text."
    with pytest.raises(ValueError):
        PasswordPolicyViolationError("sup3r-s3cret-password")


def test_saml_rejection_keeps_the_reason_for_audit_only() -> None:
    for reason in SAML_REJECTION_REASONS:
        error = SamlAssertionRejectedError(reason)
        assert error.reason == reason
        assert error.description == SamlAssertionRejectedError.safe_message
    assert SamlAssertionRejectedError().reason is None
    assert SamlAssertionRejectedError(description="Fixed text.").description == "Fixed text."
    with pytest.raises(ValueError):
        SamlAssertionRejectedError("not-a-rejection-reason")


def test_error_for_builds_the_class_of_a_known_code_only() -> None:
    error = error_for("not_found")
    assert isinstance(error, NotFoundError)
    assert error.description == NotFoundError.safe_message
    assert error_for("not_found", "Nothing here.", headers={"X": "1"}).headers == {"X": "1"}
    with pytest.raises(KeyError):
        error_for("invented_code")


def test_error_payload_is_the_two_key_envelope() -> None:
    assert error_payload("account_locked") == {
        "error": "account_locked",
        "error_description": AccountLockedError.safe_message,
    }
    assert error_payload("not_found", "Fixed text.") == {
        "error": "not_found",
        "error_description": "Fixed text.",
    }
    with pytest.raises(ValueError):
        error_payload("invented_code")


def test_error_response_defaults_the_status_and_honours_an_override() -> None:
    default = error_response("not_found")
    assert default.status_code == 404
    assert _body(default) == {
        "error": "not_found",
        "error_description": NotFoundError.safe_message,
    }
    overridden = error_response("invalid_request", http_status=422, headers={"X": "1"})
    assert overridden.status_code == 422
    assert overridden.headers["x"] == "1"
    with pytest.raises(ValueError):
        error_response("invented_code")


def test_to_response_passes_the_headers_through() -> None:
    response = to_response(AccountLockedError(retry_after=42))
    assert response.status_code == 423
    assert response.headers["retry-after"] == "42"
    assert _body(response) == {
        "error": "account_locked",
        "error_description": AccountLockedError.safe_message,
    }
    plain = to_response(NotFoundError())
    assert plain.status_code == 404
    assert "retry-after" not in plain.headers


def test_code_for_status_maps_the_framework_statuses() -> None:
    for status, code in STATUS_CODES.items():
        assert code_for_status(status) == code


def test_code_for_status_falls_back_by_range() -> None:
    assert code_for_status(418) == InvalidRequestError.code
    assert code_for_status(499) == InvalidRequestError.code
    assert code_for_status(502) == InternalError.code
    assert code_for_status(599) == InternalError.code


async def test_iam_error_handler_serialises_an_iam_error() -> None:
    response = await iam_error_handler(_request(), RateLimitedError(retry_after=7))
    assert response.status_code == 429
    assert response.headers["retry-after"] == "7"
    assert _body(response)["error"] == "rate_limited"


async def test_iam_error_handler_falls_back_for_anything_else(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="iam.errors")
    response = await iam_error_handler(_request(), RuntimeError("secret-token-value"))
    assert response.status_code == 500
    assert _body(response) == {
        "error": "internal_error",
        "error_description": InternalError.safe_message,
    }
    assert "secret-token-value" not in response.body.decode()
    assert len(caplog.records) == 1


async def test_http_exception_handler_translates_a_framework_exception() -> None:
    response = await http_exception_handler(
        _request(), HTTPException(status_code=404, detail="path /secret-token-value")
    )
    assert response.status_code == 404
    assert _body(response) == {
        "error": "not_found",
        "error_description": NotFoundError.safe_message,
    }
    assert b"secret-token-value" not in response.body
    limited = await http_exception_handler(
        _request(), HTTPException(status_code=429, detail="slow down", headers={"Retry-After": "9"})
    )
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "9"
    assert _body(limited)["error"] == "rate_limited"


async def test_http_exception_handler_falls_back_for_a_non_http_exception(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="iam.errors")
    response = await http_exception_handler(_request(), ValueError("boom"))
    assert response.status_code == 500
    assert _body(response)["error"] == "internal_error"
    assert len(caplog.records) == 1


async def test_unhandled_exception_handler_logs_once_and_leaks_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="iam.errors")
    response = await unhandled_exception_handler(_request(), RuntimeError("secret-token-value"))
    assert response.status_code == 500
    assert _body(response) == {
        "error": "internal_error",
        "error_description": InternalError.safe_message,
    }
    assert b"secret-token-value" not in response.body
    assert len(caplog.records) == 1
    assert caplog.records[0].name == "iam.errors"
    assert caplog.records[0].exc_info is not None


async def test_unhandled_exception_handler_logs_the_route_template_not_the_path(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.ERROR, logger="iam.errors")
    request = _request(route_path="/api/v1/users/{user_id}")
    await unhandled_exception_handler(request, RuntimeError("boom"))
    assert len(caplog.records) == 1
    assert (
        caplog.records[0].getMessage() == "unhandled error processing POST /api/v1/users/{user_id}"
    )
    caplog.clear()
    await unhandled_exception_handler(_request(), RuntimeError("boom"))
    assert len(caplog.records) == 1
    assert caplog.records[0].getMessage() == "unhandled error processing POST"
