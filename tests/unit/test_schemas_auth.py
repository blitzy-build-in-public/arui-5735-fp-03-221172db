"""Validation behaviour of the authentication payload schemas (``iam.schemas.auth``).

The properties asserted here are the security-relevant ones the module docstring claims: the
tenant slug pattern, the exactly-one-factor rule of the TOTP challenge, and the promise that a
submitted password, CAPTCHA token, magic-link token or refresh token stays out of ``repr`` and
``model_dump``.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from iam.schemas.auth import (
    LoginRequest,
    LogoutResponse,
    MagicLinkConsumeRequest,
    MagicLinkRequest,
    MagicLinkRequestedResponse,
    MfaChallengeResponse,
    MfaTotpRequest,
    OAuthErrorResponse,
    PasswordExpiredResponse,
    RefreshRequest,
    TokenResponse,
)

VALID_SLUG = "acme"
VALID_EMAIL = "user@example.com"


def test_login_request_accepts_a_valid_payload() -> None:
    request = LoginRequest(tenant_slug=VALID_SLUG, email=VALID_EMAIL, password="pw")
    assert request.tenant_slug == VALID_SLUG
    assert request.email == VALID_EMAIL
    assert request.captcha_token is None


def test_login_request_keeps_the_password_out_of_repr_and_dump() -> None:
    request = LoginRequest(tenant_slug=VALID_SLUG, email=VALID_EMAIL, password="hunter2-secret")
    assert "hunter2-secret" not in repr(request)
    assert "password" not in request.model_dump()


def test_login_request_keeps_the_captcha_token_out_of_repr_and_dump() -> None:
    request = LoginRequest(
        tenant_slug=VALID_SLUG,
        email=VALID_EMAIL,
        password="pw",
        captcha_token="captcha-token-value",
    )
    assert "captcha-token-value" not in repr(request)
    assert "captcha_token" not in request.model_dump()


@pytest.mark.parametrize("slug", ["abc", "a1-2", "acme", "a" * 32])
def test_login_request_accepts_a_tenant_slug_inside_the_pattern(slug: str) -> None:
    assert LoginRequest(tenant_slug=slug, email=VALID_EMAIL, password="pw").tenant_slug == slug


@pytest.mark.parametrize("slug", ["", "ab", "ACME", "-acme", "acme_1", "a" * 33])
def test_login_request_refuses_a_tenant_slug_outside_the_pattern(slug: str) -> None:
    with pytest.raises(ValidationError):
        LoginRequest(tenant_slug=slug, email=VALID_EMAIL, password="pw")


def test_login_request_refuses_an_invalid_email_and_an_empty_password() -> None:
    with pytest.raises(ValidationError):
        LoginRequest(tenant_slug=VALID_SLUG, email="not-an-email", password="pw")
    with pytest.raises(ValidationError):
        LoginRequest(tenant_slug=VALID_SLUG, email=VALID_EMAIL, password="")


def test_login_request_refuses_an_unexpected_field() -> None:
    with pytest.raises(ValidationError):
        LoginRequest(tenant_slug=VALID_SLUG, email=VALID_EMAIL, password="pw", tenant_id="x")


def test_mfa_request_accepts_a_code_alone_and_a_recovery_code_alone() -> None:
    with_code = MfaTotpRequest(mfa_token="tok", code="123456")
    assert with_code.code == "123456"
    assert with_code.recovery_code is None
    with_recovery = MfaTotpRequest(mfa_token="tok", recovery_code="abcd-efgh")
    assert with_recovery.recovery_code == "abcd-efgh"
    assert with_recovery.code is None


def test_mfa_request_refuses_neither_factor_and_both_factors() -> None:
    with pytest.raises(ValidationError):
        MfaTotpRequest(mfa_token="tok")
    with pytest.raises(ValidationError):
        MfaTotpRequest(mfa_token="tok", code="123456", recovery_code="abcd-efgh")


@pytest.mark.parametrize("code", ["12345", "1234567", "abcdef", "12 456"])
def test_mfa_request_refuses_a_code_that_is_not_six_digits(code: str) -> None:
    with pytest.raises(ValidationError):
        MfaTotpRequest(mfa_token="tok", code=code)


def test_mfa_request_refuses_an_empty_mfa_token_and_keeps_the_handles_hidden() -> None:
    with pytest.raises(ValidationError):
        MfaTotpRequest(mfa_token="", code="123456")
    request = MfaTotpRequest(mfa_token="mfa-handle-value", code="123456")
    assert "mfa-handle-value" not in repr(request)
    assert request.model_dump() == {}


def test_magic_link_request_carries_only_slug_and_email() -> None:
    request = MagicLinkRequest(tenant_slug=VALID_SLUG, email=VALID_EMAIL)
    assert set(request.model_dump()) == {"tenant_slug", "email"}
    with pytest.raises(ValidationError):
        MagicLinkRequest(tenant_slug="AB", email=VALID_EMAIL)
    with pytest.raises(ValidationError):
        MagicLinkRequest(tenant_slug=VALID_SLUG, email="nope")


def test_magic_link_requested_response_is_the_fixed_accepted_body() -> None:
    response = MagicLinkRequestedResponse()
    assert response.status == "accepted"
    assert response.message == "If the address has an account, a sign-in link has been sent."


def test_magic_link_consume_request_requires_a_bounded_token_kept_out_of_dump() -> None:
    request = MagicLinkConsumeRequest(token="one-time-token-value")
    assert "one-time-token-value" not in repr(request)
    assert request.model_dump() == {}
    with pytest.raises(ValidationError):
        MagicLinkConsumeRequest(token="")
    with pytest.raises(ValidationError):
        MagicLinkConsumeRequest(token="t" * 513)


def test_refresh_request_requires_a_token_kept_out_of_dump() -> None:
    request = RefreshRequest(refresh_token="opaque-refresh-value")
    assert "opaque-refresh-value" not in repr(request)
    assert request.model_dump() == {}
    with pytest.raises(ValidationError):
        RefreshRequest(refresh_token="")


def test_logout_response_requires_the_revoked_flag() -> None:
    assert LogoutResponse(revoked=True).revoked is True
    with pytest.raises(ValidationError):
        LogoutResponse()


def test_token_response_defaults_and_required_fields() -> None:
    response = TokenResponse(access_token="jwt", expires_in=900)
    assert response.token_type == "Bearer"
    assert response.scope == ""
    assert response.refresh_token is None
    assert response.id_token is None
    with pytest.raises(ValidationError):
        TokenResponse(access_token="jwt")
    with pytest.raises(ValidationError):
        TokenResponse(access_token="jwt", expires_in=900, token_type="MAC")


def test_mfa_challenge_response_carries_the_handle_and_its_lifetime() -> None:
    response = MfaChallengeResponse(mfa_token="handle", expires_in=300)
    assert response.mfa_required is True
    with pytest.raises(ValidationError):
        MfaChallengeResponse(mfa_token="handle")


def test_password_expired_response_carries_the_change_token() -> None:
    response = PasswordExpiredResponse(
        error_description="The password has expired and must be changed.",
        password_change_token="jwt",
        expires_in=300,
    )
    assert response.error == "password_expired"
    with pytest.raises(ValidationError):
        PasswordExpiredResponse(
            error_description="The password has expired and must be changed.",
            password_change_token="jwt",
        )
    with pytest.raises(ValidationError):
        PasswordExpiredResponse(
            error="invalid_grant",
            error_description="x",
            password_change_token="jwt",
            expires_in=300,
        )


def test_oauth_error_response_is_the_two_key_envelope() -> None:
    response = OAuthErrorResponse(error="invalid_request")
    assert response.error_description is None
    assert response.model_dump() == {"error": "invalid_request", "error_description": None}
    with pytest.raises(ValidationError):
        OAuthErrorResponse()
