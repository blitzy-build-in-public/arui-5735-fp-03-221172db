"""Validation behaviour of the tenant policy and signing-key schemas (``iam.schemas.settings``).

The defaults asserted here are the values the plan fixes: a 12-character minimum, three character
classes, the 72-byte bcrypt ceiling, a 90-day maximum age, lockout on the fifth failure, CAPTCHA
from the third, a 15-minute lockout and a 250 ms / 2000 ms delay schedule.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from iam.schemas.settings import (
    BruteForcePolicy,
    KeyRotateRequest,
    KeyRotateResponse,
    PasswordPolicy,
    SigningKeyList,
    SigningKeyRead,
    TenantSettingsRead,
    TenantSettingsUpdate,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)


def test_password_policy_defaults_match_the_plan() -> None:
    policy = PasswordPolicy()
    assert policy.min_length == 12
    assert policy.classes_required == 3
    assert policy.max_bytes == 72
    assert policy.password_max_age_days == 90


def test_password_policy_bounds_each_knob() -> None:
    assert PasswordPolicy(min_length=8).min_length == 8
    assert PasswordPolicy(min_length=72).min_length == 72
    assert PasswordPolicy(classes_required=0).classes_required == 0
    assert PasswordPolicy(classes_required=4).classes_required == 4
    assert PasswordPolicy(password_max_age_days=0).password_max_age_days == 0
    with pytest.raises(ValidationError):
        PasswordPolicy(min_length=7)
    with pytest.raises(ValidationError):
        PasswordPolicy(min_length=73)
    with pytest.raises(ValidationError):
        PasswordPolicy(classes_required=5)
    with pytest.raises(ValidationError):
        PasswordPolicy(password_max_age_days=-1)


def test_password_policy_pins_the_bcrypt_ceiling_and_refuses_unknown_knobs() -> None:
    with pytest.raises(ValidationError):
        PasswordPolicy(max_bytes=71)
    with pytest.raises(ValidationError):
        PasswordPolicy(breach_check=False)


def test_brute_force_policy_defaults_match_the_plan() -> None:
    policy = BruteForcePolicy()
    assert policy.lockout_threshold == 5
    assert policy.captcha_threshold == 3
    assert policy.lockout_duration_minutes == 15
    assert policy.delay_base_ms == 250
    assert policy.delay_max_ms == 2000


def test_brute_force_policy_refuses_a_schedule_that_could_not_take_effect() -> None:
    with pytest.raises(ValidationError):
        BruteForcePolicy(captcha_threshold=6)
    with pytest.raises(ValidationError):
        BruteForcePolicy(delay_base_ms=3000)
    accepted = BruteForcePolicy(captcha_threshold=5, delay_base_ms=2000, delay_max_ms=2000)
    assert accepted.captcha_threshold == 5
    with pytest.raises(ValidationError):
        BruteForcePolicy(lockout_threshold=0)
    with pytest.raises(ValidationError):
        BruteForcePolicy(lockout_duration_minutes=0)


def test_tenant_settings_read_resolves_both_policy_documents() -> None:
    settings = TenantSettingsRead()
    assert settings.max_concurrent_sessions == 5
    assert settings.access_token_ttl_seconds == 900
    assert settings.refresh_token_ttl_seconds == 604800
    assert settings.password_policy == PasswordPolicy()
    assert settings.brute_force_policy == BruteForcePolicy()


def test_tenant_settings_update_treats_absent_fields_as_unchanged() -> None:
    empty = TenantSettingsUpdate()
    assert empty.model_dump() == {
        "max_concurrent_sessions": None,
        "access_token_ttl_seconds": None,
        "refresh_token_ttl_seconds": None,
        "password_policy": None,
        "brute_force_policy": None,
    }
    partial = TenantSettingsUpdate(password_policy={"min_length": 16})
    assert partial.password_policy is not None
    assert partial.password_policy.min_length == 16
    assert partial.password_policy.classes_required == 3
    with pytest.raises(ValidationError):
        TenantSettingsUpdate(max_concurrent_sessions=0)
    with pytest.raises(ValidationError):
        TenantSettingsUpdate(refresh_token_ttl_seconds=0)
    with pytest.raises(ValidationError):
        TenantSettingsUpdate(slug="renamed")
    with pytest.raises(ValidationError):
        TenantSettingsUpdate(brute_force_policy={"captcha_threshold": -1})


def test_signing_key_read_and_list_describe_key_metadata_only() -> None:
    key = SigningKeyRead(kid="kid-1", purpose="oidc", alg="RS256", status="active", created_at=NOW)
    assert key.activated_at is None
    assert key.retired_at is None
    listing = SigningKeyList(total=1, items=[key])
    assert listing.total == 1
    assert SigningKeyList(total=0).items == []
    assert "private_key" not in SigningKeyRead.model_fields
    assert "public_pem" not in SigningKeyRead.model_fields
    with pytest.raises(ValidationError):
        SigningKeyRead(kid="kid-1", purpose="jwt", alg="RS256", status="active", created_at=NOW)


def test_key_rotate_payloads_name_the_purpose_and_the_two_keys() -> None:
    request = KeyRotateRequest(purpose="saml")
    assert request.purpose == "saml"
    active = SigningKeyRead(
        kid="kid-2", purpose="saml", alg="RS256", status="active", created_at=NOW
    )
    retired = SigningKeyRead(
        kid="kid-1", purpose="saml", alg="RS256", status="retiring", created_at=NOW, retired_at=NOW
    )
    response = KeyRotateResponse(purpose="saml", active_key=active, retired_key=retired)
    assert response.retired_key is not None
    assert KeyRotateResponse(purpose="oidc", active_key=active).retired_key is None
    with pytest.raises(ValidationError):
        KeyRotateRequest(purpose="both")
    with pytest.raises(ValidationError):
        KeyRotateRequest(purpose="oidc", force=True)
