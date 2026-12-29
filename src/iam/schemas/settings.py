"""Schemas for tenant policy documents, tenant settings payloads and signing-key payloads.

These models are the storage and wire shape of the two tenant policy documents held in the
``tenants.password_policy`` and ``tenants.brute_force_policy`` JSONB columns (§0.6.2), and the
request and response bodies of ``GET/PATCH /api/v1/settings`` and ``GET /api/v1/keys`` +
``POST /api/v1/keys/rotate`` (§0.6.3). They validate and serialise only: policy evaluation stays
in ``auth/policy.py`` and ``auth/bruteforce.py``, settings resolution in the settings service and
key custody in ``core/keys.py``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, TypeAlias

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = [
    "BruteForcePolicy",
    "KeyPurpose",
    "KeyRotateRequest",
    "KeyRotateResponse",
    "PasswordPolicy",
    "SigningKeyList",
    "SigningKeyRead",
    "SigningKeyStatus",
    "TenantSettingsRead",
    "TenantSettingsUpdate",
]

# Declared with `TypeAlias` rather than a PEP 695 `type` statement so the alias stays a plain
# `Literal` object at runtime, which schema introspection and SQLAlchemy consumers can inspect
# directly instead of unwrapping a lazily evaluated `TypeAliasType`.
KeyPurpose: TypeAlias = Literal["oidc", "saml"]  # noqa: UP040
SigningKeyStatus: TypeAlias = Literal["active", "retiring", "revoked"]  # noqa: UP040


class PasswordPolicy(BaseModel):
    """Tenant password policy document stored in ``tenants.password_policy`` (§0.6.2).

    Read by ``auth/policy.py``, written by ``PATCH /api/v1/settings`` (§0.6.3) and rendered by
    the account password form. Every field defaults, so
    ``PasswordPolicy.model_validate(tenant.password_policy or {})`` resolves a complete document
    from a row whose policy column is ``NULL`` or was written before a knob existed (§0.6.2).
    Composition, expiry and the breach check belong to ``auth/policy.py``, not to this document.
    """

    model_config = ConfigDict(extra="forbid")

    min_length: int = Field(
        default=12,
        ge=8,
        le=72,
        description="Minimum password length in characters.",
    )
    classes_required: int = Field(
        default=3,
        ge=0,
        le=4,
        description=(
            "Character classes required of lowercase, uppercase, digit and symbol; 0 disables "
            "the composition rule."
        ),
    )
    max_bytes: Literal[72] = Field(
        default=72,
        description="Fixed at 72 bytes because bcrypt 5.1.0 rejects any password longer.",
    )
    password_max_age_days: int = Field(
        default=90,
        ge=0,
        description="Days after which a password must be changed; 0 disables forced rotation.",
    )


class BruteForcePolicy(BaseModel):
    """Tenant brute-force policy document stored in ``tenants.brute_force_policy`` (§0.6.2).

    Read by ``auth/bruteforce.py`` (§0.7.12), written by ``PATCH /api/v1/settings`` (§0.6.3) and
    rendered by the ``/admin/settings`` screen. Every field defaults, so
    ``BruteForcePolicy.model_validate(tenant.brute_force_policy or {})`` resolves a complete
    document from a row with a ``NULL`` policy column (§0.6.2). The delay schedule itself —
    ``min(delay_base_ms * 2 ** (failures - captcha_threshold), delay_max_ms)`` — is computed by
    ``auth/bruteforce.py``, not here.
    """

    model_config = ConfigDict(extra="forbid")

    lockout_threshold: int = Field(
        default=5,
        ge=1,
        description="Consecutive failures that lock the account.",
    )
    captcha_threshold: int = Field(
        default=3,
        ge=0,
        description="Consecutive failures after which a CAPTCHA solution is demanded.",
    )
    lockout_duration_minutes: int = Field(default=15, ge=1)
    delay_base_ms: int = Field(
        default=250,
        ge=0,
        description="Server-side delay added at the CAPTCHA threshold.",
    )
    delay_max_ms: int = Field(
        default=2000,
        ge=0,
        description="Upper bound of the progressive delay.",
    )

    @model_validator(mode="after")
    def _check_schedule(self) -> BruteForcePolicy:
        """Reject a threshold or delay pair whose schedule could never take effect."""
        if self.captcha_threshold > self.lockout_threshold:
            raise ValueError("captcha_threshold must not exceed lockout_threshold")
        if self.delay_max_ms < self.delay_base_ms:
            raise ValueError("delay_max_ms must be greater than or equal to delay_base_ms")
        return self


class TenantSettingsRead(BaseModel):
    """Response body for ``GET /api/v1/settings`` (§0.6.3) and the ``/admin/settings`` screen.

    The tenant row's settings with both policy documents resolved to complete documents. The
    defaults equal the ``tenants`` column defaults (5 / 900 / 604800) and the policy defaults,
    so a row with a ``NULL`` policy column still resolves every knob. The service builds this
    explicitly —
    ``TenantSettingsRead(max_concurrent_sessions=row.max_concurrent_sessions,
    access_token_ttl_seconds=row.access_token_ttl_seconds,
    refresh_token_ttl_seconds=row.refresh_token_ttl_seconds,
    password_policy=PasswordPolicy.model_validate(row.password_policy or {}),
    brute_force_policy=BruteForcePolicy.model_validate(row.brute_force_policy or {}))`` —
    rather than validating the ORM row directly, because the two JSONB columns must be validated
    as documents. Tenant identity is absent on purpose: the tenant is already resolved from the
    bearer token (§0.8.1).
    """

    model_config = ConfigDict(from_attributes=True)

    max_concurrent_sessions: int = Field(
        default=5,
        ge=1,
        description="Live sessions allowed per user in this tenant.",
    )
    access_token_ttl_seconds: int = Field(default=900)
    refresh_token_ttl_seconds: int = Field(default=604800)
    password_policy: PasswordPolicy = Field(default_factory=PasswordPolicy)
    brute_force_policy: BruteForcePolicy = Field(default_factory=BruteForcePolicy)


class TenantSettingsUpdate(BaseModel):
    """Request body for ``PATCH /api/v1/settings`` (§0.6.3) and the ``/admin/settings`` form.

    Every field is optional, so only the fields present are changed: an omitted field is left
    unchanged and an empty body is accepted as a no-op. A policy document supplied here is
    validated as a complete document — its absent fields take the model defaults — and the
    service stores that validated document as the whole JSONB value, because the PATCH does not
    deep-merge into the stored document; that is why the console form posts every knob. Tenant
    lifecycle fields and the slug are absent on purpose: slug rename and tenant deletion are out
    of scope and have no endpoint (§0.8.4).
    """

    model_config = ConfigDict(extra="forbid")

    max_concurrent_sessions: int | None = Field(default=None, ge=1)
    access_token_ttl_seconds: int | None = Field(default=None, ge=1)
    refresh_token_ttl_seconds: int | None = Field(default=None, ge=1)
    password_policy: PasswordPolicy | None = None
    brute_force_policy: BruteForcePolicy | None = None


class SigningKeyRead(BaseModel):
    """Key metadata view for ``GET /api/v1/keys`` (§0.6.3, §0.4.4).

    Metadata only: no private material is serialised, and the public PEM is not exposed here
    either, because public keys are published at ``/.well-known/jwks.json`` and the SAML
    metadata endpoints. Field names match ``KeyRecord`` in ``core/keys.py`` and the
    ``signing_keys`` columns so the service maps one to the other.
    """

    model_config = ConfigDict(from_attributes=True)

    kid: str
    purpose: KeyPurpose
    alg: str = Field(description="Signature algorithm; RS256 for an OIDC key.")
    status: SigningKeyStatus
    created_at: datetime
    activated_at: datetime | None = None
    retired_at: datetime | None = None


class SigningKeyList(BaseModel):
    """Response body for ``GET /api/v1/keys`` (§0.6.3).

    Every signing key record for both purposes with a total count. ``signing_keys`` is a
    fixed-size, cross-tenant collection with no ``tenant_id`` column (§0.8.2), so this envelope
    is not paginated and carries no ``limit`` or ``offset``.
    """

    items: list[SigningKeyRead] = Field(default_factory=list)
    total: int = Field(ge=0)


class KeyRotateRequest(BaseModel):
    """Request body for ``POST /api/v1/keys/rotate`` (§0.6.3, §0.4.4).

    Names the purpose whose active key is rotated.
    """

    model_config = ConfigDict(extra="forbid")

    purpose: KeyPurpose


class KeyRotateResponse(BaseModel):
    """Response body for ``POST /api/v1/keys/rotate`` (§0.4.4).

    The key promoted to ``active`` and the previous active key demoted to ``retiring``, which
    stays published for the overlap window — 24 hours in the JWKS
    (``KEY_RETIRING_OVERLAP_HOURS``) and 7 days in SAML metadata
    (``SAML_RETIRING_OVERLAP_DAYS``) — so a token or assertion already in flight keeps verifying
    across the rotation.
    """

    purpose: KeyPurpose
    active_key: SigningKeyRead
    retired_key: SigningKeyRead | None = None
