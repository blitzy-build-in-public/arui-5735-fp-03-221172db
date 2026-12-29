"""Pydantic payloads for the user administration and self-service endpoints.

Consumed by ``iam.api.v1.users``, by the console's user and account forms, and
re-exported from ``iam.schemas``. The module holds payload shapes only: tenant
attribution comes from the verified access token's ``tid`` claim, effective permissions
from ``rbac/service.py`` and password rules from ``auth/policy.py``, so nothing here
imports the ORM layer, a service or a configuration value.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

__all__ = [
    "DisplayNameUpdate",
    "PasswordChangeRequest",
    "SetPasswordLinkResponse",
    "UserCreate",
    "UserList",
    "UserProfile",
    "UserRead",
    "UserUpdate",
]


class UserCreate(BaseModel):
    """Request body of ``POST /api/v1/users`` and of the ``/admin/users/new`` form.

    Provisions a user who then receives a single-use set-password link by mail, so no
    password travels in this body. The tenant is the bearer token's ``tid`` claim and a
    new user is always ``active``; neither is accepted here. ``role_ids`` is not checked
    against the tenant at this layer: row-level security confines the role lookup, so an
    identifier from another tenant resolves to no rows and grants nothing.
    """

    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(
        description="Login identity; unique per tenant and compared case-insensitively."
    )
    display_name: str = Field(min_length=1, max_length=255)
    role_ids: list[UUID] = Field(default_factory=list, description="Roles granted at creation.")


class UserUpdate(BaseModel):
    """Request body of ``PATCH /api/v1/users/{user_id}`` and of the admin edit form.

    Every field is optional, so only the fields present change. The email is the
    case-insensitive login identity, unique per tenant, and is not editable through this
    payload; role changes go through ``PUT /api/v1/users/{user_id}/roles``; a password is
    never set here, because ``POST /api/v1/users/{user_id}/reset-password`` issues a
    set-password link instead.
    """

    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    status: Literal["active", "disabled"] | None = Field(
        default=None, description="Account status; a disabled user cannot sign in."
    )


class UserRead(BaseModel):
    """User view returned by ``GET /api/v1/users``, ``GET /api/v1/users/{user_id}``,
    ``PATCH /api/v1/users/{user_id}``, ``POST /api/v1/users`` and
    ``POST /api/v1/users/{user_id}/unlock``.

    Neither the password hash nor the encrypted TOTP secret is a field of this model.
    ``totp_enrolled`` has no matching column on the user row — the service computes it
    from ``users.totp_enrolled_at IS NOT NULL`` — so the service constructs this model
    explicitly, or validates the row and supplies that one field; a bare
    ``model_validate(orm_row)`` would fail on it. ``password_changed_at`` is ``None`` for
    a federated user, who holds no local password.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    email: str
    display_name: str
    status: Literal["active", "disabled"]
    totp_enrolled: bool = Field(description="Whether a TOTP second factor is enrolled.")
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    password_changed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class UserProfile(BaseModel):
    """Response body of ``GET /api/v1/users/me``: the caller's own profile with roles,
    effective permissions, MFA state and password age.

    The subject is the access token's ``sub``, so no identifier in the request chooses it.
    The service builds this model explicitly from computed values rather than validating
    an ORM row, which is why it carries no attribute mapping.
    """

    id: UUID
    tenant_id: UUID
    email: str
    display_name: str
    roles: list[str] = Field(
        default_factory=list,
        description=(
            "Role slugs granted to the user — the same values the access token carries in "
            "its roles claim."
        ),
    )
    effective_permissions: list[str] = Field(
        default_factory=list,
        description="Permission names resolved along the role ancestor chain.",
    )
    totp_enrolled: bool
    password_age_days: int | None = None
    password_expired: bool = False


class DisplayNameUpdate(BaseModel):
    """Request body of ``PATCH /api/v1/users/me``, the only self-service profile change."""

    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=255)


class PasswordChangeRequest(BaseModel):
    """Request body of ``POST /api/v1/users/me/password`` and of the account password form.

    ``current_password`` is required when the caller authenticates with a bearer access
    token and is omitted when the caller authenticates with the short-lived
    ``purpose=password_change`` token issued for an expired password, which only this
    endpoint accepts. The model therefore does not force the field: the endpoint and
    ``auth/service.py::change_password`` decide which credential arrived and require the
    current password accordingly. ``new_password`` encodes no length, composition or
    72-byte rule here — the tenant's policy and the breach check answer
    ``password_policy_violation`` or ``password_breached`` naming the failed rule, never a
    422.
    """

    model_config = ConfigDict(extra="forbid")

    # Plain str rather than SecretStr: routers, services and the console forms pass plain
    # strings. repr=False keeps a submitted password out of repr(), which is what reaches
    # a log line; model_dump() still yields the value the service must hash, so a payload
    # dump is never logged.
    current_password: str | None = Field(
        default=None,
        min_length=1,
        repr=False,
        json_schema_extra={"writeOnly": True},
    )
    new_password: str = Field(min_length=1, repr=False, json_schema_extra={"writeOnly": True})


class UserList(BaseModel):
    """Paginated response body of ``GET /api/v1/users``.

    ``limit`` defaults to 50 and is capped at 200, so a larger value is rejected rather
    than clamped.
    """

    items: list[UserRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


class SetPasswordLinkResponse(BaseModel):
    """Response body of ``POST /api/v1/users/{user_id}/reset-password`` and of the admin
    reset action.

    A single-use set-password link has been issued and delivered by mail, so the link
    itself is not part of this payload: a token in a response body is a credential in
    every log and proxy record along the way. ``scripts/create_tenant.py`` is the one
    place a link is printed, and it is a script rather than an API response.
    """

    status: Literal["accepted"] = "accepted"
    user_id: UUID
