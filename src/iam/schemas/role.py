"""Payloads of the role, permission-catalogue and role-assignment endpoints.

The permission catalogue is owned by ``iam.rbac.permissions`` and validated by
``iam.rbac.service``, so a permission name travels through this module as a plain string and
no catalogue literal is repeated here. Role hierarchy rules — parent cycles and cross-tenant
parents — belong to the service and the database trigger, because a payload cannot see
another row.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "PermissionList",
    "PermissionRead",
    "RoleCreate",
    "RoleList",
    "RolePermissionsUpdate",
    "RoleRead",
    "RoleUpdate",
    "UserRolesUpdate",
]


class RoleCreate(BaseModel):
    """Body of ``POST /api/v1/roles`` and of the ``/admin/roles/new`` form.

    Creates a tenant-owned role, optionally under a parent role, together with the role's
    initial permission set. The migration enforces only ``UNIQUE (tenant_id, slug)``, so the
    pattern on ``slug`` is this schema's own guard: a slug is a token-visible identifier —
    the value the ``roles`` claim of an issued access token carries — and the guard keeps it
    a single lower-case token.
    """

    model_config = ConfigDict(extra="forbid")

    slug: str = Field(
        pattern=r"^[a-z0-9][a-z0-9_-]{0,63}$",
        description=(
            "Stable identifier of the role inside the tenant; appears in the roles claim of "
            "issued access tokens."
        ),
    )
    name: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1024)
    parent_role_id: UUID | None = None
    permission_names: list[str] = Field(
        default_factory=list,
        description="Permission names from the seeded catalogue granted to the role.",
    )


class RoleUpdate(BaseModel):
    """Body of ``PATCH /api/v1/roles/{role_id}`` and of the console's role edit form.

    Every field is optional, so only the fields present in the request change. ``slug`` is
    absent because it is immutable after creation: it is the value the ``roles`` claim of
    already-issued access tokens carries. The permission set is replaced through
    ``PUT /api/v1/roles/{role_id}/permissions`` (``RolePermissionsUpdate``).

    ``None`` is also the value that clears a field, so the service reads Pydantic's
    ``model_fields_set`` — ``"parent_role_id" in model.model_fields_set`` — to distinguish an
    explicit ``null`` (detach the role from its parent) from an omitted key (leave the
    parent unchanged). The same distinction applies to ``description``.
    """

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=1024)
    parent_role_id: UUID | None = None


class RoleRead(BaseModel):
    """Role view returned by ``GET /api/v1/roles``, ``GET /api/v1/roles/{role_id}``,
    ``POST /api/v1/roles``, ``PATCH /api/v1/roles/{role_id}`` and
    ``PUT /api/v1/roles/{role_id}/permissions``.

    ``permission_names`` is a join over ``role_permissions`` rather than a column of the
    ``roles`` row, so the service constructs this model explicitly instead of calling
    ``model_validate`` on the ORM row. Effective permissions are resolved per user by
    ``iam.rbac.service`` and are deliberately not part of this view.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    slug: str
    name: str
    description: str | None = None
    parent_role_id: UUID | None = None
    is_system: bool = Field(
        description=(
            "One of the four seeded roles (owner, admin, member, auditor) cannot be deleted."
        ),
    )
    permission_names: list[str] = Field(
        default_factory=list,
        description=(
            "Permission names granted directly to this role, excluding those inherited from "
            "its ancestors."
        ),
    )
    created_at: datetime
    updated_at: datetime


class RoleList(BaseModel):
    """Paginated body of ``GET /api/v1/roles``.

    ``limit`` defaults to 50 and a ``limit`` above 200 is rejected rather than clamped.
    """

    items: list[RoleRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


class RolePermissionsUpdate(BaseModel):
    """Body of ``PUT /api/v1/roles/{role_id}/permissions`` and of the permission panel on
    the ``/admin/roles/{id}`` form.

    Replaces the role's permission set wholesale: the submitted list is the complete desired
    set, so an empty list removes every grant. It is a PUT rather than a PATCH, so no field
    is optional, and the service validates each name against the catalogue and audits the
    change in the same transaction.
    """

    model_config = ConfigDict(extra="forbid")

    permission_names: list[str] = Field(
        default_factory=list,
        description=(
            "The complete set of permission names the role should hold; an empty list removes "
            "every grant."
        ),
    )


class UserRolesUpdate(BaseModel):
    """Body of ``PUT /api/v1/users/{user_id}/roles`` and of the role panel on the
    ``/admin/users/{id}`` screen.

    Replaces the user's role set wholesale, so an empty list removes every role. Roles are
    identified by id rather than slug because the console renders its checkboxes from
    ``RoleList`` items. A role id belonging to another tenant resolves to no rows under
    row-level security, which the service reports as a validation failure rather than a
    silent grant.
    """

    model_config = ConfigDict(extra="forbid")

    role_ids: list[UUID] = Field(
        default_factory=list,
        description=(
            "The complete set of roles the user should hold; an empty list removes every role."
        ),
    )


class PermissionRead(BaseModel):
    """One entry of the global permission catalogue, as returned by
    ``iam.rbac.service.list_permissions`` and rendered by the console's role form.

    The catalogue is the fixed global set seeded into the ``permissions`` table (no
    ``tenant_id``) by ``migrations/versions/0001_initial_schema.py``; no dedicated catalogue
    endpoint exists, so this view travels inside role payloads and console pages.
    """

    model_config = ConfigDict(from_attributes=True)

    name: str = Field(description="Permission name from the catalogue, for example users:read.")
    category: str
    description: str = ""


class PermissionList(BaseModel):
    """Body of the permission catalogue response: ``items`` and ``total`` only.

    The catalogue is the fixed twelve-name global set, so this envelope is not paginated and
    carries no ``limit`` or ``offset``.
    """

    items: list[PermissionRead] = Field(default_factory=list)
    total: int = Field(ge=0)
