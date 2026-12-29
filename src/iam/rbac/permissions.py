"""Fixed permission catalogue and seeded system roles (plan §0.7.9, §0.8.2)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "CATALOGUE_SEED",
    "PERMISSIONS",
    "PERMISSION_NAMES",
    "SYSTEM_ROLES",
    "SYSTEM_ROLE_PERMISSIONS",
    "SYSTEM_ROLE_SLUGS",
    "Permission",
    "PermissionSpec",
    "SystemRoleSlug",
    "SystemRoleSpec",
]


class Permission(StrEnum):
    """The twelve permissions the platform recognises.

    A ``StrEnum`` member compares and hashes equal to its plain string value, so a grant read
    from ``role_permissions`` as a string matches the enum member without conversion.
    """

    USERS_READ = "users:read"
    USERS_WRITE = "users:write"
    ROLES_READ = "roles:read"
    ROLES_WRITE = "roles:write"
    CLIENTS_READ = "clients:read"
    CLIENTS_WRITE = "clients:write"
    SSO_READ = "sso:read"
    SSO_WRITE = "sso:write"
    AUDIT_READ = "audit:read"
    KEYS_ROTATE = "keys:rotate"
    SESSIONS_REVOKE = "sessions:revoke"
    SETTINGS_WRITE = "settings:write"


@dataclass(frozen=True, slots=True)
class PermissionSpec:
    """One row of the global ``permissions`` table (name, category, description)."""

    name: Permission
    category: str
    description: str


# The catalogue, in the order the plan enumerates it (§0.7.9). Names are global and shared by
# every tenant; only the grant of a permission to a role is a tenant-owned row (§0.8.2).
PERMISSIONS: Final[tuple[PermissionSpec, ...]] = (
    PermissionSpec(Permission.USERS_READ, "users", "View users in the tenant"),
    PermissionSpec(
        Permission.USERS_WRITE,
        "users",
        "Provision and update users, unlock accounts and reset passwords",
    ),
    PermissionSpec(Permission.ROLES_READ, "roles", "View roles and their permissions"),
    PermissionSpec(Permission.ROLES_WRITE, "roles", "Create, update, delete and assign roles"),
    PermissionSpec(Permission.CLIENTS_READ, "clients", "View registered OAuth clients"),
    PermissionSpec(
        Permission.CLIENTS_WRITE,
        "clients",
        "Register and update OAuth clients and rotate their secrets",
    ),
    PermissionSpec(
        Permission.SSO_READ,
        "sso",
        "View SAML relying parties and upstream identity providers",
    ),
    PermissionSpec(
        Permission.SSO_WRITE,
        "sso",
        "Register, update and remove SAML relying parties and upstream identity providers",
    ),
    PermissionSpec(Permission.AUDIT_READ, "audit", "Read and verify the tenant audit log"),
    PermissionSpec(Permission.KEYS_ROTATE, "keys", "Inspect and rotate signing keys"),
    PermissionSpec(Permission.SESSIONS_REVOKE, "sessions", "List tenant sessions and revoke them"),
    PermissionSpec(
        Permission.SETTINGS_WRITE, "settings", "Update tenant security settings and policies"
    ),
)

PERMISSION_NAMES: Final[frozenset[str]] = frozenset(spec.name.value for spec in PERMISSIONS)


class SystemRoleSlug(StrEnum):
    """The four reserved role slugs seeded for every tenant."""

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    AUDITOR = "auditor"


@dataclass(frozen=True, slots=True)
class SystemRoleSpec:
    """One seeded system role: its slug, display name, description and granted permissions."""

    slug: SystemRoleSlug
    name: str
    description: str
    permissions: frozenset[str]


# Grants the plan settles where §0.7.9 names the four roles without listing their permissions:
#
# * owner holds every catalogue permission — derived from PERMISSIONS rather than listed, so a
#   permission added to the catalogue is held by owner without a second edit.
# * admin holds everything operational except keys:rotate and settings:write, which stay
#   owner-only because rotation is irreversible and settings:write rewrites tenant-wide security
#   policy; §0.10 gates /admin/settings behind settings:write and exposes rotation only behind
#   keys:rotate.
# * auditor holds audit:read alone: auditors get read-only access to the audit log (§0.1.3), and
#   POST /api/v1/audit/verify is gated by the same permission (§0.6.3).
# * member holds no catalogue permission: the catalogue gates administrative routes and console
#   screens only, while the self-service endpoints of §0.6.3 (/api/v1/users/me/*) require a
#   bearer token and no permission.
#
# All four are seeded flat with parent_role_id NULL — there is no hierarchy between system roles,
# so admin inherits nothing from owner and never reaches owner's two owner-only permissions.
# The four slugs are reserved and must never be offered as a template for a new role.
SYSTEM_ROLES: Final[tuple[SystemRoleSpec, ...]] = (
    SystemRoleSpec(
        slug=SystemRoleSlug.OWNER,
        name="Owner",
        description=(
            "Full control of the tenant, including signing-key rotation and security settings."
        ),
        permissions=frozenset(spec.name for spec in PERMISSIONS),
    ),
    SystemRoleSpec(
        slug=SystemRoleSlug.ADMIN,
        name="Admin",
        description=(
            "Administers users, roles, OAuth clients, SSO registrations and sessions, "
            "without key rotation or tenant security settings."
        ),
        permissions=frozenset(
            {
                Permission.USERS_READ,
                Permission.USERS_WRITE,
                Permission.ROLES_READ,
                Permission.ROLES_WRITE,
                Permission.CLIENTS_READ,
                Permission.CLIENTS_WRITE,
                Permission.SSO_READ,
                Permission.SSO_WRITE,
                Permission.AUDIT_READ,
                Permission.SESSIONS_REVOKE,
            }
        ),
    ),
    SystemRoleSpec(
        slug=SystemRoleSlug.MEMBER,
        name="Member",
        description=(
            "Self-service only: manages their own profile, password, second factor and sessions."
        ),
        permissions=frozenset(),
    ),
    SystemRoleSpec(
        slug=SystemRoleSlug.AUDITOR,
        name="Auditor",
        description="Reads and verifies the tenant audit log, and nothing else.",
        permissions=frozenset({Permission.AUDIT_READ}),
    ),
)

SYSTEM_ROLE_PERMISSIONS: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {spec.slug.value: spec.permissions for spec in SYSTEM_ROLES}
)

SYSTEM_ROLE_SLUGS: Final[frozenset[str]] = frozenset(spec.slug.value for spec in SYSTEM_ROLES)

# The row set migration 0001_initial_schema.py inserts into the global ``permissions`` table: it
# must seed these same twelve rows with identical name, category and description.
CATALOGUE_SEED: Final[tuple[tuple[str, str, str], ...]] = tuple(
    (spec.name.value, spec.category, spec.description) for spec in PERMISSIONS
)

# A seeded role granting a permission the catalogue does not hold is a developer error: no route
# names such a permission, so the grant would be inert and would mislead an operator reviewing
# the role. Fail at import rather than seed a broken role.
for _spec in SYSTEM_ROLES:
    if _spec.permissions - PERMISSION_NAMES:
        raise ValueError(
            f"system role {_spec.slug.value!r} grants permissions outside the catalogue: "
            f"{sorted(_spec.permissions - PERMISSION_NAMES)}"
        )
