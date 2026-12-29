"""Unit tests for the fixed permission catalogue and the four seeded system roles.

``iam.rbac.permissions`` is the single source of the twelve permission names, the four reserved
role slugs and the grants each seeded role carries; migration 0001 seeds the same rows, so these
assertions pin the contract the route guards and the migration both rely on.
"""

from __future__ import annotations

import dataclasses

import pytest

from iam.rbac.permissions import (
    CATALOGUE_SEED,
    PERMISSION_NAMES,
    PERMISSIONS,
    SYSTEM_ROLE_PERMISSIONS,
    SYSTEM_ROLE_SLUGS,
    SYSTEM_ROLES,
    Permission,
    PermissionSpec,
    SystemRoleSlug,
    SystemRoleSpec,
)

# The catalogue in the order the plan enumerates it: (name, category).
EXPECTED_CATALOGUE: tuple[tuple[str, str], ...] = (
    ("users:read", "users"),
    ("users:write", "users"),
    ("roles:read", "roles"),
    ("roles:write", "roles"),
    ("clients:read", "clients"),
    ("clients:write", "clients"),
    ("sso:read", "sso"),
    ("sso:write", "sso"),
    ("audit:read", "audit"),
    ("keys:rotate", "keys"),
    ("sessions:revoke", "sessions"),
    ("settings:write", "settings"),
)

# admin holds everything operational except the two owner-only permissions.
EXPECTED_ADMIN_GRANTS: frozenset[str] = frozenset(
    {
        "users:read",
        "users:write",
        "roles:read",
        "roles:write",
        "clients:read",
        "clients:write",
        "sso:read",
        "sso:write",
        "audit:read",
        "sessions:revoke",
    }
)


def test_catalogue_holds_the_twelve_permissions_in_plan_order() -> None:
    assert tuple((spec.name.value, spec.category) for spec in PERMISSIONS) == EXPECTED_CATALOGUE
    assert len(PERMISSIONS) == 12


def test_permission_enumeration_matches_the_catalogue() -> None:
    assert tuple(member.value for member in Permission) == tuple(
        name for name, _ in EXPECTED_CATALOGUE
    )


def test_every_catalogue_entry_carries_a_description() -> None:
    for spec in PERMISSIONS:
        assert spec.description.strip()
        assert spec.description != spec.name.value


def test_permission_names_is_the_catalogue_name_set() -> None:
    assert frozenset(name for name, _ in EXPECTED_CATALOGUE) == PERMISSION_NAMES


def test_permission_member_compares_and_hashes_as_its_string_value() -> None:
    for spec in PERMISSIONS:
        grants = {spec.name.value: True}
        assert spec.name == spec.name.value
        assert hash(spec.name) == hash(spec.name.value)
        assert grants[spec.name] is True


def test_permission_spec_is_frozen() -> None:
    spec = PERMISSIONS[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.category = "other"  # type: ignore[misc]


def test_system_role_slugs_are_the_four_reserved_ones() -> None:
    assert tuple(slug.value for slug in SystemRoleSlug) == ("owner", "admin", "member", "auditor")
    assert frozenset({"owner", "admin", "member", "auditor"}) == SYSTEM_ROLE_SLUGS


def test_system_roles_are_seeded_with_display_names_and_descriptions() -> None:
    assert tuple((spec.slug.value, spec.name) for spec in SYSTEM_ROLES) == (
        ("owner", "Owner"),
        ("admin", "Admin"),
        ("member", "Member"),
        ("auditor", "Auditor"),
    )
    for spec in SYSTEM_ROLES:
        assert spec.description.strip()
        assert isinstance(spec.permissions, frozenset)


def test_owner_holds_every_catalogue_permission() -> None:
    assert SYSTEM_ROLE_PERMISSIONS["owner"] == frozenset(PERMISSION_NAMES)


def test_admin_holds_every_operational_permission_only() -> None:
    assert SYSTEM_ROLE_PERMISSIONS["admin"] == EXPECTED_ADMIN_GRANTS
    assert not SYSTEM_ROLE_PERMISSIONS["admin"] & {"keys:rotate", "settings:write"}


def test_auditor_holds_only_audit_read() -> None:
    assert SYSTEM_ROLE_PERMISSIONS["auditor"] == frozenset({"audit:read"})


def test_member_holds_no_catalogue_permission() -> None:
    assert SYSTEM_ROLE_PERMISSIONS["member"] == frozenset()


def test_system_role_permissions_mapping_agrees_with_the_role_specs() -> None:
    assert dict(SYSTEM_ROLE_PERMISSIONS) == {
        spec.slug.value: spec.permissions for spec in SYSTEM_ROLES
    }


def test_no_system_role_grants_a_permission_outside_the_catalogue() -> None:
    for spec in SYSTEM_ROLES:
        assert not spec.permissions - PERMISSION_NAMES


def test_catalogue_seed_is_the_row_set_the_migration_inserts() -> None:
    assert (
        tuple((spec.name.value, spec.category, spec.description) for spec in PERMISSIONS)
        == CATALOGUE_SEED
    )
    names = [row[0] for row in CATALOGUE_SEED]
    assert len(names) == len(EXPECTED_CATALOGUE)
    assert len(names) == len(set(names))


def test_system_role_spec_is_frozen() -> None:
    spec = SYSTEM_ROLES[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.name = "Renamed"  # type: ignore[misc]


def test_specs_expose_their_declared_fields() -> None:
    permission = PermissionSpec(Permission.AUDIT_READ, "audit", "Read the tenant audit log")
    assert (permission.name, permission.category, permission.description) == (
        Permission.AUDIT_READ,
        "audit",
        "Read the tenant audit log",
    )
    role = SystemRoleSpec(SystemRoleSlug.MEMBER, "Member", "Self-service", frozenset())
    assert role.slug is SystemRoleSlug.MEMBER
    assert role.permissions == frozenset()
