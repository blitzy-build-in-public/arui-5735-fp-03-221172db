"""Validation behaviour of the role payload schemas (``iam.schemas.role``)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.role import (
    PermissionList,
    PermissionRead,
    RoleCreate,
    RoleList,
    RolePermissionsUpdate,
    RoleRead,
    RoleUpdate,
    UserRolesUpdate,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)


def test_role_create_accepts_a_token_safe_slug() -> None:
    for slug in ("auditor", "a", "a" * 64, "ops_read-2"):
        assert RoleCreate(slug=slug, name="Role").slug == slug


def test_role_create_refuses_a_slug_that_is_not_a_single_lower_case_token() -> None:
    for slug in ("", "Upper", "-leading", "has space", "a" * 65, "dotted.slug"):
        with pytest.raises(ValidationError):
            RoleCreate(slug=slug, name="Role")


def test_role_create_defaults_the_permission_set_and_parent() -> None:
    role = RoleCreate(slug="ops", name="Ops")
    assert role.permission_names == []
    assert role.parent_role_id is None
    assert role.description is None


def test_role_create_bounds_the_description_and_refuses_extra_fields() -> None:
    assert RoleCreate(slug="ops", name="Ops", description="d" * 1024).description == "d" * 1024
    with pytest.raises(ValidationError):
        RoleCreate(slug="ops", name="Ops", description="d" * 1025)
    with pytest.raises(ValidationError):
        RoleCreate(slug="ops", name="Ops", is_system=True)
    with pytest.raises(ValidationError):
        RoleCreate(slug="ops", name="Ops", parent_role_id="not-a-uuid")


def test_role_update_distinguishes_an_omitted_key_from_an_explicit_null() -> None:
    empty = RoleUpdate()
    assert empty.model_fields_set == set()
    assert empty.model_dump() == {"name": None, "description": None, "parent_role_id": None}
    detached = RoleUpdate(parent_role_id=None)
    assert detached.model_fields_set == {"parent_role_id"}
    cleared = RoleUpdate(description=None)
    assert cleared.model_fields_set == {"description"}


def test_role_update_refuses_an_immutable_slug_and_an_empty_name() -> None:
    with pytest.raises(ValidationError):
        RoleUpdate(slug="renamed")
    with pytest.raises(ValidationError):
        RoleUpdate(name="")
    assert RoleUpdate(parent_role_id=uuid4()).parent_role_id is not None


def test_role_read_requires_the_row_columns_and_defaults_the_join() -> None:
    payload = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "slug": "ops",
        "name": "Ops",
        "is_system": False,
        "created_at": NOW,
        "updated_at": NOW,
    }
    role = RoleRead.model_validate(payload)
    assert role.permission_names == []
    assert role.description is None
    assert role.parent_role_id is None
    with pytest.raises(ValidationError):
        RoleRead.model_validate(
            {key: value for key, value in payload.items() if key != "is_system"}
        )


def test_role_list_caps_the_page_size() -> None:
    listing = RoleList(total=0)
    assert (listing.limit, listing.offset) == (50, 0)
    with pytest.raises(ValidationError):
        RoleList(total=0, limit=201)
    with pytest.raises(ValidationError):
        RoleList(total=0, offset=-1)


def test_role_permissions_update_is_a_wholesale_replacement() -> None:
    assert RolePermissionsUpdate().permission_names == []
    assert RolePermissionsUpdate(permission_names=[]).permission_names == []
    assert RolePermissionsUpdate(permission_names=["users:read"]).permission_names == ["users:read"]
    with pytest.raises(ValidationError):
        RolePermissionsUpdate(permission_names=["users:read"], role_id=str(uuid4()))


def test_user_roles_update_replaces_the_role_set_wholesale() -> None:
    first, second = uuid4(), uuid4()
    assert UserRolesUpdate().role_ids == []
    assert UserRolesUpdate(role_ids=[first, second]).role_ids == [first, second]
    with pytest.raises(ValidationError):
        UserRolesUpdate(role_ids=["not-a-uuid"])
    with pytest.raises(ValidationError):
        UserRolesUpdate(role_ids=[first], slug="owner")


def test_permission_read_and_list_describe_the_catalogue() -> None:
    entry = PermissionRead.model_validate(
        {"name": "users:read", "category": "users", "description": "View users"}
    )
    assert entry.name == "users:read"
    assert PermissionRead(name="audit:read", category="audit").description == ""
    listing = PermissionList(items=[entry], total=1)
    assert listing.total == 1
    assert "limit" not in PermissionList.model_fields
    assert "offset" not in PermissionList.model_fields
    with pytest.raises(ValidationError):
        PermissionList(total=-1)
