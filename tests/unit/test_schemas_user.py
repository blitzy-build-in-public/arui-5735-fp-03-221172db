"""Validation behaviour of the user payload schemas (``iam.schemas.user``)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.user import (
    DisplayNameUpdate,
    PasswordChangeRequest,
    SetPasswordLinkResponse,
    UserCreate,
    UserList,
    UserProfile,
    UserRead,
    UserUpdate,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)


def test_user_create_accepts_a_valid_payload_and_defaults_the_roles() -> None:
    user = UserCreate(email="new@example.com", display_name="New User")
    assert user.role_ids == []
    assert user.display_name == "New User"


def test_user_create_refuses_an_invalid_email_an_empty_name_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        UserCreate(email="nope", display_name="New User")
    with pytest.raises(ValidationError):
        UserCreate(email="new@example.com", display_name="")
    with pytest.raises(ValidationError):
        UserCreate(email="new@example.com", display_name="New User", tenant_id=str(uuid4()))
    with pytest.raises(ValidationError):
        UserCreate(email="new@example.com", display_name="New User", role_ids=["not-a-uuid"])


def test_user_create_parses_role_identifiers() -> None:
    role_id = uuid4()
    assert UserCreate(email="new@example.com", display_name="N", role_ids=[role_id]).role_ids == [
        role_id
    ]


def test_user_update_is_optional_and_refuses_an_unknown_status() -> None:
    assert UserUpdate().model_dump() == {"display_name": None, "status": None}
    assert UserUpdate(status="disabled").status == "disabled"
    with pytest.raises(ValidationError):
        UserUpdate(status="locked")
    with pytest.raises(ValidationError):
        UserUpdate(email="other@example.com")


def test_user_read_requires_the_row_columns() -> None:
    payload = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "email": "user@example.com",
        "display_name": "User",
        "status": "active",
        "totp_enrolled": False,
        "created_at": NOW,
        "updated_at": NOW,
    }
    user = UserRead.model_validate(payload)
    assert user.locked_until is None
    assert user.last_login_at is None
    assert user.password_changed_at is None
    assert "password_hash" not in UserRead.model_fields
    assert "totp_secret" not in UserRead.model_fields
    with pytest.raises(ValidationError):
        UserRead.model_validate(
            {key: value for key, value in payload.items() if key != "totp_enrolled"}
        )


def test_user_profile_defaults_the_computed_views() -> None:
    profile = UserProfile(
        id=uuid4(),
        tenant_id=uuid4(),
        email="user@example.com",
        display_name="User",
        totp_enrolled=True,
    )
    assert profile.roles == []
    assert profile.effective_permissions == []
    assert profile.password_age_days is None
    assert profile.password_expired is False


def test_display_name_update_requires_a_bounded_name() -> None:
    assert DisplayNameUpdate(display_name="Renamed").display_name == "Renamed"
    with pytest.raises(ValidationError):
        DisplayNameUpdate(display_name="")
    with pytest.raises(ValidationError):
        DisplayNameUpdate(display_name="x" * 256)
    with pytest.raises(ValidationError):
        DisplayNameUpdate(display_name="Renamed", email="other@example.com")


def test_password_change_request_hides_both_passwords_from_repr() -> None:
    request = PasswordChangeRequest(
        current_password="current-secret", new_password="new-secret-value"
    )
    assert "current-secret" not in repr(request)
    assert "new-secret-value" not in repr(request)
    assert request.model_dump() == {
        "current_password": "current-secret",
        "new_password": "new-secret-value",
    }


def test_password_change_request_allows_an_absent_current_password_only() -> None:
    assert PasswordChangeRequest(new_password="new").current_password is None
    with pytest.raises(ValidationError):
        PasswordChangeRequest()
    with pytest.raises(ValidationError):
        PasswordChangeRequest(new_password="")
    with pytest.raises(ValidationError):
        PasswordChangeRequest(current_password="", new_password="new")


def test_user_list_caps_the_page_size() -> None:
    listing = UserList(total=0)
    assert listing.items == []
    assert (listing.limit, listing.offset) == (50, 0)
    assert UserList(total=1, limit=200, offset=10).limit == 200
    with pytest.raises(ValidationError):
        UserList(total=1, limit=201)
    with pytest.raises(ValidationError):
        UserList(total=1, limit=0)
    with pytest.raises(ValidationError):
        UserList(total=-1)


def test_set_password_link_response_reports_only_the_user() -> None:
    user_id = uuid4()
    response = SetPasswordLinkResponse(user_id=user_id)
    assert response.status == "accepted"
    assert response.user_id == user_id
    assert "token" not in SetPasswordLinkResponse.model_fields
    with pytest.raises(ValidationError):
        SetPasswordLinkResponse()
