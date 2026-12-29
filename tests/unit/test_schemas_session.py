"""Validation behaviour of the session view schemas (``iam.schemas.session``)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.session import SessionList, SessionRead, SessionRevokeResponse

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)


def _session_payload() -> dict[str, object]:
    return {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "user_id": uuid4(),
        "created_at": NOW,
        "last_seen_at": NOW,
        "expires_at": NOW,
    }


def test_session_read_accepts_the_row_columns_and_defaults_the_optional_views() -> None:
    session = SessionRead.model_validate(_session_payload())
    assert session.client_id is None
    assert session.amr == []
    assert session.ip_address is None
    assert session.user_agent is None
    assert session.revoked_at is None
    assert session.revoke_reason is None


def test_session_read_parses_an_ip_address_and_refuses_a_malformed_one() -> None:
    payload = _session_payload() | {"ip_address": "203.0.113.5", "amr": ["pwd", "totp"]}
    session = SessionRead.model_validate(payload)
    assert str(session.ip_address) == "203.0.113.5"
    assert session.amr == ["pwd", "totp"]
    with pytest.raises(ValidationError):
        SessionRead.model_validate(_session_payload() | {"ip_address": "999.0.0.1"})


def test_session_read_refuses_an_unexpected_field_and_a_missing_expiry() -> None:
    with pytest.raises(ValidationError):
        SessionRead.model_validate(_session_payload() | {"refresh_token": "secret"})
    payload = _session_payload()
    payload.pop("expires_at")
    with pytest.raises(ValidationError):
        SessionRead.model_validate(payload)


def test_session_list_caps_the_page_size() -> None:
    listing = SessionList(total=0)
    assert (listing.limit, listing.offset) == (50, 0)
    assert SessionList(total=2, limit=200, offset=5).limit == 200
    with pytest.raises(ValidationError):
        SessionList(total=0, limit=201)
    with pytest.raises(ValidationError):
        SessionList(total=0, limit=1, cursor="abc")


def test_session_revoke_response_confirms_the_revocation() -> None:
    session_id = uuid4()
    response = SessionRevokeResponse(session_id=session_id, revoked_at=NOW)
    assert response.revoke_reason is None
    assert response.session_id == session_id
    with pytest.raises(ValidationError):
        SessionRevokeResponse(session_id=session_id)
    with pytest.raises(ValidationError):
        SessionRevokeResponse(session_id=session_id, revoked_at=NOW, user_id=str(uuid4()))
