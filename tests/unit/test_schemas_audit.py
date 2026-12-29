"""Validation behaviour of the audit payload schemas (``iam.schemas.audit``)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.audit import AuditEventFilter, AuditEventList, AuditEventRead, AuditVerifyResponse

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)
ZERO_HASH = "0" * 64


def _event_payload() -> dict[str, object]:
    return {
        "id": 1,
        "tenant_id": uuid4(),
        "occurred_at": NOW,
        "event_type": "login.success",
        "action": "login",
        "result": "success",
        "actor_type": "user",
        "prev_hash": ZERO_HASH,
        "entry_hash": "a" * 64,
    }


def test_audit_event_read_accepts_a_minimal_entry_and_defaults_the_optional_fields() -> None:
    event = AuditEventRead.model_validate(_event_payload())
    assert event.actor_id is None
    assert event.actor_label is None
    assert event.target_type is None
    assert event.target_id is None
    assert event.ip_address is None
    assert event.user_agent is None
    assert event.request_id is None
    assert event.metadata == {}


def test_audit_event_read_carries_ip_address_user_agent_and_metadata() -> None:
    payload = _event_payload() | {
        "ip_address": "198.51.100.7",
        "user_agent": "Mozilla/5.0",
        "actor_id": "user-id",
        "metadata": {"session_id": "s-1"},
    }
    event = AuditEventRead.model_validate(payload)
    assert str(event.ip_address) == "198.51.100.7"
    assert event.user_agent == "Mozilla/5.0"
    assert event.metadata == {"session_id": "s-1"}


def test_audit_event_read_requires_the_mandated_columns() -> None:
    for field in ("occurred_at", "prev_hash", "entry_hash", "event_type"):
        payload = _event_payload()
        payload.pop(field)
        with pytest.raises(ValidationError):
            AuditEventRead.model_validate(payload)
    with pytest.raises(ValidationError):
        AuditEventRead.model_validate(_event_payload() | {"ip_address": "not-an-address"})


def test_audit_event_filter_accepts_the_from_alias_and_the_python_name() -> None:
    by_alias = AuditEventFilter.model_validate({"from": NOW, "to": NOW + timedelta(hours=1)})
    assert by_alias.from_ == NOW
    by_name = AuditEventFilter(from_=NOW, to=NOW)
    assert by_name.to == NOW
    assert AuditEventFilter().model_dump() == {
        "event_type": None,
        "actor_id": None,
        "target_id": None,
        "result": None,
        "from_": None,
        "to": None,
    }


def test_audit_event_filter_refuses_a_naive_bound_and_an_inverted_range() -> None:
    with pytest.raises(ValidationError):
        AuditEventFilter(**{"from": datetime(2025, 1, 1, 12, 0)})
    with pytest.raises(ValidationError):
        AuditEventFilter(to=datetime(2025, 1, 1, 12, 0))
    with pytest.raises(ValidationError):
        AuditEventFilter(**{"from": NOW, "to": NOW - timedelta(seconds=1)})


def test_audit_event_filter_bounds_the_string_dimensions_and_refuses_unknown_keys() -> None:
    assert AuditEventFilter(event_type="e" * 128).event_type == "e" * 128
    with pytest.raises(ValidationError):
        AuditEventFilter(event_type="e" * 129)
    with pytest.raises(ValidationError):
        AuditEventFilter(result="r" * 33)
    with pytest.raises(ValidationError):
        AuditEventFilter(tenant_id=str(uuid4()))


def test_audit_event_list_caps_the_page_size() -> None:
    listing = AuditEventList(total=0)
    assert listing.items == []
    assert (listing.limit, listing.offset) == (50, 0)
    with pytest.raises(ValidationError):
        AuditEventList(total=0, limit=201)
    with pytest.raises(ValidationError):
        AuditEventList(total=0, limit=0)


def test_audit_verify_response_reports_the_verdict_and_the_first_break() -> None:
    intact = AuditVerifyResponse(intact=True, entries_checked=12)
    assert intact.first_broken_id is None
    assert intact.reason is None
    broken = AuditVerifyResponse(
        intact=False, entries_checked=12, first_broken_id=7, reason="entry hash mismatch"
    )
    assert broken.first_broken_id == 7
    with pytest.raises(ValidationError):
        AuditVerifyResponse(intact=False, entries_checked=-1)
    with pytest.raises(ValidationError):
        AuditVerifyResponse(intact=True)
