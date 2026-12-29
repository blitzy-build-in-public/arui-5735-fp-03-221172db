"""Read-only audit payloads for the audit endpoints.

The audit log is append-only: an entry is appended inside the transaction that performs the
audited change (``audit/service.py``), the table rejects ``UPDATE`` and ``DELETE``, and the
application role holds only ``SELECT`` and ``INSERT`` on it. This module therefore declares
no write model; it carries the entry view returned by ``GET /api/v1/audit/events``, the
filter and paginated envelope of that listing, and the chain-verification result returned by
``POST /api/v1/audit/verify``.

Event-type and result strings live as constants in ``audit/service.py`` rather than here, so
a new event type needs no schema change.

``metadata`` holds identifiers only. No schema can stop a writer from putting a password,
TOTP secret, recovery code, refresh token, authorization code, client secret or private key
into it; keeping secrets out of that field is the obligation of the code that appends the
entry and of every caller that supplies it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

__all__ = [
    "AuditEventFilter",
    "AuditEventList",
    "AuditEventRead",
    "AuditVerifyResponse",
]


class AuditEventRead(BaseModel):
    """Audit entry view returned by ``GET /api/v1/audit/events`` and rendered by ``/admin/audit``.

    The entry carries the client IP address, the user agent and the UTC timestamp the audit
    requirement names, plus tenant, event type, action, result, actor, target, request
    identifier, metadata and the two chain hashes that link it to the tenant's previous entry.
    """

    model_config = ConfigDict(from_attributes=True)

    id: int = Field(
        description="Database surrogate assigned at insert; not part of the hash chain."
    )
    tenant_id: UUID = Field(description="Tenant that owns the entry.")
    occurred_at: datetime = Field(
        description=(
            "PostgreSQL transaction timestamp in UTC, read once with now() and inserted "
            "explicitly so the hashed value is the stored value."
        )
    )
    event_type: str = Field(description="Stable identifier of the event, e.g. login.failed.")
    action: str = Field(description="Operation the event records, e.g. login.")
    result: str = Field(description="Outcome of the operation, e.g. success or failure.")
    actor_type: str = Field(description="Kind of actor, e.g. user, client or system.")
    actor_id: str | None = Field(
        default=None,
        description=(
            "Loose identifier of the actor, kept as text so the entry outlives the actor "
            "it describes."
        ),
    )
    actor_label: str | None = Field(
        default=None, description="Human-readable label of the actor at the time of the event."
    )
    target_type: str | None = Field(
        default=None, description="Kind of the affected object, e.g. user or role."
    )
    target_id: str | None = Field(
        default=None,
        description=(
            "Loose identifier of the affected object, kept as text so the entry outlives "
            "the object it describes."
        ),
    )
    ip_address: IPvAnyAddress | None = Field(
        default=None, description="Client address the event originated from."
    )
    user_agent: str | None = Field(default=None, description="Client user agent, truncated.")
    request_id: str | None = Field(
        default=None, description="Identifier correlating the entry with the request's logs."
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Event-specific facts as identifiers, never a secret.",
    )
    prev_hash: str = Field(
        description=(
            "entry_hash of the tenant's previous entry, or 64 hex zeros for the tenant's "
            "first entry."
        )
    )
    entry_hash: str = Field(
        description="SHA-256 over prev_hash and the canonical JSON of the hashed fields."
    )


class AuditEventFilter(BaseModel):
    """Filter payload for ``GET /api/v1/audit/events`` and the ``/admin/audit`` screen.

    Bound as a FastAPI query-parameter dependency: an absent parameter leaves that dimension
    unfiltered and an unknown parameter is rejected. Both time bounds are inclusive as far as
    the schema is concerned; the SQL predicate belongs to ``audit/service.py``.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    event_type: str | None = Field(default=None, max_length=128)
    actor_id: str | None = Field(default=None, max_length=128)
    target_id: str | None = Field(default=None, max_length=128)
    result: str | None = Field(default=None, max_length=32)
    # The query parameter is named `from`, a Python keyword, so the attribute carries the
    # alias and populate_by_name lets Python callers pass either spelling.
    from_: datetime | None = Field(
        default=None, alias="from", description="Lower bound on occurred_at."
    )
    to: datetime | None = Field(default=None, description="Upper bound on occurred_at.")

    @model_validator(mode="after")
    def _check_time_bounds(self) -> AuditEventFilter:
        """Reject a naive bound and an inverted range.

        The audit log stores UTC ``TIMESTAMPTZ``, so a naive bound would compare against an
        assumed zone and is refused instead of being guessed at.
        """
        for bound in (self.from_, self.to):
            if bound is not None and bound.tzinfo is None:
                raise ValueError("timestamps must carry a timezone")
        if self.from_ is not None and self.to is not None and self.to < self.from_:
            raise ValueError("to must not be earlier than from")
        return self


class AuditEventList(BaseModel):
    """Paginated response body of ``GET /api/v1/audit/events``.

    ``limit`` defaults to 50 and is capped at 200; a larger value is rejected rather than
    clamped, so a caller is never left believing it received more than the cap allows.
    """

    items: list[AuditEventRead] = Field(default_factory=list)
    total: int = Field(ge=0, description="Number of entries matching the filter.")
    limit: int = Field(default=50, ge=1, le=200, description="Maximum entries in this page.")
    offset: int = Field(default=0, ge=0, description="Entries skipped before this page.")


class AuditVerifyResponse(BaseModel):
    """Response body of ``POST /api/v1/audit/verify``.

    Reports the recomputation of the tenant's hash chain: the verdict, how many entries were
    checked, and the identifier of the first entry that did not match together with the
    reason. It carries no entry body and no secret.
    """

    intact: bool = Field(description="True when every entry recomputed to its stored hash.")
    entries_checked: int = Field(ge=0, description="Entries recomputed along the chain.")
    first_broken_id: int | None = Field(
        default=None,
        description=(
            "audit_events.id of the first entry whose recomputed hash or prev_hash did not match."
        ),
    )
    reason: str | None = Field(
        default=None,
        description=(
            "Why that entry failed, e.g. entry hash mismatch or prev_hash does not match the "
            "preceding entry."
        ),
    )
