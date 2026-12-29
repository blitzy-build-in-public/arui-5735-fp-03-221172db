"""The ``audit_events`` table: the append-only, hash-chained audit trail.

Every authentication outcome, every permission and role change and every administrative
action is recorded here, inside the transaction that performs the change, so a committed
change always has its record and a rolled-back change never does (AAP §0.7.11, §0.7.14). An
entry carries the three fields the request names — ``ip_address``, ``user_agent`` and
``occurred_at`` — plus the tenant, event type and action, result, actor and target, the
request identifier and an event-specific JSON document.

Three properties the migrations own, and this module only declares the shape for:

* Append-only. ``0004_audit_append_only.py`` installs the trigger that rejects ``UPDATE``
  and ``DELETE`` on this table and runs ``REVOKE UPDATE, DELETE`` from ``iam_app``, granting
  it ``SELECT`` and ``INSERT`` only. Nothing here may contradict that: no ``onupdate`` rule
  on a timestamp and no ``ondelete`` cascade on the foreign key.
* Row-level security. ``0003_row_level_security.py`` enables and forces row-level security on
  this table with the predicate
  ``tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`` in ``USING`` and
  ``WITH CHECK``, so an entry can be neither read nor written outside the tenant context the
  transaction set (§0.8.2).
* The hash chain. ``entry_hash`` is ``SHA-256(prev_hash || canonical JSON of the hashed
  fields)`` and ``prev_hash`` is the previous entry's ``entry_hash`` in the same tenant's
  chain, the tenant's first entry carrying 64 hex zeros. The chain is per tenant, which is
  what ``UNIQUE (tenant_id, prev_hash)`` expresses.

``audit_events.id`` is the one primary key in the schema the database assigns: a ``BIGSERIAL``
filled in at insert, and deliberately outside the hash chain because the value hashed must be
known before the row exists (§0.6.2, §0.7.14).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column

from iam.db.base import Base

__all__ = ["AuditEvent"]


class AuditEvent(Base):
    """One entry of a tenant's append-only, hash-chained audit trail.

    The hashed column set is every business column and excludes only ``id``: ``tenant_id``,
    ``occurred_at``, ``event_type``, ``action``, ``result``, ``actor_type``, ``actor_id``,
    ``actor_label``, ``target_type``, ``target_id``, ``ip_address``, ``user_agent``,
    ``request_id`` and ``metadata``. ``audit/verify.py`` recomputes each hash from exactly
    that set, so a column added here and left out of the set would be an edit nobody could
    detect — change this mapping and the canonical field list together.

    ``actor_id`` and ``target_id`` are text rather than a foreign key or a UUID column: an
    actor may be a user identifier, an OAuth client identifier or nothing at all, and a
    target may be an entity identifier, so the reference is deliberately loose and the entry
    survives the deletion of what it describes (§0.6.2). Callers pass ``str(user_id)`` for a
    user actor.

    ``event_metadata`` is the attribute for the ``metadata`` column. The attribute cannot be
    named ``metadata``, because ``Base.metadata`` already holds that name on every declarative
    class and SQLAlchemy rejects the redeclaration; the column keeps the name ``metadata``
    because the plan and the canonical hashing in ``audit/verify.py`` name it that way. Read
    the value as ``AuditEvent.event_metadata`` and the column itself as
    ``AuditEvent.__table__.c["metadata"]``; an ``AuditEventRead`` payload is built with
    ``metadata=row.event_metadata``.

    Append-only: ``0004_audit_append_only.py`` adds the trigger rejecting ``UPDATE`` and
    ``DELETE`` and revokes those privileges from ``iam_app``. Row-level security:
    ``0003_row_level_security.py`` enables and forces it with the predicate
    ``tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid``. Neither is
    declared here, and nothing in this class weakens either.
    """

    __tablename__ = "audit_events"

    # BIGSERIAL, assigned by the database at insert: the documented exception to the
    # application-generated UUID primary key (iam.db.base). No Sequence, no Identity and no
    # application default, because the surrogate is deliberately outside the hash chain — the
    # chain is linked by prev_hash, not by this column (§0.6.2, §0.7.14).
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)

    # The tenant that owns the entry: the chain is per tenant and the row-level-security
    # predicate filters on this column.
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )

    # server_default only, with no Python-side default: audit/service.py reads SELECT now()
    # once at the start of the transaction and inserts that value explicitly, so the timestamp
    # hashed is exactly the timestamp stored (§0.7.14). A Python default would let the ORM
    # substitute its own clock for PostgreSQL's and break the hash.
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    # Dotted event name, e.g. login.failed, login.locked, mfa.replay_rejected,
    # password.expired_blocked, magic_link.delivery_failed, token.expired,
    # oauth.refresh_reuse_detected, saml.assertion_rejected (§0.7).
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)

    # The operation the event records, e.g. login or role.assign.
    action: Mapped[str] = mapped_column(String(128), nullable=False)

    # Outcome of the attempt. The plan enumerates no closed domain for it, so there is no
    # CHECK constraint on this column.
    result: Mapped[str] = mapped_column(String(32), nullable=False)

    # Kind of actor: user, client, system or anonymous.
    actor_type: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # Text, not UUID, so the entry outlives the object it names and can hold a user UUID, a
    # client identifier or no identifier at all.
    actor_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Human-readable label captured at the time of the event (an email or a client name),
    # never a secret.
    actor_label: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Kind of affected object, e.g. user, role or oauth_client.
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # Text for the same reason as actor_id: targets include entity identifiers and client
    # identifiers.
    target_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # One of the three fields the request names: the socket peer, or the address from the
    # trusted proxy header when the deployment configures one (§0.7.14). The column is typed
    # str here, as SQLAlchemy types INET, while the asyncpg driver returns an ipaddress
    # object for it on read; a caller formats it with str() rather than assuming a str.
    ip_address: Mapped[str | None] = mapped_column(INET, nullable=True)

    # The second named field, truncated by the caller to the 512-character limit.
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # The request identifier propagated through the structured logs, which is what correlates
    # an entry with the request that produced it.
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # `metadata` is reserved by SQLAlchemy: a declarative attribute of that name collides with
    # Base.metadata and the class fails to map. The attribute is therefore event_metadata
    # while the database column keeps the name `metadata`, which is what the plan and the
    # canonical hashing in audit/verify.py use. Reach the column as
    # AuditEvent.__table__.c["metadata"].
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata",
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    # entry_hash of the tenant's previous entry, or 64 hex zeros for the tenant's first one.
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # SHA-256 over prev_hash and the canonical JSON of the hashed field set (§0.7.14).
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__: tuple[UniqueConstraint | Index, ...] = (
        # Integrity backstop of the chain: only one entry can extend a given hash. It is not
        # the concurrency mechanism — audit/service.py serialises appends on
        # pg_advisory_xact_lock, because a unique violation in PostgreSQL aborts the whole
        # transaction and cannot be retried around a single row (§0.7.14).
        UniqueConstraint(
            "tenant_id",
            "prev_hash",
            name="uq_audit_events_tenant_id_prev_hash",
        ),
        # Both indexes lead with tenant_id so the row-level-security predicate stays an index
        # condition, and both are descending on occurred_at for the newest-first listing the
        # audit viewer and GET /api/v1/audit/events read (§0.6.2). text("occurred_at DESC") is
        # how the descending column is expressed here; 0001_initial_schema.py must emit the
        # identical descending indexes by hand.
        Index(
            "ix_audit_events_tenant_id_occurred_at",
            "tenant_id",
            text("occurred_at DESC"),
        ),
        Index(
            "ix_audit_events_tenant_id_event_type_occurred_at",
            "tenant_id",
            "event_type",
            text("occurred_at DESC"),
        ),
    )
