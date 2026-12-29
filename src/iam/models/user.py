"""The ``users``, ``recovery_codes`` and ``magic_link_tokens`` tables.

These three tables hold a tenant's people and the two one-time artefacts that hang off an
account: the SHA-256 hashes of the ten TOTP recovery codes and of the single-use magic-link
and set-password tokens (AAP §0.6.2). Every one of them is tenant-owned, so each carries
``tenant_id`` and an index that leads with it, which is what keeps the row-level-security
predicate ``tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`` an index
condition rather than a filter over the whole table (§0.8.2).

Foreign-key graph — every edge is a plain ``ForeignKey`` with the default NO ACTION, so no
``ondelete="CASCADE"`` appears anywhere: the plan has no hard-delete path, and a cascade
would silently erase rows that audit entries still name.

* ``users.tenant_id`` → ``tenants.id``
* ``recovery_codes.tenant_id`` → ``tenants.id``, ``recovery_codes.user_id`` → ``users.id``
* ``magic_link_tokens.tenant_id`` → ``tenants.id``, ``magic_link_tokens.user_id`` → ``users.id``

The tables are referenced by string target rather than by importing a sibling model module,
so ``iam.models`` can import its modules in any order without a cycle. No ``relationship()``
is declared, here or anywhere in ``src/iam/models``: async SQLAlchemy raises
``MissingGreenlet`` on an implicit lazy load, so every service joins explicitly over the
columns above.

Three rules live in the migrations and are deliberately absent from this module. Row-level
security — ``ENABLE``/``FORCE ROW LEVEL SECURITY`` plus the policy above on all three tables
— is added by ``migrations/versions/0003_row_level_security.py``. The ``iam_app`` grants and
the append-only trigger belong to ``0004``. And the constraints and indexes below carry
canonical names, reused verbatim by ``migrations/versions/0001_initial_schema.py``; because
``NAMING_CONVENTION`` formats a check as ``ck_%(table_name)s_%(constraint_name)s``, each
``CheckConstraint`` passes the bare suffix and renders as ``ck_users_status_valid`` and
``ck_magic_link_tokens_purpose_valid``.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CITEXT
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from iam.core.clock import utcnow
from iam.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

__all__ = ["MagicLinkToken", "RecoveryCode", "User"]


class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """One account inside one tenant, with its credential state and second factor.

    ``email`` is ``CITEXT`` and unique per tenant (``uq_users_tenant_id_email``), not
    globally: the same address may hold an account in several tenants, so a login can never
    look a user up by email alone — the tenant is resolved first, from the slug the caller
    supplied or from the stored magic-link record (§0.8.3).

    ``password_hash`` is the only nullable identity column of the credential pair, because a
    SAML-JIT-provisioned or otherwise federated user holds no local password. Where it is
    present it is a bcrypt hash at cost 12; ``password_changed_at`` is the reference point
    for the tenant's forced rotation, and ``None`` for a user who never had a password.

    ``totp_secret_enc`` holds the AES-256-GCM envelope of the shared secret under
    ``TOTP_ENCRYPTION_KEY`` and stays NULL until enrolment begins; ``totp_enrolled_at`` is
    set only once a valid code has confirmed activation, so a half-finished enrolment never
    leaves an account demanding codes nobody can produce (§0.4.3).

    ``locked_until`` is authoritative for an account lock: the fifth failed attempt writes
    it, a successful authentication, an elapsed lock or an administrator unlock clears it,
    and every sign-in path reads it. Redis holds only the per-identity attempt counter, so a
    Redis restart loses an attack counter but never an active lock (§0.6.2 "Authoritative
    stores").

    ``status`` is ``active`` or ``disabled``; a disabled user cannot sign in. There is no
    ``deleted_at``: the plan has no hard-delete path for users, and disabling is the
    reversible state an administrator has.
    """

    __tablename__ = "users"

    # Every tenant-owned table carries tenant_id; row-level security filters on it (§0.8.2).
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id"),
        nullable=False,
    )

    # Case-insensitive: the service stores the address lower-cased and CITEXT compares it
    # that way, so a tenant cannot hold two accounts differing only in case (§0.6.2).
    email: Mapped[str] = mapped_column(CITEXT(), nullable=False)

    # Marked NOT NULL by the plan: only password_hash is nullable, and a JIT-provisioned
    # federated user takes its display name from the assertion or from the address.
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)

    # bcrypt at cost 12; NULL for a federated user who holds no local password.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # When the current password was written; the age limit of §0.7.10 is measured from here.
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default=text("'active'"),
    )

    # AES-256-GCM ciphertext under TOTP_ENCRYPTION_KEY; NULL until enrolment starts.
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Set only when a valid code confirmed activation, which is what activates the factor.
    totp_enrolled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Authoritative for a lock; the Redis counter only drives delay, CAPTCHA and the trip.
    locked_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # NAMING_CONVENTION renders the check as ck_users_%(constraint_name)s, so the name below
    # is the trailing segment: the constraint is created as ck_users_status_valid.
    __table_args__: tuple[UniqueConstraint | Index | CheckConstraint, ...] = (
        UniqueConstraint("tenant_id", "email", name="uq_users_tenant_id_email"),
        Index("ix_users_tenant_id_status", "tenant_id", "status"),
        CheckConstraint("status IN ('active', 'disabled')", name="status_valid"),
    )


class RecoveryCode(Base, UUIDPrimaryKeyMixin):
    """One of the ten single-use recovery codes issued once at TOTP activation.

    ``code_hash`` is the SHA-256 hex digest of a code and nothing else: the plaintext is
    shown to the user once, at activation, and never stored, so a database read cannot
    enumerate valid codes (§0.4.3). ``used_at`` is set on consumption, which is what makes a
    code single use; accepting one writes an audit event distinct from a TOTP success so an
    operator can see the second factor degraded to a static secret.

    There is no ``created_at``: the schema of §0.6.2 lists none, and the row's creation is
    already recorded as the user's ``totp_enrolled_at``, so the timestamp mixin is
    deliberately not applied.
    """

    __tablename__ = "recovery_codes"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
    )

    # SHA-256 hex only; the plaintext code is shown once at activation and never stored.
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Set on consumption: each code is single use (§0.7.3).
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__: tuple[Index, ...] = (
        Index("ix_recovery_codes_tenant_id_user_id", "tenant_id", "user_id"),
    )


class MagicLinkToken(Base, UUIDPrimaryKeyMixin):
    """A single-use magic-link or set-password token, stored as its SHA-256 hash.

    The token value is 256 bits from ``secrets.token_urlsafe(32)`` and only its SHA-256 hex
    digest reaches this table, so the credential itself never touches the database or a log
    line. ``purpose`` separates the two flows that share the table: ``login`` is the
    first-factor sign-in link of §0.7.2, while ``set_password`` is the link an administrator's
    provisioning or reset mints. Both expire ``Settings.magic_link_ttl_seconds`` (600 s) after
    issuance, carried in ``expires_at``.

    ``consumed_at`` marks the single use: a token that carries it is never accepted again. An
    expired, consumed or unknown token answers the same uniform ``invalid_credentials``
    response as a wrong password, so redemption cannot be used to probe for valid tokens.

    ``created_at`` is declared explicitly because this table has no ``updated_at`` — a token
    is written once and then only marked consumed — so ``TimestampMixin`` does not apply.
    """

    __tablename__ = "magic_link_tokens"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("tenants.id"),
        nullable=False,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("users.id"),
        nullable=False,
    )

    # SHA-256 hex of the 256-bit token value, unique so a hash identifies one link.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    purpose: Mapped[str] = mapped_column(String(32), nullable=False)

    # Issued as now + Settings.magic_link_ttl_seconds (600 s).
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    # Single use: a consumed token is never accepted again (§0.7.2).
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )

    # NAMING_CONVENTION renders the check as ck_magic_link_tokens_%(constraint_name)s, so the
    # name below is the trailing segment: the constraint is created as
    # ck_magic_link_tokens_purpose_valid.
    __table_args__: tuple[Index | CheckConstraint, ...] = (
        Index(
            "ix_magic_link_tokens_tenant_id_user_id_expires_at",
            "tenant_id",
            "user_id",
            "expires_at",
        ),
        CheckConstraint("purpose IN ('login', 'set_password')", name="purpose_valid"),
    )
