"""The declarative base, the constraint naming convention and the two shared mixins.

``Base.metadata`` is the ``target_metadata`` Alembic consumes through ``migrations/env.py``,
so everything declared here becomes DDL. This module therefore holds the naming convention
and two mixins and no table: no table is registered here, and no column beyond the mixins'
four exists here (AAP §0.11, §0.6.2). Every model in ``src/iam/models`` imports this module,
and nothing here imports the model, schema, service or engine layers, so it stays a leaf
whose only in-package import is the clock.

Two rules the models inherit from this file:

* A primary key is a UUIDv4 generated in the application, before the INSERT, by
  ``default=uuid.uuid4`` and with no server-side default, so the identifier is known in
  advance for hashing, logging and responses. The one documented exception is
  ``audit_events.id``: a ``BIGSERIAL`` assigned by the database at insert and deliberately
  outside the hash chain, declared in ``src/iam/models/audit.py`` with
  ``autoincrement=True`` and without ``UUIDPrimaryKeyMixin``.
* Timestamps are timezone-aware ``TIMESTAMPTZ`` columns in UTC, defaulted by
  ``iam.core.clock.utcnow``, the one clock freezegun freezes. ``0001_initial_schema.py``
  must mirror them as ``server_default=sa.text("now()")``.

The ``ck`` pattern interpolates ``%(constraint_name)s``, so every ``CheckConstraint`` in
``src/iam/models/*.py`` must pass an explicit ``name=`` or its DDL does not compile.
"""

import uuid
from datetime import datetime
from typing import Final

from sqlalchemy import DateTime, MetaData, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from iam.core.clock import utcnow

__all__ = [
    "NAMING_CONVENTION",
    "Base",
    "TimestampMixin",
    "UUIDPrimaryKeyMixin",
]

# Stable constraint and index names are what make Alembic autogenerate produce a diff that
# reflects a real schema change: a server-generated name drifts, and the migration then tries
# to drop and recreate a constraint nothing changed. These five keys are exactly the set
# SQLAlchemy reads from MetaData(naming_convention=...). The "ck" pattern interpolates
# %(constraint_name)s from the constraint's own name, so every CheckConstraint in
# src/iam/models/*.py must pass an explicit name= or compiling its DDL raises.
NAMING_CONVENTION: Final[dict[str, str]] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Declarative base for every model; carries the naming convention and no table."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class UUIDPrimaryKeyMixin:
    """A UUIDv4 primary key generated in the application, never by the database.

    The value is assigned before the INSERT, which is what lets a caller hash, log or return
    an identifier without a round trip. ``server_default=None`` is written out to record that
    the column deliberately carries no database-side default: the application role
    ``iam_app`` owns no table, and ``audit_events.id`` — a ``BIGSERIAL`` — is the documented
    exception that does not use this mixin.
    """

    id: Mapped[uuid.UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=None,
    )


class TimestampMixin:
    """UTC ``created_at`` and ``updated_at`` columns defaulted by the application clock.

    ``default=utcnow`` is a callable, so ``iam.core.clock.utcnow`` supplies the value on every
    ORM insert and a frozen clock controls it; ``server_default=func.now()`` covers rows
    inserted by raw SQL (migrations, seed statements, the tenant-creation script) from
    PostgreSQL's own clock, and ``0001_initial_schema.py`` mirrors it as
    ``server_default=sa.text("now()")``. Both columns are timezone-aware ``TIMESTAMPTZ``, so
    a naive datetime cannot reach the driver. ``onupdate`` applies to ``updated_at`` only.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        onupdate=utcnow,
    )
