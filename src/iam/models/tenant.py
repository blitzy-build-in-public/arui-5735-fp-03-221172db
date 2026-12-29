"""The ``tenants`` table: one row per tenant organization and its policy documents.

A tenant row is the root of every tenant-owned row in the product (AAP §0.6.2, §0.8). It
carries the organization's identity (``slug``, ``name``), its lifecycle (``status``,
``deleted_at``) and the controls a tenant may override: the password policy, the brute-force
policy, the per-user concurrent-session cap and the access- and refresh-token lifetimes. A
tenant has many users, roles, OAuth client registrations, SAML relying-party and upstream-IdP
registrations, sessions and audit entries; none of those is declared here, because this
package declares no ``relationship()`` and services join explicitly over ``tenant_id``.

Two rules the migrations own and this module never declares:

* Row-level security. ``0003_row_level_security.py`` enables and forces row-level security on
  this table with the predicate
  ``id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`` — ``id``, not
  ``tenant_id``, because a tenant's own name, status, policy and lifetimes are that tenant's
  data, so the tenant row is scoped by its own primary key (§0.8.2). The policy carries the
  same expression in ``USING`` and ``WITH CHECK``, so an unset ``app.tenant_id`` matches no row
  and a row can be neither read nor written outside the current tenant context.
* Creation. ``scripts/create_tenant.py`` is the only way a tenant comes into being. It
  generates the tenant UUID in the application and sets ``app.tenant_id`` to it before
  inserting, so the policy's ``WITH CHECK`` admits the new row and the system roles seeded for
  it, and no role needs an exemption from the policy (§0.8.4). There is no public endpoint for
  tenant creation, and ``slug`` is immutable after creation because it appears in the SAML
  entity identifiers and in the login paths users and counterparties bookmark.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Integer, String, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from iam.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

__all__ = ["Tenant"]

# The two policy-shape checks reject an unknown key without a subquery, which PostgreSQL
# forbids inside CHECK: the `-` operator removes the listed keys from the JSONB object and the
# remainder must be an empty object. No key is required, because defaults are applied at read
# time — `iam.schemas.settings.PasswordPolicy` and `BruteForcePolicy` validate the stored
# document and fill every absent knob — so a row written before a knob existed still resolves
# every knob (§0.6.2). `<@`, which compares values, would not express this.
_PASSWORD_POLICY_CHECK = (
    "jsonb_typeof(password_policy) = 'object' AND "
    "(password_policy - ARRAY['min_length', 'classes_required', 'max_bytes', "
    "'password_max_age_days']) = '{}'::jsonb"
)
_BRUTE_FORCE_POLICY_CHECK = (
    "jsonb_typeof(brute_force_policy) = 'object' AND "
    "(brute_force_policy - ARRAY['lockout_threshold', 'captcha_threshold', "
    "'lockout_duration_minutes', 'delay_base_ms', 'delay_max_ms']) = '{}'::jsonb"
)


class Tenant(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """One tenant organization, its lifecycle state and the controls it may override.

    The row-level-security predicate the migration adds is
    ``id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`` (§0.8.2); every query
    against this table runs inside a transaction that set ``app.tenant_id`` to the tenant being
    served, and creation sets it to the new row's own identifier before the insert (§0.8.4).

    ``status`` is ``active`` or ``suspended``. A suspended tenant's data is retained untouched
    and reinstatement is a single field change, while sign-in, token issuance and console and
    API access stop and tokens issued for it fail verification. Deletion is a soft delete:
    ``deleted_at`` is set and the tenant is suspended; no endpoint deletes a tenant and purging
    its rows is out of scope.

    ``password_policy`` and ``brute_force_policy`` are JSONB documents that may hold only the
    keys ``password_policy`` (``min_length``, ``classes_required``, ``max_bytes``,
    ``password_max_age_days``) and ``brute_force_policy`` (``lockout_threshold``,
    ``captcha_threshold``, ``lockout_duration_minutes``, ``delay_base_ms``, ``delay_max_ms``)
    accept; the checks reject any other key, and absent keys take the defaults in
    ``iam.schemas.settings`` on read. The policy values themselves are evaluated by
    ``auth/policy.py`` and ``auth/bruteforce.py``, not by this model.

    Column order: SQLAlchemy's declarative mapping emits the columns declared in this class
    body first and the mixin columns (``id``, ``created_at``, ``updated_at``) after them, so
    the physical column order differs from the reading order of the attributes above. Column
    order has no effect on the queries, indexes or constraints of the table.
    """

    __tablename__ = "tenants"

    slug: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default=text("'active'"),
    )
    password_policy: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    brute_force_policy: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    max_concurrent_sessions: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=5,
        server_default=text("5"),
    )
    access_token_ttl_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=900,
        server_default=text("900"),
    )
    refresh_token_ttl_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=604800,
        server_default=text("604800"),
    )
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # NAMING_CONVENTION in `iam.db.base` formats the `ck` pattern as
    # `ck_%(table_name)s_%(constraint_name)s`, so each constraint carries the bare suffix and
    # the rendered DDL names come out as ck_tenants_slug_format, ck_tenants_status_valid,
    # ck_tenants_password_policy_shape and ck_tenants_brute_force_policy_shape. Passing the
    # already-prefixed name would produce ck_tenants_ck_tenants_slug_format.
    __table_args__: tuple[CheckConstraint, ...] = (
        # Lower-case slugs of 3-32 characters starting alphanumeric; the slug is immutable
        # after creation because it appears in SAML entity identifiers and login paths.
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{2,31}$'", name="slug_format"),
        CheckConstraint("status IN ('active', 'suspended')", name="status_valid"),
        CheckConstraint(_PASSWORD_POLICY_CHECK, name="password_policy_shape"),
        CheckConstraint(_BRUTE_FORCE_POLICY_CHECK, name="brute_force_policy_shape"),
    )
