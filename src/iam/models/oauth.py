"""The ``oauth_clients`` table: one row per OAuth 2.0 client a tenant registers.

A client row is the trust anchor of every authorization, token, revocation and introspection
request. ``oauth/authorize.py`` compares the request's redirect URI against the exact strings held
in ``redirect_uris``, ``oauth/token.py`` authenticates the client against ``client_secret_hash``,
and ``grant_types`` enumerates the grants the client may use — only the three the product
implements, so the resource owner password and implicit grants are unavailable by construction
(AAP §0.4.1, §0.4.5). There is no dynamic client registration endpoint: an administrator registers
a client through the console or ``POST /api/v1/oauth-clients`` and fixes the scopes it may request
in ``allowed_scopes``, which is why the authorization endpoint grants the intersection of a
request's scopes and that list without showing an interactive consent screen.

Only the SHA-256 hex digest of a client secret is stored. ``iam.oauth.clients`` generates the
plaintext secret, returns it once at registration and again on
``POST /api/v1/oauth-clients/{client_id}/rotate-secret``, and never persists or logs it. The
column is nullable because a public client has no secret at all, which the first check constraint
binds to ``is_public`` and to ``token_endpoint_auth_method = 'none'``.

Two properties of the identifier columns decide the storage:

* ``client_id`` is unique across the deployment rather than per tenant. It is a protocol identifier
  that must resolve to its owning tenant before any tenant context exists, which is what
  ``resolve_client_tenant(client_id)`` — created by ``0002_tenant_resolvers.py`` — reads through
  the unique index of this table. No other index is declared here, because the plan lists none for
  ``oauth_clients`` (§0.6.2). Because the unique index is global, a collision on registration
  answers 409 and is never a cross-tenant leak (§0.8.3).
* ``tenant_id`` carries the treatment ``0003_row_level_security.py`` applies: ``ENABLE`` and
  ``FORCE ROW LEVEL SECURITY`` with
  ``tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`` in both ``USING`` and
  ``WITH CHECK``, so the table is reachable only inside a transaction that set ``app.tenant_id``.

``access_token_ttl_seconds`` and ``refresh_token_ttl_seconds`` are nullable per-client overrides.
The effective lifetime is the client's override, else the tenant's
``tenants.access_token_ttl_seconds`` and ``tenants.refresh_token_ttl_seconds``, else the setting
(§0.7.6); NULL is therefore the value that means "no override" and carries no default. A session's
absolute ``expires_at`` is fixed at creation from the effective refresh lifetime, so no refresh
token outlives its session.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column

from iam.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

__all__ = ["OAuthClient"]

# Each check carries the bare suffix of its name: NAMING_CONVENTION in `iam.db.base` renders the
# `ck` pattern as `ck_%(table_name)s_%(constraint_name)s`, so these become
# ck_oauth_clients_public_client_no_secret, ck_oauth_clients_public_client_requires_redirect_uris,
# ck_oauth_clients_token_endpoint_auth_method_valid and ck_oauth_clients_grant_types_allowed, the
# names 0001_initial_schema.py reproduces.
_PUBLIC_CLIENT_NO_SECRET_CHECK = (
    "NOT is_public OR (client_secret_hash IS NULL AND token_endpoint_auth_method = 'none')"
)
_PUBLIC_CLIENT_REDIRECT_URIS_CHECK = "NOT is_public OR cardinality(redirect_uris) > 0"
# Mirrors the discovery document's `token_endpoint_auth_methods_supported`; `iam.schemas.oauth`
# declares the same three values as the `TokenEndpointAuthMethod` literal.
_TOKEN_ENDPOINT_AUTH_METHOD_CHECK = (
    "token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post', 'none')"
)
# `<@` holds when every element of the left array appears in the right one, so a client can hold
# no grant the product does not implement: no password, implicit or any other grant.
_GRANT_TYPES_CHECK = (
    "grant_types <@ ARRAY['authorization_code', 'refresh_token', 'client_credentials']::text[]"
)


class OAuthClient(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """One registered OAuth 2.0 client of a tenant: its identifier, secret digest and relays.

    ``redirect_uris`` and ``post_logout_redirect_uris`` are compared by exact string match and
    never by prefix, wildcard or substring, so the stored strings are the registered value itself
    and nothing normalises them (§0.4.1, §0.7.4). ``is_public`` selects PKCE-only authentication:
    a public client stores no secret and authenticates with ``token_endpoint_auth_method = 'none'``,
    which the first two check constraints enforce in the database rather than only in the
    registration service. ``require_pkce`` defaults to true and S256 is the only accepted
    challenge method.

    ``status`` is ``active`` or ``disabled``. Unlike the enumerated columns above, its domain is
    deliberately not a CHECK constraint here, because the plan does not enumerate it in the
    schema (§0.6.2); ``iam.schemas.oauth`` carries the domain for the registration and update
    paths.

    Column order: SQLAlchemy's declarative mapping emits the columns declared in this class body
    first and the mixin columns (``id``, ``created_at``, ``updated_at``) after them, so the
    physical column order differs from the reading order of the attributes above. Column order has
    no effect on the queries, indexes or constraints of the table.
    """

    __tablename__ = "oauth_clients"

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id"),
        nullable=False,
    )

    # The RFC 6749 client identifier, globally unique so resolve_client_tenant can map it to its
    # tenant with no context. Generated by `iam.oauth.clients`, never supplied by a client.
    client_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)

    client_name: Mapped[str] = mapped_column(String(255), nullable=False)

    # SHA-256 hex digest of the client secret; NULL for a public client, which has no secret.
    client_secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Binds the secret and the authentication method together through the check constraint below.
    is_public: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("false"),
    )

    # PostgreSQL TEXT[] arrays, so a grant type, URI or scope is an element and `<@`, `cardinality`
    # and the exact-match lookup in `oauth/authorize.py` operate in SQL.
    grant_types: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        default=list,
        server_default=text("'{}'::text[]"),
    )

    # Exact registered redirect URIs; the authorization endpoint redirects nowhere else.
    redirect_uris: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        default=list,
        server_default=text("'{}'::text[]"),
    )

    # Exact post-logout redirect URIs for RP-initiated logout (OIDC RP-Initiated Logout 1.0).
    post_logout_redirect_uris: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        default=list,
        server_default=text("'{}'::text[]"),
    )

    # The scopes the client may request; anything outside this list answers invalid_scope.
    allowed_scopes: Mapped[list[str]] = mapped_column(
        ARRAY(Text),
        nullable=False,
        default=list,
        server_default=text("'{}'::text[]"),
    )

    # No default: the value is bound to `is_public` by the check constraint, and the registration
    # service always sets it explicitly.
    token_endpoint_auth_method: Mapped[str] = mapped_column(String(32), nullable=False)

    require_pkce: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )

    # Per-client overrides; NULL means inherit the tenant's column and then the setting.
    access_token_ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    refresh_token_ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)

    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default=text("'active'"),
    )

    __table_args__: tuple[CheckConstraint, ...] = (
        CheckConstraint(
            _PUBLIC_CLIENT_NO_SECRET_CHECK,
            name="public_client_no_secret",
        ),
        CheckConstraint(
            _PUBLIC_CLIENT_REDIRECT_URIS_CHECK,
            name="public_client_requires_redirect_uris",
        ),
        CheckConstraint(
            _TOKEN_ENDPOINT_AUTH_METHOD_CHECK,
            name="token_endpoint_auth_method_valid",
        ),
        CheckConstraint(
            _GRANT_TYPES_CHECK,
            name="grant_types_allowed",
        ),
    )
