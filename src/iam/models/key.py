"""The ``signing_keys`` table: the deployment-wide RSA key pairs that sign every token.

There is one issuer for the whole deployment, so there is one active RSA key per purpose
rather than one per tenant. ``signing_keys`` is therefore the deliberate cross-tenant share
of the schema (AAP §0.8.2 "Metadata"): it carries no ``tenant_id``, has no row-level-security
policy, and is the one table outside the tenant tables the isolation suite enumerates.

The module declares the shape and nothing else. Key generation, AES-256-GCM envelope
encryption, active-key selection, rotation and the JWKS and SAML metadata documents belong
to ``src/iam/core/keys.py``. There is no ``updated_at`` column: a key row is inserted, then
promoted to ``active``, then moved to ``retiring`` and finally ``revoked``, and each step
after creation has its own timestamp (``activated_at``, ``retired_at``), so
``TimestampMixin`` is deliberately not used here.

Two properties of the key material govern how these columns may be handled:

* ``private_key_pem_enc`` holds the AES-256-GCM envelope written by ``iam.core.crypto``
  under ``KEY_ENCRYPTION_KEY``. Plaintext PEM never reaches the database, a log line, an
  audit metadata field or any endpoint response (AAP §0.16.1).
* ``public_key_pem`` is redistributed as a JWK and as a SAML ``KeyDescriptor``, so a row is
  the only source for both documents.

``kid`` is the first 16 hex characters of the SHA-256 of the public key's
SubjectPublicKeyInfo DER. Deriving it rather than generating it is what keeps the JWKS
entry, the token header and the SAML ``KeyDescriptor`` naming the same key (AAP §0.4.4).
"""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, String, Text, func, text
from sqlalchemy.orm import Mapped, mapped_column

from iam.core.clock import utcnow
from iam.db.base import Base, UUIDPrimaryKeyMixin

__all__ = ["SigningKeyRecord"]


class SigningKeyRecord(Base, UUIDPrimaryKeyMixin):
    """One RSA key pair of the deployment, bound to a single purpose: ``oidc`` or ``saml``.

    Lifecycle: signing reads the tenant-less ``active`` key of the purpose it needs, and the
    partial unique index ``uq_signing_keys_active_purpose`` makes that exactly one row.
    Rotation promotes a new key to ``active`` and demotes the previous one to ``retiring``
    with ``retired_at`` set, which keeps it published for the overlap window — 24 hours in
    the JWKS for an ``oidc`` key, 7 days in SAML metadata for a ``saml`` key — so a token or
    assertion already in flight keeps verifying across the change. A ``revoked`` key is
    absent from both documents, so tokens it signed stop verifying (§0.4.4, §0.7.13).
    ``iam.core.keys.KeyService`` performs every one of those transitions; this class only
    declares their storage.

    Because the key pairs are shared across tenants, a valid signature is not by itself
    evidence of which tenant a token belongs to. ``tid`` is a mandatory access-token claim
    and verification requires ``iss``, ``aud`` and ``tid`` together (§0.8.2).
    """

    __tablename__ = "signing_keys"

    # SQLAlchemy orders a column inherited from a mixin after the columns declared on the
    # class itself unless a column carries an explicit sort_order, so every column below is
    # numbered. That keeps the DDL order the schema defines: the mixin's primary key ``id``
    # first, then these nine, in the order 0001_initial_schema.py creates them.

    # Which signing surface the key serves; the lifecycle below is tracked per purpose.
    purpose: Mapped[str] = mapped_column(String(32), nullable=False, sort_order=1)

    # SHA-256 of the public key's SubjectPublicKeyInfo DER, first 16 hex characters. Derived
    # from the key material, so it is unique across purposes and across past rotations.
    kid: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, sort_order=2)

    # The signature algorithm this key is used with; RS256 for an OIDC key.
    alg: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="RS256",
        server_default=text("'RS256'"),
        sort_order=3,
    )

    # Public key in PEM form, published through the JWKS and SAML metadata endpoints.
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False, sort_order=4)

    # AES-256-GCM envelope ciphertext of the private key under KEY_ENCRYPTION_KEY. Never
    # plaintext, never logged, never returned by an endpoint or copied into audit metadata.
    private_key_pem_enc: Mapped[str] = mapped_column(Text, nullable=False, sort_order=5)

    # active signs new tokens; retiring still verifies during the overlap window; revoked is
    # published nowhere.
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="active",
        server_default=text("'active'"),
        sort_order=6,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utcnow,
        server_default=func.now(),
        sort_order=7,
    )

    # Set when the key is promoted to active; a key inserted as active carries it at creation.
    activated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, sort_order=8
    )

    # Set when rotation demotes the key to retiring, and the reference point for the overlap.
    retired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, sort_order=9
    )

    # The naming convention renders a check constraint as ck_%(table_name)s_%(constraint_name)s,
    # so the name below is the trailing segment only: these constraints are created as
    # ck_signing_keys_purpose_valid and ck_signing_keys_status_valid, which is the DDL
    # 0001_initial_schema.py reproduces.
    __table_args__ = (
        CheckConstraint("purpose IN ('oidc', 'saml')", name="purpose_valid"),
        CheckConstraint("status IN ('active', 'retiring', 'revoked')", name="status_valid"),
        # One active key per purpose, enforced by the database rather than by the service: a
        # second active row for a purpose is a constraint violation, so two rotation runs that
        # interleave cannot both leave their key active.
        Index(
            "uq_signing_keys_active_purpose",
            "purpose",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
    )
