"""The application clock: the single source of the current UTC instant.

Every auth-relevant timestamp in the product is read from :func:`utcnow`, so
freezing this one function freezes the whole test suite. No other module in
``src/iam`` calls ``datetime.now()`` directly. The timestamps that depend on it:

- JWT ``iat``, ``nbf`` and ``exp`` claims, and the access-token (900 s) and
  refresh-token (604800 s) lifetime assertions that freeze the clock and check
  the exact ``exp`` delta.
- Password age and forced rotation, lockout expiry and lockout duration, and the
  TOTP time-step window.
- Authorization-code lifetime (60 s) and magic-link lifetime (600 s).
- Signing-key rotation windows: ``created_at``, ``activated_at``, ``retired_at``
  and the 24-hour JWKS and 7-day SAML metadata overlap cutoffs.
- Model timestamp defaults declared as ``default=iam.core.clock.utcnow``.

``datetime`` is a module-level name and ``datetime.now`` is called at call time,
which is what lets freezegun patch the class in this module.
"""

from datetime import UTC, datetime

__all__ = ["utcnow"]


def utcnow() -> datetime:
    """Return the current instant as a timezone-aware UTC datetime.

    The result always carries ``tzinfo is datetime.UTC`` with a zero UTC offset,
    so it compares and serialises without any local-time conversion.
    """
    return datetime.now(tz=UTC)
