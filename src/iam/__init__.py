"""The multi-tenant identity and access management portal.

A self-hosted credential authority for enterprise tenants: email/password sign-in hashed with
bcrypt at 12 rounds, single-use magic-link login, TOTP two-factor authentication, an OAuth 2.0
and OpenID Connect authorization server (authorization code with PKCE, client credentials),
SAML 2.0 as both Identity Provider and Service Provider, JWT sessions with revocation and
concurrent-session limits, tenant-scoped role-based access control, password policy with
HaveIBeenPwned breach detection and forced rotation, a tamper-evident audit trail,
brute-force protection with lockout and CAPTCHA, and a server-rendered admin console.

The application package: ``iam.main`` builds the FastAPI application and ``iam.config`` holds the
typed settings, with one subpackage per bounded area — ``iam.core``, ``iam.db``, ``iam.models``,
``iam.schemas``, ``iam.auth``, ``iam.tokens``, ``iam.oauth``, ``iam.saml``, ``iam.rbac``,
``iam.audit``, ``iam.mail``, ``iam.api`` and ``iam.admin``. Subpackages are imported by their
module path (``from iam.core.crypto import encrypt``); nothing is re-exported here, so importing
``iam`` loads no framework, driver or key material.
"""

__all__: list[str] = []
