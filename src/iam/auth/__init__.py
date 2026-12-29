"""Authentication core: the single path a credential takes to become a session.

Every way of signing in calls the pipeline in this package, so the controls that protect it
cannot be skipped by reaching the product through a different entry point. The package holds:

- Password hashing with bcrypt at 12 rounds, password policy evaluation and the
  HaveIBeenPwned breach lookup.
- The per-identity failure counter that drives the progressive delay, the CAPTCHA demand and
  the account lockout.
- The TOTP second factor: enrolment, monotonic-step verification and recovery codes.
- Single-use magic links and their exchange for a session.
- The session lifecycle, including the per-user concurrent-session cap and revocation.
- The authentication pipeline itself and the server-rendered sign-in, second-factor and
  account pages.

Submodules are imported by their full path (``from iam.auth.passwords import hash_password``).
This marker imports nothing, so no cycle arises between the authentication modules and the
``iam.db``, ``iam.tokens`` and ``iam.audit`` packages they depend on.
"""
