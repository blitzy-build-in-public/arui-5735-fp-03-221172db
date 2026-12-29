"""Bearer-credential services owned by the IAM portal.

The package owns the jose-only JWT wrapper, RS256 access tokens with the Redis jti denylist
and session-revocation marker, opaque rotating refresh tokens with family revocation, and the
OIDC ID token (plan §0.6.1 row 9, §0.4.4, §0.7.6, §0.7.7).
"""
