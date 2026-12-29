"""Session views shared by every session listing and revoke endpoint.

One session view, one paginated envelope and one revoke confirmation, so the administrative
API, the self-service API and the two console surfaces describe a session identically.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

__all__ = ["SessionList", "SessionRead", "SessionRevokeResponse"]


class SessionRead(BaseModel):
    """A session as returned by ``GET /api/v1/sessions`` and ``GET /api/v1/users/me/sessions``
    and rendered on ``/t/{tenant_slug}/account/sessions`` and the session panel of
    ``/admin/users/{id}``.

    This is the user-visible face of the concurrent-session cap: a session evicted for exceeding
    the cap is still listed, marked by ``revoked_at`` and ``revoke_reason``.
    """

    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: UUID = Field(description="Session identifier, carried in the access token's sid claim.")
    tenant_id: UUID
    user_id: UUID
    client_id: str | None = Field(
        default=None,
        description=(
            "Registered client identifier when the session was minted at /oauth2/token; null for "
            "a first-party session established by password, magic link or federated sign-in."
        ),
    )
    amr: list[str] = Field(
        default_factory=list,
        description=(
            "Authentication methods that established this session, e.g. pwd, magic_link, "
            "totp, saml."
        ),
    )
    ip_address: IPvAnyAddress | None = Field(
        default=None, description="Client address recorded when the session was created."
    )
    user_agent: str | None = Field(
        default=None, description="Client user agent, stored truncated to 512 characters."
    )
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime = Field(
        description=(
            "Absolute expiry fixed at creation from the effective refresh lifetime; no refresh "
            "token issued under this session outlives it."
        )
    )
    revoked_at: datetime | None = None
    revoke_reason: str | None = Field(
        default=None,
        description=(
            "Why the session was revoked, e.g. session_limit_exceeded for eviction under the "
            "concurrent-session cap."
        ),
    )


class SessionList(BaseModel):
    """Paginated session list returned by ``GET /api/v1/sessions`` (tenant-wide, behind
    ``sessions:revoke``) and ``GET /api/v1/users/me/sessions`` (the caller's own sessions).

    ``limit`` above 200 is rejected rather than clamped, so a caller cannot mistake a truncated
    page for the whole result.
    """

    model_config = ConfigDict(extra="forbid")

    items: list[SessionRead] = Field(default_factory=list)
    total: int = Field(
        ge=0, description="Number of sessions matching the request, ignoring limit and offset."
    )
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


class SessionRevokeResponse(BaseModel):
    """Response body of ``DELETE /api/v1/sessions/{session_id}`` and
    ``DELETE /api/v1/users/me/sessions/{session_id}``.

    Confirms that the session and its refresh tokens were revoked and that its access tokens stop
    verifying at once instead of surviving until their 15 minutes run out.
    """

    model_config = ConfigDict(extra="forbid")

    session_id: UUID
    revoked_at: datetime
    revoke_reason: str | None = Field(
        default=None, description="Why the session was revoked, when the caller supplied one."
    )
