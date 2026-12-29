"""Pydantic request and response models for the IAM portal, and the package's import surface.

The eight sibling modules hold the wire shapes of the JSON API and the admin console — request
models and response models kept separate, so a response can never expose a database column by
accident — plus the tenant password, brute-force and settings documents. A schema validates and
serialises only: it opens no session, makes no policy decision and performs no I/O, because
policy evaluation lives in ``iam.auth.policy`` and key custody in ``iam.core.keys``. Routers,
pages and services import models from this package, as in
``from iam.schemas import UserCreate, UserRead, PasswordPolicy``; the dependency graph stays
acyclic because this package imports no model, service, RBAC or config module.
"""

from iam.schemas.audit import (
    AuditEventFilter,
    AuditEventList,
    AuditEventRead,
    AuditVerifyResponse,
)
from iam.schemas.auth import (
    LoginRequest,
    LogoutResponse,
    MagicLinkConsumeRequest,
    MagicLinkRequest,
    MagicLinkRequestedResponse,
    MfaChallengeResponse,
    MfaTotpRequest,
    OAuthErrorResponse,
    PasswordExpiredResponse,
    RefreshRequest,
    TokenResponse,
)
from iam.schemas.oauth import (
    GrantType,
    OAuthClientCreate,
    OAuthClientCreateResponse,
    OAuthClientList,
    OAuthClientRead,
    OAuthClientSecretResponse,
    OAuthClientStatus,
    OAuthClientUpdate,
    OAuthScope,
    TokenEndpointAuthMethod,
)
from iam.schemas.role import (
    PermissionList,
    PermissionRead,
    RoleCreate,
    RoleList,
    RolePermissionsUpdate,
    RoleRead,
    RoleUpdate,
    UserRolesUpdate,
)
from iam.schemas.saml import (
    NameIdFormat,
    SamlIdpProviderCreate,
    SamlIdpProviderList,
    SamlIdpProviderRead,
    SamlIdpProviderUpdate,
    SamlRegistrationStatus,
    SamlSpClientCreate,
    SamlSpClientList,
    SamlSpClientRead,
    SamlSpClientUpdate,
)
from iam.schemas.session import SessionList, SessionRead, SessionRevokeResponse
from iam.schemas.settings import (
    BruteForcePolicy,
    KeyRotateRequest,
    KeyRotateResponse,
    PasswordPolicy,
    SigningKeyList,
    SigningKeyRead,
    TenantSettingsRead,
    TenantSettingsUpdate,
)
from iam.schemas.user import (
    DisplayNameUpdate,
    PasswordChangeRequest,
    SetPasswordLinkResponse,
    UserCreate,
    UserList,
    UserProfile,
    UserRead,
    UserUpdate,
)

# Grouped by source module rather than sorted across the whole list, so each group's comment
# stays beside the names it describes; the lint preference for one flat sorted list is
# suppressed on the assignment.
__all__: list[str] = [  # noqa: RUF022
    # audit: read-only audit entry views, listing filter and chain-verification result
    "AuditEventFilter",
    "AuditEventList",
    "AuditEventRead",
    "AuditVerifyResponse",
    # auth: sign-in, MFA challenge, magic link, refresh and token payloads
    "LoginRequest",
    "LogoutResponse",
    "MagicLinkConsumeRequest",
    "MagicLinkRequest",
    "MagicLinkRequestedResponse",
    "MfaChallengeResponse",
    "MfaTotpRequest",
    "OAuthErrorResponse",
    "PasswordExpiredResponse",
    "RefreshRequest",
    "TokenResponse",
    # oauth: client registration payloads and the grant, auth-method, scope and status aliases
    "GrantType",
    "OAuthClientCreate",
    "OAuthClientCreateResponse",
    "OAuthClientList",
    "OAuthClientRead",
    "OAuthClientSecretResponse",
    "OAuthClientStatus",
    "OAuthClientUpdate",
    "OAuthScope",
    "TokenEndpointAuthMethod",
    # role: permission catalogue views, role payloads and the user role assignment
    "PermissionList",
    "PermissionRead",
    "RoleCreate",
    "RoleList",
    "RolePermissionsUpdate",
    "RoleRead",
    "RoleUpdate",
    "UserRolesUpdate",
    # saml: relying-party SP and upstream IdP registrations plus the NameID and status aliases
    "NameIdFormat",
    "SamlIdpProviderCreate",
    "SamlIdpProviderList",
    "SamlIdpProviderRead",
    "SamlIdpProviderUpdate",
    "SamlRegistrationStatus",
    "SamlSpClientCreate",
    "SamlSpClientList",
    "SamlSpClientRead",
    "SamlSpClientUpdate",
    # session: session views, listing envelope and the revocation acknowledgement
    "SessionList",
    "SessionRead",
    "SessionRevokeResponse",
    # settings: tenant policy documents, tenant settings and signing-key views
    "BruteForcePolicy",
    "KeyRotateRequest",
    "KeyRotateResponse",
    "PasswordPolicy",
    "SigningKeyList",
    "SigningKeyRead",
    "TenantSettingsRead",
    "TenantSettingsUpdate",
    # user: provisioning, update, profile, password change and set-password payloads
    "DisplayNameUpdate",
    "PasswordChangeRequest",
    "SetPasswordLinkResponse",
    "UserCreate",
    "UserList",
    "UserProfile",
    "UserRead",
    "UserUpdate",
]
