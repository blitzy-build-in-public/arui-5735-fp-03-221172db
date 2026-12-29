"""SAML registration payloads for both federation directions.

One module holds the trust configuration of the two SAML roles the product fills: relying
parties that trust this portal as their Identity Provider (``saml_sp_clients``) and upstream
identity providers this portal federates with as a Service Provider (``saml_idp_providers``).

Every entity identifier, ACS, SLO, SSO and metadata URL below is compared by exact string
match against the SAML messages that arrive on the ``/saml/...`` endpoints, so the validators
check shape and return the submitted string unchanged. ``metadata_xml`` is carried as an opaque
string: parsing it with pysaml2 and extracting a signing certificate belongs to the trust
registry, not to a schema.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, TypeAlias
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = [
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
]

# Mirrors the database CHECK on saml_sp_clients.name_id_format and
# saml_idp_providers.name_id_format: the spelling and casing are the protocol's own.
# Annotated TypeAlias rather than the `type` statement: this module's payload contract names
# the `TypeAlias` form, so the lint preference for `type` is suppressed here.
NameIdFormat: TypeAlias = Literal["persistent", "emailAddress", "transient"]  # noqa: UP040
SamlRegistrationStatus: TypeAlias = Literal["active", "disabled"]  # noqa: UP040

_ENTITY_ID_MAX_LENGTH = 1024
_URL_MAX_LENGTH = 2048
_CERTIFICATE_PEM_MAX_LENGTH = 16384
_METADATA_XML_MAX_LENGTH = 1_048_576
_CERTIFICATE_BEGIN = "-----BEGIN CERTIFICATE-----"
_CERTIFICATE_END = "-----END CERTIFICATE-----"

_ENTITY_ID_MESSAGE = "entity_id must be an absolute URI without whitespace"
_URL_MESSAGE = "URLs must be absolute http or https URIs without a fragment"
_CERTIFICATE_MESSAGE = "signing_cert_pem must be a PEM-encoded X.509 certificate"
_METADATA_SOURCE_MESSAGE = "supply metadata_url, metadata_xml or sso_url"


def _has_whitespace_or_control(value: str) -> bool:
    """Report whether a string carries whitespace or a control character."""
    return any(char.isspace() or ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F for char in value)


def _scheme_of(value: str) -> str:
    """Return a URI's scheme, or an empty string when the URI cannot be split."""
    try:
        return urlsplit(value).scheme
    except ValueError:
        return ""


def _check_entity_id(value: str) -> str:
    """Validate an entity identifier, returning the submitted string unchanged.

    An entity identifier is a URI, not necessarily a URL: a URN such as ``urn:federation:idp``
    is as valid as an ``https`` identifier, so only a non-empty scheme is required.
    """
    if (
        _has_whitespace_or_control(value)
        or not 1 <= len(value) <= _ENTITY_ID_MAX_LENGTH
        or not _scheme_of(value)
    ):
        raise ValueError(_ENTITY_ID_MESSAGE)
    return value


def _check_http_url(value: str) -> str:
    """Validate an absolute http or https URL with no fragment; returns it unchanged."""
    if _has_whitespace_or_control(value) or len(value) > _URL_MAX_LENGTH:
        raise ValueError(_URL_MESSAGE)
    try:
        parts = urlsplit(value)
    except ValueError:
        raise ValueError(_URL_MESSAGE) from None
    if parts.scheme not in {"http", "https"} or not parts.netloc or parts.fragment:
        raise ValueError(_URL_MESSAGE)
    return value


def _check_certificate_pem(value: str) -> str:
    """Validate PEM certificate markers and size; returns the submitted string unchanged."""
    if (
        len(value) > _CERTIFICATE_PEM_MAX_LENGTH
        or _CERTIFICATE_BEGIN not in value
        or _CERTIFICATE_END not in value
    ):
        raise ValueError(_CERTIFICATE_MESSAGE)
    return value


class SamlSpClientCreate(BaseModel):
    """Request body of ``POST /api/v1/saml/sp-clients`` and the ``/admin/sso/sp-clients`` form.

    Registers a relying-party application that trusts this portal as its SAML Identity Provider.
    Trust is anchored on ``entity_id`` and ``acs_urls``, so neither ``signing_cert_pem`` nor
    ``metadata_xml`` is required: a relying party may register without them, and a signature the
    IdP cannot verify against a registered certificate is refused on intake. ``entity_id`` is
    globally unique because a SAML message must resolve to its owner without tenant context.
    """

    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(description="SAML entity identifier, compared by exact match.")
    display_name: str = Field(min_length=1, max_length=255)
    acs_urls: list[str] = Field(
        min_length=1,
        description="Assertion consumer service URLs; each compared by exact match.",
    )
    slo_url: str | None = None
    metadata_xml: str | None = Field(
        default=None,
        max_length=_METADATA_XML_MAX_LENGTH,
        description="Metadata XML as supplied; 1 MiB is an input sanity bound, not a SAML rule.",
    )
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat = "persistent"
    attribute_map: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "SAML attribute name released to this relying party mapped to the user field whose "
            "value it carries."
        ),
    )
    status: SamlRegistrationStatus = "active"

    @field_validator("entity_id")
    @classmethod
    def _validate_entity_id(cls, value: str) -> str:
        return _check_entity_id(value)

    @field_validator("acs_urls")
    @classmethod
    def _validate_acs_urls(cls, value: list[str]) -> list[str]:
        for url in value:
            _check_http_url(url)
        return value

    @field_validator("slo_url")
    @classmethod
    def _validate_slo_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("signing_cert_pem")
    @classmethod
    def _validate_signing_cert_pem(cls, value: str | None) -> str | None:
        return None if value is None else _check_certificate_pem(value)


class SamlSpClientUpdate(BaseModel):
    """Request body for editing a relying-party registration.

    Serves the update of a ``/api/v1/saml/sp-clients`` registration that the console posts
    through the same service; every field is optional. ``entity_id`` is absent from this model
    on purpose: it is the trust anchor matched against an inbound ``Issuer`` and is globally
    unique, so changing it would silently break federation rather than reconfigure it, and an
    attempt to submit it is refused as an unexpected field.

    The service tells an absent key from an explicit ``null`` through ``model_fields_set``, so
    ``{"slo_url": null}`` clears the URL while omitting ``slo_url`` leaves it unchanged.
    """

    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    acs_urls: list[str] | None = Field(
        default=None,
        min_length=1,
        description="Assertion consumer service URLs; an empty list is refused.",
    )
    slo_url: str | None = None
    metadata_xml: str | None = Field(
        default=None,
        max_length=_METADATA_XML_MAX_LENGTH,
        description="Metadata XML as supplied; 1 MiB is an input sanity bound, not a SAML rule.",
    )
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat | None = None
    attribute_map: dict[str, str] | None = None
    status: SamlRegistrationStatus | None = None

    @field_validator("acs_urls")
    @classmethod
    def _validate_acs_urls(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        for url in value:
            _check_http_url(url)
        return value

    @field_validator("slo_url")
    @classmethod
    def _validate_slo_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("signing_cert_pem")
    @classmethod
    def _validate_signing_cert_pem(cls, value: str | None) -> str | None:
        return None if value is None else _check_certificate_pem(value)


class SamlSpClientRead(BaseModel):
    """Relying-party view returned by ``GET`` and ``POST /api/v1/saml/sp-clients``.

    Also rendered by ``/admin/sso/sp-clients``. ``metadata_xml`` and ``signing_cert_pem`` are
    public material the console shows; the private key stays in ``signing_keys`` and the
    persistent name identifiers stay internal to the IdP, so neither appears here.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    entity_id: str
    display_name: str
    acs_urls: list[str]
    slo_url: str | None = None
    metadata_xml: str | None = None
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat
    attribute_map: dict[str, str] = Field(default_factory=dict)
    status: SamlRegistrationStatus
    created_at: datetime


class SamlSpClientList(BaseModel):
    """Paginated response body of ``GET /api/v1/saml/sp-clients``.

    A ``limit`` above the maximum of 200 is rejected rather than clamped.
    """

    items: list[SamlSpClientRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)


class SamlIdpProviderCreate(BaseModel):
    """Request body of ``POST /api/v1/saml/idp-providers`` and the console registration form.

    Serves ``POST /api/v1/saml/idp-providers`` and the ``/admin/sso/idp-providers`` form:
    registers an upstream identity provider this portal federates with as a Service Provider.
    A registration must carry at least one of ``metadata_url``, ``metadata_xml`` or ``sso_url``:
    without one of them the SP can neither build an ``AuthnRequest`` nor verify a response. When
    ``metadata_url`` is supplied the XML is fetched once at save time with a 10-second timeout
    and stored as ``metadata_xml``; there is no scheduled refresh, because the architecture has
    no background worker. ``default_role_id`` is not required alongside ``jit_provisioning``,
    which leaves a JIT-provisioned user unprivileged until an administrator assigns a role.
    """

    model_config = ConfigDict(extra="forbid")

    entity_id: str = Field(description="SAML entity identifier, compared by exact match.")
    display_name: str = Field(min_length=1, max_length=255)
    metadata_url: str | None = None
    metadata_xml: str | None = Field(
        default=None,
        max_length=_METADATA_XML_MAX_LENGTH,
        description="Metadata XML as supplied; 1 MiB is an input sanity bound, not a SAML rule.",
    )
    sso_url: str | None = None
    slo_url: str | None = None
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat = "persistent"
    jit_provisioning: bool = False
    default_role_id: UUID | None = None
    status: SamlRegistrationStatus = "active"

    @field_validator("entity_id")
    @classmethod
    def _validate_entity_id(cls, value: str) -> str:
        return _check_entity_id(value)

    @field_validator("metadata_url")
    @classmethod
    def _validate_metadata_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("sso_url")
    @classmethod
    def _validate_sso_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("slo_url")
    @classmethod
    def _validate_slo_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("signing_cert_pem")
    @classmethod
    def _validate_signing_cert_pem(cls, value: str | None) -> str | None:
        return None if value is None else _check_certificate_pem(value)

    @model_validator(mode="after")
    def _require_metadata_source(self) -> SamlIdpProviderCreate:
        if self.metadata_url is None and self.metadata_xml is None and self.sso_url is None:
            raise ValueError(_METADATA_SOURCE_MESSAGE)
        return self


class SamlIdpProviderUpdate(BaseModel):
    """Request body of ``PATCH /api/v1/saml/idp-providers/{id}`` and the console edit form.

    Every field is optional, and ``entity_id`` is absent for the same reason as on a relying
    party: it is the trust anchor an inbound assertion is matched against and is globally
    unique, so it is immutable. The service resolves an absent key against an explicit ``null``
    through ``model_fields_set``, so ``{"default_role_id": null}`` clears the default role while
    omitting it leaves the assignment unchanged. Re-saving a registration that carries a
    ``metadata_url`` re-fetches the metadata and replaces the stored ``metadata_xml``, which is
    the only refresh path the product has.
    """

    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    metadata_url: str | None = None
    metadata_xml: str | None = Field(
        default=None,
        max_length=_METADATA_XML_MAX_LENGTH,
        description="Metadata XML as supplied; 1 MiB is an input sanity bound, not a SAML rule.",
    )
    sso_url: str | None = None
    slo_url: str | None = None
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat | None = None
    jit_provisioning: bool | None = None
    default_role_id: UUID | None = None
    status: SamlRegistrationStatus | None = None

    @field_validator("metadata_url")
    @classmethod
    def _validate_metadata_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("sso_url")
    @classmethod
    def _validate_sso_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("slo_url")
    @classmethod
    def _validate_slo_url(cls, value: str | None) -> str | None:
        return None if value is None else _check_http_url(value)

    @field_validator("signing_cert_pem")
    @classmethod
    def _validate_signing_cert_pem(cls, value: str | None) -> str | None:
        return None if value is None else _check_certificate_pem(value)


class SamlIdpProviderRead(BaseModel):
    """Upstream-IdP view returned by the ``/api/v1/saml/idp-providers`` collection and item routes.

    Returned by ``GET``, ``POST`` and ``PATCH /api/v1/saml/idp-providers/{id}`` and rendered by
    ``/admin/sso/idp-providers``. The stored ``metadata_xml`` and the upstream signing
    certificate are public material the console shows; no private key of this portal or of the
    upstream provider appears here.
    """

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    entity_id: str
    display_name: str
    metadata_url: str | None = None
    metadata_xml: str | None = None
    sso_url: str | None = None
    slo_url: str | None = None
    signing_cert_pem: str | None = None
    name_id_format: NameIdFormat
    jit_provisioning: bool
    default_role_id: UUID | None = None
    status: SamlRegistrationStatus
    created_at: datetime


class SamlIdpProviderList(BaseModel):
    """Paginated response body of ``GET /api/v1/saml/idp-providers``.

    A ``limit`` above the maximum of 200 is rejected rather than clamped.
    """

    items: list[SamlIdpProviderRead] = Field(default_factory=list)
    total: int = Field(ge=0)
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)
