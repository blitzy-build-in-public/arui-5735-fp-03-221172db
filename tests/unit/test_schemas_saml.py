"""Validation behaviour of the SAML registration schemas (``iam.schemas.saml``).

Both registration directions are covered: the relying parties that trust this portal as their
Identity Provider and the upstream identity providers this portal federates with. Entity
identifiers, ACS, SLO, SSO and metadata URLs are compared by exact string match, so the
validators check shape and return the submitted string unchanged.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.saml import (
    SamlIdpProviderCreate,
    SamlIdpProviderList,
    SamlIdpProviderRead,
    SamlIdpProviderUpdate,
    SamlSpClientCreate,
    SamlSpClientList,
    SamlSpClientRead,
    SamlSpClientUpdate,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)
ACS_URL = "https://sp.example.com/saml/acs"
PEM_CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"


def _sp_client(**overrides: object) -> SamlSpClientCreate:
    payload: dict[str, object] = {
        "entity_id": "https://sp.example.com/metadata",
        "display_name": "Relying Party",
        "acs_urls": [ACS_URL],
    }
    payload.update(overrides)
    return SamlSpClientCreate.model_validate(payload)


def _idp_provider(**overrides: object) -> SamlIdpProviderCreate:
    payload: dict[str, object] = {
        "entity_id": "urn:federation:idp",
        "display_name": "Corporate IdP",
        "sso_url": "https://idp.example.com/sso",
    }
    payload.update(overrides)
    return SamlIdpProviderCreate.model_validate(payload)


def test_sp_client_defaults_match_the_plan() -> None:
    client = _sp_client()
    assert client.name_id_format == "persistent"
    assert client.status == "active"
    assert client.slo_url is None
    assert client.metadata_xml is None
    assert client.signing_cert_pem is None
    assert client.attribute_map == {}


@pytest.mark.parametrize(
    "entity_id", ["https://sp.example.com/metadata", "urn:federation:idp", "urn:example:sp"]
)
def test_a_well_formed_entity_id_is_kept_verbatim(entity_id: str) -> None:
    assert _sp_client(entity_id=entity_id).entity_id == entity_id


@pytest.mark.parametrize(
    "entity_id",
    ["", "example.com", "has space", "https://sp.example.com/a\nb", "u" * 1025, "http://[bad"],
)
def test_an_entity_id_without_scheme_whitespace_or_length_is_refused(entity_id: str) -> None:
    with pytest.raises(ValidationError):
        _sp_client(entity_id=entity_id)


def test_acs_urls_must_be_a_non_empty_list_of_http_urls_without_fragments() -> None:
    assert _sp_client(acs_urls=[ACS_URL, "http://localhost:8000/acs"]).acs_urls == [
        ACS_URL,
        "http://localhost:8000/acs",
    ]
    with pytest.raises(ValidationError):
        _sp_client(acs_urls=[])
    for url in (
        "urn:not-a-url",
        "/acs",
        "https://sp.example.com/acs#frag",
        "http://[bad",
        "https://sp.example.com/acs ",
        "https://sp.example.com/" + "a" * 2100,
    ):
        with pytest.raises(ValidationError):
            _sp_client(acs_urls=[url])


def test_slo_url_is_optional_and_validated_when_present() -> None:
    assert _sp_client(slo_url=None).slo_url is None
    assert _sp_client(slo_url="https://sp.example.com/slo").slo_url == (
        "https://sp.example.com/slo"
    )
    with pytest.raises(ValidationError):
        _sp_client(slo_url="ftp://sp.example.com/slo")


def test_signing_certificate_must_carry_pem_markers_within_the_size_bound() -> None:
    assert _sp_client(signing_cert_pem=None).signing_cert_pem is None
    assert _sp_client(signing_cert_pem=PEM_CERT).signing_cert_pem == PEM_CERT
    with pytest.raises(ValidationError):
        _sp_client(signing_cert_pem="MIICertificateWithoutMarkers")
    with pytest.raises(ValidationError):
        _sp_client(signing_cert_pem="-----BEGIN CERTIFICATE-----\n" + "a" * 16400)
    with pytest.raises(ValidationError):
        _sp_client(signing_cert_pem="-----END CERTIFICATE----- only")


def test_sp_client_create_bounds_metadata_enums_and_unknown_fields() -> None:
    assert _sp_client(metadata_xml="<EntityDescriptor/>").metadata_xml == "<EntityDescriptor/>"
    with pytest.raises(ValidationError):
        _sp_client(metadata_xml="m" * 1_048_577)
    with pytest.raises(ValidationError):
        _sp_client(name_id_format="unspecified")
    with pytest.raises(ValidationError):
        _sp_client(status="archived")
    with pytest.raises(ValidationError):
        _sp_client(display_name="")
    with pytest.raises(ValidationError):
        _sp_client(tenant_id="steered")


def test_sp_client_update_keeps_entity_id_immutable_and_allows_clearing() -> None:
    empty = SamlSpClientUpdate()
    assert empty.model_dump(exclude_unset=True) == {}
    assert SamlSpClientUpdate(slo_url=None).slo_url is None
    assert SamlSpClientUpdate(acs_urls=None).acs_urls is None
    assert SamlSpClientUpdate(signing_cert_pem=None).signing_cert_pem is None
    assert SamlSpClientUpdate(acs_urls=[ACS_URL]).acs_urls == [ACS_URL]
    assert SamlSpClientUpdate(signing_cert_pem=PEM_CERT).signing_cert_pem == PEM_CERT
    with pytest.raises(ValidationError):
        SamlSpClientUpdate(entity_id="urn:elsewhere")
    with pytest.raises(ValidationError):
        SamlSpClientUpdate(acs_urls=[])
    with pytest.raises(ValidationError):
        SamlSpClientUpdate(acs_urls=["/acs"])
    with pytest.raises(ValidationError):
        SamlSpClientUpdate(slo_url="/slo")
    with pytest.raises(ValidationError):
        SamlSpClientUpdate(signing_cert_pem="no markers")


def test_sp_client_read_requires_the_row_and_defaults_the_optional_material() -> None:
    payload: dict[str, object] = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "entity_id": "https://sp.example.com/metadata",
        "display_name": "Relying Party",
        "acs_urls": [ACS_URL],
        "name_id_format": "persistent",
        "status": "active",
        "created_at": NOW,
    }
    client = SamlSpClientRead.model_validate(payload)
    assert client.attribute_map == {}
    assert client.metadata_xml is None
    assert client.signing_cert_pem is None
    assert client.slo_url is None
    with pytest.raises(ValidationError):
        SamlSpClientRead.model_validate(
            {key: value for key, value in payload.items() if key != "acs_urls"}
        )


def test_sp_client_list_caps_the_page_size() -> None:
    listing = SamlSpClientList(total=0)
    assert (listing.limit, listing.offset) == (50, 0)
    with pytest.raises(ValidationError):
        SamlSpClientList(total=0, limit=201)
    with pytest.raises(ValidationError):
        SamlSpClientList(total=0, offset=-1)


def test_idp_provider_defaults_and_metadata_source_requirement() -> None:
    provider = _idp_provider()
    assert provider.name_id_format == "persistent"
    assert provider.jit_provisioning is False
    assert provider.default_role_id is None
    assert provider.status == "active"
    with pytest.raises(ValidationError):
        _idp_provider(sso_url=None)
    assert _idp_provider(sso_url=None, metadata_url="https://idp.example.com/md").metadata_url == (
        "https://idp.example.com/md"
    )
    assert _idp_provider(sso_url=None, metadata_xml="<EntityDescriptor/>").metadata_xml == (
        "<EntityDescriptor/>"
    )


def test_idp_provider_validates_each_url_and_the_certificate() -> None:
    provider = _idp_provider(
        metadata_url="https://idp.example.com/md",
        slo_url="https://idp.example.com/slo",
        signing_cert_pem=PEM_CERT,
        display_name="Corporate IdP",
        entity_id="urn:federation:idp",
    )
    assert provider.metadata_url == "https://idp.example.com/md"
    assert provider.slo_url == "https://idp.example.com/slo"
    assert provider.signing_cert_pem == PEM_CERT
    assert _idp_provider(slo_url=None, metadata_xml="<x/>").slo_url is None
    assert _idp_provider(signing_cert_pem=None).signing_cert_pem is None
    with pytest.raises(ValidationError):
        _idp_provider(entity_id="idp.example.com")
    with pytest.raises(ValidationError):
        _idp_provider(metadata_url="/metadata")
    with pytest.raises(ValidationError):
        _idp_provider(sso_url="urn:not-a-url")
    with pytest.raises(ValidationError):
        _idp_provider(slo_url="ftp://idp.example.com/slo")
    with pytest.raises(ValidationError):
        _idp_provider(signing_cert_pem="not-a-certificate")
    with pytest.raises(ValidationError):
        _idp_provider(jit_provisioning=True, default_role_id="not-a-uuid")
    with pytest.raises(ValidationError):
        _idp_provider(tenant_id="steered")


def test_idp_provider_update_allows_clearing_and_validates_when_present() -> None:
    empty = SamlIdpProviderUpdate()
    assert empty.model_dump(exclude_unset=True) == {}
    assert SamlIdpProviderUpdate(metadata_url=None).metadata_url is None
    assert SamlIdpProviderUpdate(sso_url=None).sso_url is None
    assert SamlIdpProviderUpdate(slo_url=None).slo_url is None
    assert SamlIdpProviderUpdate(signing_cert_pem=None).signing_cert_pem is None
    assert SamlIdpProviderUpdate(metadata_url="https://idp.example.com/md").metadata_url == (
        "https://idp.example.com/md"
    )
    assert SamlIdpProviderUpdate(sso_url="https://idp.example.com/sso").sso_url == (
        "https://idp.example.com/sso"
    )
    assert SamlIdpProviderUpdate(slo_url="https://idp.example.com/slo").slo_url == (
        "https://idp.example.com/slo"
    )
    assert SamlIdpProviderUpdate(signing_cert_pem=PEM_CERT).signing_cert_pem == PEM_CERT
    with pytest.raises(ValidationError):
        SamlIdpProviderUpdate(entity_id="urn:elsewhere")
    with pytest.raises(ValidationError):
        SamlIdpProviderUpdate(metadata_url="/md")
    with pytest.raises(ValidationError):
        SamlIdpProviderUpdate(sso_url="/sso")
    with pytest.raises(ValidationError):
        SamlIdpProviderUpdate(slo_url="/slo")
    with pytest.raises(ValidationError):
        SamlIdpProviderUpdate(signing_cert_pem="no markers")


def test_idp_provider_read_and_list_describe_the_registration() -> None:
    payload: dict[str, object] = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "entity_id": "urn:federation:idp",
        "display_name": "Corporate IdP",
        "name_id_format": "emailAddress",
        "jit_provisioning": True,
        "status": "active",
        "created_at": NOW,
    }
    provider = SamlIdpProviderRead.model_validate(payload)
    assert provider.metadata_url is None
    assert provider.default_role_id is None
    assert provider.signing_cert_pem is None
    with pytest.raises(ValidationError):
        SamlIdpProviderRead.model_validate(
            {key: value for key, value in payload.items() if key != "jit_provisioning"}
        )
    listing = SamlIdpProviderList(total=0)
    assert (listing.limit, listing.offset) == (50, 0)
    with pytest.raises(ValidationError):
        SamlIdpProviderList(total=0, limit=201)
