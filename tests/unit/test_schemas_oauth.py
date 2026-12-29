"""Validation behaviour of the OAuth client-registry schemas (``iam.schemas.oauth``).

The redirect-URI rules and the public-client rules are the security-relevant ones: redirect URIs
are compared by exact string match, so an invalid string is refused rather than repaired, and a
public client must authenticate with ``none``, must require PKCE and may not use the
client-credentials grant.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from iam.schemas.oauth import (
    OAuthClientCreate,
    OAuthClientCreateResponse,
    OAuthClientList,
    OAuthClientRead,
    OAuthClientSecretResponse,
    OAuthClientUpdate,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)
VALID_URI = "https://app.example.com/callback"


def _confidential_client(**overrides: object) -> OAuthClientCreate:
    payload: dict[str, object] = {
        "client_name": "Billing",
        "grant_types": ["authorization_code"],
        "redirect_uris": [VALID_URI],
    }
    payload.update(overrides)
    return OAuthClientCreate.model_validate(payload)


def _public_client(**overrides: object) -> OAuthClientCreate:
    payload: dict[str, object] = {
        "client_name": "SPA",
        "grant_types": ["authorization_code"],
        "redirect_uris": [VALID_URI],
        "is_public": True,
        "token_endpoint_auth_method": "none",
    }
    payload.update(overrides)
    return OAuthClientCreate.model_validate(payload)


def test_confidential_client_defaults_match_the_plan() -> None:
    client = _confidential_client()
    assert client.token_endpoint_auth_method == "client_secret_basic"
    assert client.require_pkce is True
    assert client.is_public is False
    assert client.post_logout_redirect_uris == []
    assert client.allowed_scopes == []
    assert client.access_token_ttl_seconds is None
    assert client.refresh_token_ttl_seconds is None
    assert client.status == "active"


def test_redirect_uris_are_kept_verbatim_and_not_normalised() -> None:
    client = _confidential_client(redirect_uris=[VALID_URI, "http://localhost:8080/cb"])
    assert client.redirect_uris == [VALID_URI, "http://localhost:8080/cb"]


@pytest.mark.parametrize(
    "uri",
    [
        "/callback",
        "app.example.com/callback",
        "ftp://app.example.com/callback",
        "javascript:alert(1)",
        "https://app.example.com/callback#fragment",
        "https://app.example.com/cb ",
        " https://app.example.com/cb",
        "https://app example.com/cb",
        "https://",
        "https://app.example.com/" + "a" * 2100,
    ],
)
def test_a_redirect_uri_outside_the_rule_is_refused(uri: str) -> None:
    with pytest.raises(ValidationError):
        _confidential_client(redirect_uris=[uri])


def test_a_control_character_in_a_redirect_uri_is_refused() -> None:
    with pytest.raises(ValidationError):
        _confidential_client(redirect_uris=["https://app.example.com/cb\n"])


def test_post_logout_redirect_uris_obey_the_same_rule() -> None:
    client = _confidential_client(post_logout_redirect_uris=["https://app.example.com/bye"])
    assert client.post_logout_redirect_uris == ["https://app.example.com/bye"]
    with pytest.raises(ValidationError):
        _confidential_client(post_logout_redirect_uris=["/bye"])


def test_a_public_client_must_authenticate_with_none_and_require_pkce() -> None:
    assert _public_client().is_public is True
    with pytest.raises(ValidationError):
        _public_client(token_endpoint_auth_method="client_secret_basic")
    with pytest.raises(ValidationError):
        _public_client(require_pkce=False)


def test_a_confidential_client_may_not_authenticate_with_none() -> None:
    with pytest.raises(ValidationError):
        _confidential_client(token_endpoint_auth_method="none")
    assert _confidential_client(token_endpoint_auth_method="client_secret_post").is_public is False


def test_a_public_client_may_not_use_the_client_credentials_grant() -> None:
    with pytest.raises(ValidationError):
        _public_client(grant_types=["client_credentials"], redirect_uris=[])


def test_the_authorization_code_grant_requires_a_redirect_uri() -> None:
    with pytest.raises(ValidationError):
        _confidential_client(redirect_uris=[])
    machine = _confidential_client(grant_types=["client_credentials"], redirect_uris=[])
    assert machine.redirect_uris == []


def test_grant_types_scopes_and_lifetimes_are_checked() -> None:
    with pytest.raises(ValidationError):
        _confidential_client(grant_types=[])
    with pytest.raises(ValidationError):
        _confidential_client(grant_types=["password"])
    with pytest.raises(ValidationError):
        _confidential_client(allowed_scopes=["admin"])
    scoped = _confidential_client(
        allowed_scopes=["openid", "profile", "email", "offline_access"],
        access_token_ttl_seconds=300,
        refresh_token_ttl_seconds=86400,
        grant_types=["authorization_code", "refresh_token"],
    )
    assert scoped.access_token_ttl_seconds == 300
    assert scoped.refresh_token_ttl_seconds == 86400
    with pytest.raises(ValidationError):
        _confidential_client(access_token_ttl_seconds=0)
    with pytest.raises(ValidationError):
        _confidential_client(refresh_token_ttl_seconds=0)


def test_client_create_bounds_the_name_and_refuses_unknown_fields() -> None:
    assert _confidential_client(client_name="n" * 255).client_name == "n" * 255
    with pytest.raises(ValidationError):
        _confidential_client(client_name="")
    with pytest.raises(ValidationError):
        _confidential_client(client_id="steered")
    with pytest.raises(ValidationError):
        _confidential_client(status="archived")


def test_client_update_treats_absent_fields_as_unchanged_and_validates_uris() -> None:
    empty = OAuthClientUpdate()
    assert empty.model_dump(exclude_unset=True) == {}
    assert empty.redirect_uris is None
    assert empty.post_logout_redirect_uris is None
    update = OAuthClientUpdate(redirect_uris=[VALID_URI], access_token_ttl_seconds=None)
    assert update.redirect_uris == [VALID_URI]
    assert update.model_fields_set == {"redirect_uris", "access_token_ttl_seconds"}
    cleared = OAuthClientUpdate(redirect_uris=None, post_logout_redirect_uris=None)
    assert cleared.redirect_uris is None
    assert cleared.post_logout_redirect_uris is None
    with pytest.raises(ValidationError):
        OAuthClientUpdate(redirect_uris=["/relative"])
    with pytest.raises(ValidationError):
        OAuthClientUpdate(post_logout_redirect_uris=["ftp://app.example.com/bye"])
    with pytest.raises(ValidationError):
        OAuthClientUpdate(is_public=True)
    with pytest.raises(ValidationError):
        OAuthClientUpdate(access_token_ttl_seconds=0)


def test_client_read_requires_every_published_column() -> None:
    payload: dict[str, object] = {
        "id": uuid4(),
        "tenant_id": uuid4(),
        "client_id": "client-123",
        "client_name": "Billing",
        "is_public": False,
        "grant_types": ["authorization_code"],
        "redirect_uris": [VALID_URI],
        "post_logout_redirect_uris": [],
        "allowed_scopes": ["openid"],
        "token_endpoint_auth_method": "client_secret_basic",
        "require_pkce": True,
        "status": "active",
        "created_at": NOW,
        "updated_at": NOW,
    }
    client = OAuthClientRead.model_validate(payload)
    assert client.access_token_ttl_seconds is None
    assert client.refresh_token_ttl_seconds is None
    assert "client_secret_hash" not in OAuthClientRead.model_fields
    with pytest.raises(ValidationError):
        OAuthClientRead.model_validate(
            {key: value for key, value in payload.items() if key != "client_id"}
        )


def test_client_list_caps_the_page_size() -> None:
    listing = OAuthClientList(total=0)
    assert (listing.limit, listing.offset) == (50, 0)
    with pytest.raises(ValidationError):
        OAuthClientList(total=0, limit=201)


def test_create_and_secret_responses_show_the_secret_once() -> None:
    client = OAuthClientRead.model_validate(
        {
            "id": uuid4(),
            "tenant_id": uuid4(),
            "client_id": "client-123",
            "client_name": "SPA",
            "is_public": True,
            "grant_types": ["authorization_code"],
            "redirect_uris": [VALID_URI],
            "post_logout_redirect_uris": [],
            "allowed_scopes": [],
            "token_endpoint_auth_method": "none",
            "require_pkce": True,
            "status": "active",
            "created_at": NOW,
            "updated_at": NOW,
        }
    )
    assert OAuthClientCreateResponse(client=client).client_secret is None
    created = OAuthClientCreateResponse(client=client, client_secret="s3cret")
    assert created.client_secret == "s3cret"
    rotated = OAuthClientSecretResponse(client_id="client-123", client_secret="n3w")
    assert rotated.client_secret == "n3w"
    with pytest.raises(ValidationError):
        OAuthClientSecretResponse(client_id="client-123")
