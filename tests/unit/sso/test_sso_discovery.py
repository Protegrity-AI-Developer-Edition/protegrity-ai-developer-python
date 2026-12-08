import pytest

from appython.auth.login import (
    LoginError,
    fetch_discovery,
    resolve_portal_url,
    validate_discovery,
)
from sso_fakes import API, API_HOST, DOMAIN, PORTAL, FakeResponse, discovery

PROD_API = "https://api.developer-edition.protegrity.com"


def test_valid_dev_test_document(dev_test_host):
    disc = validate_discovery(discovery(), PORTAL)
    assert disc["api_base_url"] == API
    assert disc["cognito_domain"] == DOMAIN
    assert disc["loopback_ports"] == [8910, 8911, 8912, 8913, 8914]


def test_production_document_with_custom_domain():
    doc = discovery(
        api_base_url=PROD_API,
        cognito_domain="https://auth.developer-edition.protegrity.com",
    )
    assert validate_discovery(doc, PORTAL)["api_base_url"] == PROD_API


def test_production_rejects_cognito_prefix_domain():
    with pytest.raises(LoginError, match="cognito_domain"):
        validate_discovery(discovery(api_base_url=PROD_API), PORTAL)


def test_non_allowlisted_api_host_names_the_fix():
    with pytest.raises(LoginError, match=f"DEV_EDITION_HOST={API_HOST}"):
        validate_discovery(discovery(), PORTAL)


@pytest.mark.parametrize(
    "field, value",
    [
        ("schema_version", 2),
        ("api_base_url", "http://" + API_HOST),
        ("api_base_url", API + "/v1"),
        ("cognito_domain", "https://login.evil.example.com"),
        ("cognito_domain", "http://pde-sso-dev-test.auth.us-east-1.amazoncognito.com"),
        ("issuer", "https://evil.example.com/us-east-1_abc"),
        ("issuer", "https://cognito-idp.us-east-1.amazonaws.com/eu-west-1_abc"),
        ("client_id", "../x"),
        ("terms_version", ""),
        ("loopback_ports", [80]),
        ("loopback_ports", []),
        ("loopback_ports", [True]),
    ],
)
def test_bad_fields_are_rejected(dev_test_host, field, value):
    with pytest.raises(LoginError):
        validate_discovery(discovery(**{field: value}), PORTAL)


def test_fetch_requires_200_json(dev_test_host, http):
    http.add("GET", f"{PORTAL}/cli/config.json", FakeResponse(404, {}))
    with pytest.raises(LoginError, match="404"):
        fetch_discovery(PORTAL)
    assert http.calls[0][2]["allow_redirects"] is False


@pytest.mark.parametrize(
    "value",
    [
        "http://portal.example.com",
        "https://portal.example.com/path",
        "https://u:p@portal.example.com",
        "portal",
    ],
)
def test_portal_url_must_be_https_origin(value):
    with pytest.raises(LoginError):
        resolve_portal_url(value)


def test_portal_url_precedence(monkeypatch):
    assert resolve_portal_url() == "https://account.developer-edition.protegrity.com"
    monkeypatch.setenv("PTY_DE_PORTAL_URL", "https://Portal.Example.com/")
    assert resolve_portal_url() == "https://portal.example.com"
    assert (
        resolve_portal_url("https://other.example.com") == "https://other.example.com"
    )
