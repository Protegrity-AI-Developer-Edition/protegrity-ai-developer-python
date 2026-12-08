"""Shared fakes for the SSO tests: discovery document, JWTs and an HTTP router."""

import base64
import json

PORTAL = "https://account-test.developer-edition.protegrity.com"
API_HOST = "api-test.developer-edition.protegrity.com"
API = f"https://{API_HOST}"
DOMAIN = "https://pde-sso-dev-test.auth.us-east-1.amazoncognito.com"
ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_SnoYvQiBv"
CLIENT_ID = "7s8qplks9abamg542bbj1s0q7c"
API_KEY = "0zumABCDEFGHIJKLMNOPQRSTUV"


def discovery(**overrides):
    doc = {
        "schema_version": 1,
        "cognito_domain": DOMAIN,
        "client_id": CLIENT_ID,
        "issuer": ISSUER,
        "api_base_url": API,
        "terms_version": "1",
        "terms_url": f"{PORTAL}/terms/1",
        "loopback_ports": [8910, 8911, 8912, 8913, 8914],
    }
    doc.update(overrides)
    return doc


def make_jwt(**claims):
    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


def id_token(**overrides):
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "token_use": "id",
        "email": "dev@example.com",
        "identities": [{"providerName": "Google", "userId": "1"}],
        "exp": 4102444800,
    }
    claims.update(overrides)
    return make_jwt(**claims)


def stored_credentials(**overrides):
    creds = {
        "cognito_domain": DOMAIN,
        "client_id": CLIENT_ID,
        "protect_host": API,
        "provider": "google",
        "refresh_token": "refresh-secret",
        "api_key": API_KEY,
        "obtained_at": "2026-11-03T10:00:00Z",
        "refresh_expires_at": "2099-12-03T10:00:00Z",
    }
    creds.update(overrides)
    return creds


class FakeResponse:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code = status
        self._body = body
        self.headers = headers or {}
        self.text = json.dumps(body) if body is not None else ""

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


class FakeHttp:
    """Routes requests.get/post by (method, url). A route is a response, a list (consumed in order) or a callable."""

    def __init__(self):
        self.routes = {}
        self.calls = []

    def add(self, method, url, response):
        self.routes[(method, url)] = response

    def _handle(self, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        route = self.routes.get((method, url))
        if route is None:
            raise AssertionError(f"unexpected {method} {url}")
        if isinstance(route, list):
            route = route.pop(0) if len(route) > 1 else route[0]
        if callable(route):
            route = route(kwargs)
        return route

    def get(self, url, **kwargs):
        return self._handle("GET", url, kwargs)

    def post(self, url, **kwargs):
        return self._handle("POST", url, kwargs)

    def urls(self, method=None):
        return [u for m, u, _ in self.calls if method in (None, m)]


def happy_routes(http, token=None):
    http.add("GET", f"{PORTAL}/cli/config.json", FakeResponse(200, discovery()))
    http.add(
        "POST",
        f"{DOMAIN}/oauth2/token",
        FakeResponse(
            200,
            {
                "id_token": token or id_token(),
                "refresh_token": "refresh-secret",
                "expires_in": 3600,
            },
        ),
    )
    http.add(
        "POST",
        f"{API}/v1/account/provision",
        FakeResponse(200, {"account_status": "ACTIVE", "api_key": API_KEY}),
    )
