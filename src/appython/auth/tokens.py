"""Cognito token endpoint helpers shared by ``pty auth login`` and ``SSOAuthProvider``."""

import base64
import json

import requests

from appython.service import transport


class TokenEndpointError(Exception):
    """The token endpoint refused the request or could not be reached."""

    def __init__(self, message, error=None, status=None):
        super().__init__(message)
        self.error = error
        self.status = status


def token_request(cognito_domain, form, timeout=30):
    """POST a form to ``<cognito_domain>/oauth2/token`` and return the JSON body.

    Raises:
        TokenEndpointError: On a network error or a non-200 response. ``error``
            holds the OAuth error code (for example ``invalid_grant``) when known.
    """
    url = f"{cognito_domain.rstrip('/')}/oauth2/token"
    try:
        response = transport.post(
            url,
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.RequestException as e:
        raise TokenEndpointError(f"Could not reach the sign-in service: {e}") from None
    try:
        body = response.json()
    except ValueError:
        body = {}
    if response.status_code != 200 or not isinstance(body, dict):
        error = body.get("error") if isinstance(body, dict) else None
        raise TokenEndpointError(
            f"The sign-in service returned {response.status_code}"
            + (f" ({error})" if error else ""),
            error=error,
            status=response.status_code,
        )
    return body


def jwt_claims(token):
    """Decode a JWT payload without verifying it.

    Used only to read display and timing fields (email, provider, exp) from a
    token the SDK just received over TLS; the API verifies every token itself.
    """
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (AttributeError, IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


_PROVIDERS = {"google": "google", "github": "github"}


def provider_from_claims(claims):
    """Return ``google`` / ``github`` from a Cognito ID token's ``identities`` claim."""
    identities = claims.get("identities")
    if isinstance(identities, str):
        try:
            identities = json.loads(identities)
        except ValueError:
            identities = None
    if isinstance(identities, list) and identities and isinstance(identities[0], dict):
        name = str(identities[0].get("providerName", "")).lower()
        return _PROVIDERS.get(name, name or "unknown")
    return "unknown"
