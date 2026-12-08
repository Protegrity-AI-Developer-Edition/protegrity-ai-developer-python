"""
Pluggable authentication providers for the Protegrity SDK.

Each provider implements authenticate_request() to sign/authenticate outgoing
HTTP requests according to a specific auth mechanism.
"""

import os
import random
import sys
import threading
import time

from appython.service import transport

from appython.utils.exceptions import InitializationError


class AuthProvider:
    """Base class for authentication providers."""

    def authenticate_request(self, method, url, headers, body):
        """Sign/authenticate an outgoing request.

        Args:
            method: HTTP method (e.g., "POST").
            url: Full request URL.
            headers: Existing headers dict (will be mutated).
            body: Request body (dict).

        Returns:
            dict: Updated headers with auth credentials added.
        """
        raise NotImplementedError

    def initialize(self):
        """Perform any upfront auth (login, token fetch, etc.)."""
        pass

    def get_request_kwargs(self):
        """Return extra kwargs to pass to requests.post() (e.g., cert for mTLS).

        Returns:
            dict: Extra keyword arguments for requests.
        """
        return {}

    def retry_delay(self, response):
        """Return seconds to wait before resending a request that got ``response``.

        Returns:
            float or None: None means do not resend.
        """
        del response
        return None


class CognitoAuthProvider(AuthProvider):
    """Authenticates via Cognito login (Developer Edition behavior).

    Performs a login call to get a JWT token, then attaches
    the JWT and API key to every request.
    """

    def __init__(self, config):
        self._email = config.get("de_email")
        self._password = config.get("de_password")
        self._api_key = config.get("de_api_key")
        self._protect_host = config.get("protect_host")
        self._jwt_token = None

    def initialize(self):
        if not self._email or not self._password:
            raise InitializationError(
                err_msg="Authentication failed: Both DEV_EDITION_EMAIL and DEV_EDITION_PASSWORD must be provided."
            )
        if not self._api_key:
            raise InitializationError(
                err_msg="Authentication failed: DEV_EDITION_API_KEY must be provided."
            )

        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
        }
        login_url = f"{self._protect_host}/auth/login"
        payload = {"email": self._email, "password": self._password}
        # Cap the login call so a stalled DE auth endpoint does not hang init.
        response = transport.post(login_url, json=payload, headers=headers, timeout=30)
        if response.status_code != 200:
            raise InitializationError(
                err_msg=f"{response.json().get('error', 'Could not authenticate user.')}"
            )
        self._jwt_token = response.json().get("jwt_token", None)

    def authenticate_request(self, method, url, headers, body):
        headers["x-api-key"] = self._api_key
        headers["Authorization"] = self._jwt_token
        return headers


class SSOAuthProvider(AuthProvider):
    """Developer Edition with credentials from ``pty auth login``.

    Exchanges the stored refresh token for an ID token, keeps it in memory and
    refreshes it shortly before it expires. Never writes the credentials file.
    Sends the same headers as CognitoAuthProvider.
    """

    _EXPIRED_MESSAGE = "Your sign-in expired. Run `pty auth login`."
    _REFRESH_MARGIN_SECONDS = 300
    _REFRESH_JITTER_SECONDS = 120
    # A new API key is rejected with 403 {"message": "Forbidden"} for up to ~90 s after it is
    # created, so requests made just after `pty auth login` are resent until it works.
    _KEY_ACTIVATION_SECONDS = 120
    _KEY_ACTIVATION_RETRY_SECONDS = 5
    _KEY_ACTIVATION_NOTICE = (
        "Your new API key is being activated. This can take up to 2 minutes; retrying…"
    )
    # After a failed refresh, the same error is raised for this long without contacting the
    # sign-in service, so callers that retry in a loop cannot trip its per-IP rate limit.
    _RETRY_AFTER_FAILURE_SECONDS = 30
    # (refresh token, error message, monotonic time when a new attempt is allowed)
    _last_failure = None

    def __init__(self, config):
        self._creds = config.get("sso_credentials") or {}
        self._protect_host = config.get("protect_host")
        try:
            self._timeout = int(config.get("request_timeout") or 30)
        except (TypeError, ValueError):
            self._timeout = 30
        self._api_key = self._creds.get("api_key")
        self._jwt_token = None
        self._refresh_at = 0.0
        self._lock = threading.Lock()
        self._clock = time.time
        self._activation_notice_shown = False
        self._activation_deadline = self._key_activation_deadline()

    def _key_activation_deadline(self):
        from datetime import datetime

        obtained = self._creds.get("obtained_at")
        if not isinstance(obtained, str):
            return None
        try:
            signed_in = datetime.fromisoformat(obtained.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
        # Never wait longer than the window from now, even if obtained_at is in the future.
        return min(signed_in, self._clock()) + self._KEY_ACTIVATION_SECONDS

    def retry_delay(self, response):
        if self._activation_deadline is None or response.status_code != 403:
            return None
        try:
            body = response.json()
        except ValueError:
            return None
        if not isinstance(body, dict) or body.get("message") != "Forbidden":
            return None
        remaining = self._activation_deadline - self._clock()
        if remaining <= 0:
            return None
        with self._lock:
            show = not self._activation_notice_shown
            self._activation_notice_shown = True
        if show:
            print(self._KEY_ACTIVATION_NOTICE, file=sys.stderr)
        return min(self._KEY_ACTIVATION_RETRY_SECONDS, remaining)

    def initialize(self):
        from appython.service.config import de_base_url

        if not self._creds:
            raise InitializationError(err_msg="No SSO sign-in found. Run `pty auth login`.")
        stored = de_base_url(self._creds.get("protect_host"))
        if not stored:
            raise InitializationError(
                err_msg=f"The signed-in host {self._creds.get('protect_host')} is not an allowed "
                "Developer Edition host. For a test environment, set DEV_EDITION_HOST to that host."
            )
        if de_base_url(self._protect_host) != stored:
            raise InitializationError(
                err_msg=f"Your SSO sign-in is for {stored}, but the SDK is configured for "
                f"{self._protect_host}. Unset PTY_CP_HOST, or run `pty auth login` for that environment."
            )
        with self._lock:
            self._refresh()

    def _failed(self, message):
        SSOAuthProvider._last_failure = (
            self._creds.get("refresh_token"),
            message,
            time.monotonic() + self._RETRY_AFTER_FAILURE_SECONDS,
        )
        return InitializationError(err_msg=message)

    def _refresh(self):
        from appython.auth.tokens import TokenEndpointError, jwt_claims, token_request

        failure = SSOAuthProvider._last_failure
        if (
            failure is not None
            and failure[0] == self._creds.get("refresh_token")
            and time.monotonic() < failure[2]
        ):
            raise InitializationError(err_msg=failure[1])
        try:
            tokens = token_request(
                self._creds["cognito_domain"],
                {
                    "grant_type": "refresh_token",
                    "client_id": self._creds["client_id"],
                    "refresh_token": self._creds["refresh_token"],
                },
                timeout=self._timeout,
            )
        except TokenEndpointError as e:
            if e.error in ("invalid_grant", "unauthorized_client", "invalid_client"):
                raise self._failed(self._EXPIRED_MESSAGE) from None
            raise self._failed(f"Could not refresh your sign-in: {e}") from None
        id_token = tokens.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise self._failed("Could not refresh your sign-in: no ID token returned.")
        SSOAuthProvider._last_failure = None
        lifetime = tokens.get("expires_in")
        if not isinstance(lifetime, (int, float)) or lifetime <= 0:
            exp = jwt_claims(id_token).get("exp")
            lifetime = (exp - time.time()) if isinstance(exp, (int, float)) else 3600
        delay = lifetime - self._REFRESH_MARGIN_SECONDS - random.uniform(0, self._REFRESH_JITTER_SECONDS)
        self._jwt_token = id_token
        self._refresh_at = time.monotonic() + max(30.0, delay)

    def authenticate_request(self, method, url, headers, body):
        with self._lock:
            if time.monotonic() >= self._refresh_at:
                self._refresh()
            token = self._jwt_token
        headers["x-api-key"] = self._api_key
        headers["Authorization"] = token
        return headers


class AWSIAMAuthProvider(AuthProvider):
    """Authenticates requests using AWS SigV4 signing.

    Requires botocore to be installed: pip install appython[aws]
    """

    def __init__(self, config):
        self._protect_host = config.get("protect_host")
        self._session = None
        self._credentials = None
        self._signer = None

    def initialize(self):
        try:
            import botocore.session
            import botocore.auth
            import botocore.awsrequest
        except ImportError:
            raise InitializationError(
                err_msg="aws_iam auth mode requires botocore. Install with: pip install appython[aws]"
            )

        session = botocore.session.get_session()
        self._credentials = session.get_credentials()
        if not self._credentials:
            raise InitializationError(
                err_msg="AWS credentials not found. Configure via AWS_PROFILE, "
                "AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or instance role."
            )
        self._credentials = self._credentials.get_frozen_credentials()

    def authenticate_request(self, method, url, headers, body):
        import botocore.auth
        import botocore.awsrequest
        import json

        # Build an AWSRequest for signing
        body_bytes = json.dumps(body).encode("utf-8") if isinstance(body, dict) else body
        aws_request = botocore.awsrequest.AWSRequest(
            method=method, url=url, headers=headers, data=body_bytes
        )

        # Sign with SigV4 for execute-api service
        signer = botocore.auth.SigV4Auth(self._credentials, "execute-api", self._region)
        signer.add_auth(aws_request)

        # Copy signed headers back
        headers.update(dict(aws_request.headers))
        return headers

    @property
    def _region(self):
        """Extract region from the protect host URL or fall back to env/default."""
        # Try to extract from URL like https://xxx.execute-api.us-east-1.amazonaws.com/...
        host = self._protect_host or ""
        parts = host.split(".")
        for i, part in enumerate(parts):
            if part == "execute-api" and i + 1 < len(parts):
                return parts[i + 1]
        # AWS_REGION is set by Lambda and honored by boto3/awscli;
        # AWS_DEFAULT_REGION is the older variant. Accept either.
        return os.getenv("AWS_DEFAULT_REGION") or os.getenv("AWS_REGION") or "us-east-1"


class BearerTokenAuthProvider(AuthProvider):
    """Authenticates with a Bearer token (static or fetched via OAuth2 client_credentials)."""

    def __init__(self, config):
        self._static_token = config.get("static_token")
        self._token_endpoint = config.get("token_endpoint")
        self._client_id = config.get("client_id")
        self._client_secret = config.get("client_secret")
        self._access_token = None

    def initialize(self):
        if self._static_token:
            self._access_token = self._static_token
            return

        if not self._token_endpoint:
            raise InitializationError(
                err_msg="bearer_token mode requires PTY_STATIC_TOKEN or "
                "PTY_TOKEN_ENDPOINT + PTY_CLIENT_ID + PTY_CLIENT_SECRET."
            )
        self._fetch_token()

    def _fetch_token(self):
        """Fetch access token from OAuth2 token endpoint using client_credentials grant."""
        data = {
            "grant_type": "client_credentials",
            "client_id": self._client_id,
            "client_secret": self._client_secret,
        }
        response = transport.post(
            self._token_endpoint,
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=30,
        )
        if response.status_code != 200:
            raise InitializationError(
                err_msg=f"Failed to fetch OAuth2 token: {response.status_code} {response.text}"
            )
        self._access_token = response.json().get("access_token")

    def authenticate_request(self, method, url, headers, body):
        headers["Authorization"] = f"Bearer {self._access_token}"
        return headers


class NoneAuthProvider(AuthProvider):
    """No authentication — for internal/trusted networks."""

    def __init__(self, config):
        # No configuration required for unauthenticated requests
        pass

    def authenticate_request(self, method, url, headers, body):
        return headers


class MTLSAuthProvider(AuthProvider):
    """Mutual TLS authentication via client certificates.

    Auth is at the TLS layer, not HTTP headers.
    """

    def __init__(self, config):
        self._client_cert = config.get("client_cert")
        self._client_key = config.get("client_key")
        self._ca_cert = config.get("ca_cert")

    def initialize(self):
        if not self._client_cert or not self._client_key:
            raise InitializationError(
                err_msg="mtls mode requires PTY_CLIENT_CERT and PTY_CLIENT_KEY."
            )

    def authenticate_request(self, method, url, headers, body):
        # mTLS auth is at TLS handshake layer — no header changes needed
        return headers

    def get_request_kwargs(self):
        kwargs = {"cert": (self._client_cert, self._client_key)}
        if self._ca_cert:
            kwargs["verify"] = self._ca_cert
        return kwargs


# Registry of auth mode string → provider class
_PROVIDER_REGISTRY = {
    "cognito": CognitoAuthProvider,
    "sso": SSOAuthProvider,
    "aws_iam": AWSIAMAuthProvider,
    "bearer_token": BearerTokenAuthProvider,
    "none": NoneAuthProvider,
    "mtls": MTLSAuthProvider,
}


def create_auth_provider(config):
    """Factory: create and initialize the appropriate auth provider from config.

    Args:
        config: Configuration dict from load_config().

    Returns:
        AuthProvider: An initialized auth provider instance.

    Raises:
        InitializationError: If auth mode is missing or invalid.
    """
    auth_mode = config.get("auth_mode")
    if not auth_mode:
        raise InitializationError(
            err_msg="Cannot determine auth mode. Run `pty auth login` (Developer Edition), "
            "provide DEV_EDITION_* variables, or set PTY_CP_HOST and PTY_AUTH_MODE (Team Edition)."
        )

    provider_class = _PROVIDER_REGISTRY.get(auth_mode)
    if not provider_class:
        valid_modes = ", ".join(_PROVIDER_REGISTRY.keys())
        raise InitializationError(
            err_msg=f"Invalid PTY_AUTH_MODE='{auth_mode}'. Valid modes: {valid_modes}"
        )

    if provider_class is SSOAuthProvider:
        return _shared_sso_provider(config)
    provider = provider_class(config)
    provider.initialize()
    return provider


_sso_lock = threading.Lock()
_sso_shared = None  # (sign-in key, initialized SSOAuthProvider)


def _shared_sso_provider(config):
    """Return one initialized SSO provider per sign-in, shared by all sessions.

    The provider refreshes its token in memory, so creating a session does not need a new
    token. Without sharing, every session would call the sign-in service once.
    """
    global _sso_shared
    creds = config.get("sso_credentials") or {}
    key = (
        config.get("protect_host"),
        config.get("request_timeout"),
        *(creds.get(k) for k in ("protect_host", "cognito_domain", "client_id",
                                 "refresh_token", "api_key", "obtained_at")),
    )
    with _sso_lock:
        if _sso_shared is not None and _sso_shared[0] == key:
            return _sso_shared[1]
        provider = SSOAuthProvider(config)
        provider.initialize()
        _sso_shared = (key, provider)
        return provider


def _reset_sso_state():
    """Forget the shared SSO provider and the last refresh failure (for tests)."""
    global _sso_shared
    with _sso_lock:
        _sso_shared = None
    SSOAuthProvider._last_failure = None
