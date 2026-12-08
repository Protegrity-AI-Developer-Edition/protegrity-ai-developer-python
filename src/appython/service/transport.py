"""HTTPS transport for the SDK's own calls.

Sessions created here trust the operating system's certificate store in
addition to the certificates bundled with ``requests`` (certifi). Behind HTTPS
inspection (for example Zscaler), the company root certificate is installed in
the OS store but not in certifi, so plain ``requests`` fails with
``unable to get local issuer certificate``.

Certificate and hostname verification always stay on. Only sessions created
here are affected; ``requests`` and ``ssl`` are not patched globally.

* ``PTY_USE_SYSTEM_CERTS=0`` (or false/no/off) turns this off.
* ``REQUESTS_CA_BUNDLE`` / ``CURL_CA_BUNDLE``, when set, take precedence and turn
  this off.
* Requests that pass their own ``verify=<path>`` or ``cert=`` (for example mTLS)
  use exactly those settings.
"""

import logging
import os
import ssl

import requests
from requests.adapters import HTTPAdapter

ENV_VAR = "PTY_USE_SYSTEM_CERTS"
_OFF_VALUES = {"0", "false", "no", "off"}
_EXPLICIT_BUNDLE_VARS = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")

_log = logging.getLogger(__name__)


def system_certs_enabled() -> bool:
    if os.getenv(ENV_VAR, "").strip().lower() in _OFF_VALUES:
        return False
    return not any(os.getenv(v, "").strip() for v in _EXPLICIT_BUNDLE_VARS)


def system_ssl_context():
    """Return a new context trusting the OS store plus certifi, or None.

    None means "use the default ``requests`` behavior": the feature is off, or
    the OS store could not be used. Verification is never weakened.
    """
    if not system_certs_enabled():
        return None
    try:
        import truststore
        from requests.utils import DEFAULT_CA_BUNDLE_PATH

        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=DEFAULT_CA_BUNDLE_PATH)
        return ctx
    except Exception as e:  # noqa: BLE001 - any failure falls back to the default
        _log.debug("System certificate store not used (%s); using bundled certificates.", e)
        return None


class SystemCertsAdapter(HTTPAdapter):
    """HTTPAdapter that verifies servers with a given SSL context."""

    def __init__(self, ssl_context, **kwargs):
        self._ssl_context = ssl_context
        # Used for requests that bring their own verify/cert settings.
        self._plain = HTTPAdapter(**kwargs)
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        if getattr(self, "_ssl_context", None) is not None:
            pool_kwargs.setdefault("ssl_context", self._ssl_context)
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        if getattr(self, "_ssl_context", None) is not None:
            proxy_kwargs.setdefault("ssl_context", self._ssl_context)
        return super().proxy_manager_for(proxy, **proxy_kwargs)

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        if verify is True:
            # certifi is already in the context; do not reload it per connection.
            conn.ca_certs = None
            conn.ca_cert_dir = None

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if verify is not True or cert:
            return self._plain.send(
                request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies
            )
        return super().send(
            request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies
        )

    def close(self):
        self._plain.close()
        super().close()


def https_adapter(max_retries=0) -> HTTPAdapter:
    """Adapter for ``https://`` URLs: system certificates when enabled, else the default."""
    ctx = system_ssl_context()
    if ctx is None:
        return HTTPAdapter(max_retries=max_retries)
    return SystemCertsAdapter(ctx, max_retries=max_retries)


def new_session() -> requests.Session:
    session = requests.Session()
    session.mount("https://", https_adapter())
    return session


def get(url, **kwargs) -> requests.Response:
    """Like ``requests.get``, using a session from :func:`new_session`."""
    with new_session() as session:
        return session.get(url, **kwargs)


def post(url, **kwargs) -> requests.Response:
    """Like ``requests.post``, using a session from :func:`new_session`."""
    with new_session() as session:
        return session.post(url, **kwargs)
