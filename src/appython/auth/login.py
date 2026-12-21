"""
Browser sign-in for the hosted Developer Edition (``pty auth login``).

Authorization Code + PKCE against the Cognito CLI client, started from the
account portal's ``/cli/start`` page. The code comes back either to a loopback
listener on ``localhost`` (default) or, when the browser runs on another
machine, as a ``<code>.<state>`` value the user pastes from ``/cli/callback``.
"""

import base64
import errno
import hashlib
import hmac
import os
import re
import secrets
import selectors
import socket
import sys
import time
import webbrowser
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode, urlsplit

import requests

from appython.service import transport
from appython.auth.credentials import credentials_path, mask_key, save_credentials
from appython.auth.tokens import (
    TokenEndpointError,
    jwt_claims,
    provider_from_claims,
    token_request,
)
from appython.service.config import _DE_HOST, _host_of, de_base_url

DEFAULT_PORTAL_URL = "https://account.developer-edition.protegrity.com"
DISCOVERY_SCHEMA_VERSION = 1
# Matches RefreshTokenValidity on the Cognito CLI client (cognito-sso/template.yaml).
REFRESH_TOKEN_DAYS = 30
LOOPBACK_TIMEOUT_SECONDS = 300
PASTE_ATTEMPTS = 3
# The pasted Cognito code itself expires 5 minutes after sign-in; this only gives a clear message.
PASTE_TIMEOUT_SECONDS = 600
PROVISION_ATTEMPTS = 3
HTTP_TIMEOUT_SECONDS = 30

_ISSUER_RE = re.compile(
    r"^https://cognito-idp\.([a-z0-9-]+)\.amazonaws\.com/\1_[A-Za-z0-9]+$"
)
_CLIENT_ID_RE = re.compile(r"^[a-z0-9]{1,128}$")
_TERMS_VERSION_RE = re.compile(r"^[A-Za-z0-9.-]{1,32}$")
_AUTH_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,512}$")
_COGNITO_PREFIX_DOMAIN_RE = re.compile(
    r"^[a-z0-9-]+\.auth\.[a-z0-9-]+\.amazoncognito\.com$"
)
_DE_PARENT_DOMAIN = "developer-edition.protegrity.com"
_MALFORMED = "is missing or malformed"


class LoginError(Exception):
    """Sign-in failed. The message is meant for the user."""


class _TermsChanged(Exception):
    pass


def _utc_iso(dt):
    return (
        dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------- discovery


def resolve_portal_url(portal_url=None):
    """Return the portal origin from the argument, ``PTY_DE_PORTAL_URL`` or the production default."""
    value = (portal_url or os.getenv("PTY_DE_PORTAL_URL") or DEFAULT_PORTAL_URL).strip()
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        parts, port = None, None
    if (
        not parts
        or parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        raise LoginError(
            f"Invalid portal URL {value!r}: use an https:// origin with no path."
        )
    return f"https://{parts.hostname.lower()}" + (f":{port}" if port else "")


def _https_origin(value):
    try:
        parts = urlsplit(value if isinstance(value, str) else "")
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or port is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        return None
    return parts.hostname.lower()


def _is_sign_in_domain(domain_host, api_base_url):
    under_de = domain_host == _DE_PARENT_DOMAIN or domain_host.endswith(
        "." + _DE_PARENT_DOMAIN
    )
    # Non-production environments may use the Cognito prefix domain until their
    # custom auth domain exists; production must use its developer-edition domain.
    prefix_ok = (
        _COGNITO_PREFIX_DOMAIN_RE.match(domain_host)
        and _host_of(api_base_url) != _DE_HOST
    )
    return bool(under_de or prefix_ok)


def _valid_ports(ports):
    return (
        isinstance(ports, list)
        and 1 <= len(ports) <= 10
        and all(
            isinstance(p, int) and not isinstance(p, bool) and 1024 <= p <= 65535
            for p in ports
        )
    )


def validate_discovery(doc, portal_url):
    """Validate the portal's ``/cli/config.json`` and return a normalised copy.

    Raises:
        LoginError: If any field is missing, malformed or points outside the allowed hosts.
    """
    if not isinstance(doc, dict):
        raise LoginError(f"{portal_url}/cli/config.json is not a JSON object.")

    def bad(field, why):
        return LoginError(
            f"The sign-in configuration from {portal_url} is invalid: {field} {why}."
        )

    if doc.get("schema_version") != DISCOVERY_SCHEMA_VERSION:
        raise bad(
            "schema_version", f"is {doc.get('schema_version')!r}; upgrade the SDK"
        )

    api_value = doc.get("api_base_url")
    api_base_url = de_base_url(api_value)
    if not api_base_url:
        api_host = _https_origin(api_value)
        if api_host:
            raise LoginError(
                f"The portal at {portal_url} uses the API host {api_host}, which is not a "
                f"Developer Edition host. For a test environment, set DEV_EDITION_HOST={api_host}."
            )
        raise bad("api_base_url", "is not an https:// origin")

    domain_host = _https_origin(doc.get("cognito_domain"))
    if not domain_host:
        raise bad("cognito_domain", "is not an https:// origin")
    if not _is_sign_in_domain(domain_host, api_base_url):
        raise bad(
            "cognito_domain",
            f"({domain_host}) is not a Developer Edition sign-in domain",
        )

    issuer = doc.get("issuer")
    if not isinstance(issuer, str) or not _ISSUER_RE.match(issuer):
        raise bad("issuer", "is not a Cognito user pool issuer")

    client_id = doc.get("client_id")
    if not isinstance(client_id, str) or not _CLIENT_ID_RE.match(client_id):
        raise bad("client_id", _MALFORMED)

    terms_version = doc.get("terms_version")
    if not isinstance(terms_version, str) or not _TERMS_VERSION_RE.match(terms_version):
        raise bad("terms_version", _MALFORMED)

    ports = doc.get("loopback_ports")
    if not _valid_ports(ports):
        raise bad("loopback_ports", _MALFORMED)

    return {
        "cognito_domain": f"https://{domain_host}",
        "client_id": client_id,
        "issuer": issuer,
        "api_base_url": api_base_url,
        "terms_version": terms_version,
        "loopback_ports": list(ports),
    }


def fetch_discovery(portal_url):
    url = f"{portal_url}/cli/config.json"
    try:
        response = transport.get(
            url, timeout=HTTP_TIMEOUT_SECONDS, allow_redirects=False
        )
    except requests.RequestException as e:
        raise LoginError(f"Could not reach {portal_url}: {e}") from None
    if response.status_code != 200:
        raise LoginError(
            f"Could not load the sign-in configuration ({url} returned {response.status_code})."
        )
    try:
        doc = response.json()
    except ValueError:
        raise LoginError(f"{url} did not return JSON.") from None
    return validate_discovery(doc, portal_url)


# --------------------------------------------------------------------------- mode selection


def _is_wsl():
    try:
        with open("/proc/version", "r", encoding="utf-8") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def remote_session():
    """True when a browser on this machine is unlikely: SSH, Codespaces, notebooks, no display."""
    if os.getenv("SSH_CONNECTION") or os.getenv("SSH_TTY") or os.getenv("CODESPACES"):
        return True
    if "google.colab" in sys.modules:
        return True
    if (
        sys.platform.startswith("linux")
        and not (
            os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY") or os.getenv("BROWSER")
        )
        and not _is_wsl()
    ):
        return True
    return False


# --------------------------------------------------------------------------- loopback receiver


def _bind(family, address, port):
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        # No SO_REUSEADDR: on some platforms it would let us share a port another
        # process already listens on. Windows needs SO_EXCLUSIVEADDRUSE for the same guarantee.
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((address, port))
        sock.listen(8)
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


def _in_use(err):
    return err.errno in (
        errno.EADDRINUSE,
        errno.EACCES,
        getattr(errno, "WSAEADDRINUSE", -1),
        10013,
    )


def _bind_port(port):
    """Bind ``port`` on every available loopback family; return the sockets or None."""
    socks = []
    for family, address in (
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET6, "::1"),
    ):
        if family == socket.AF_INET6 and not socket.has_ipv6:
            continue
        try:
            socks.append(_bind(family, address, port))
        except OSError as e:
            if _in_use(e):
                for s in socks:
                    s.close()
                return None
            # This address family is not available on this machine; use the other one.
    return socks or None


def bind_loopback(ports):
    """Bind the first port that is free on 127.0.0.1 and ::1 (or on the only stack available).

    Returns:
        tuple: (port, [sockets]) or (None, []) if every port is taken.
    """
    for port in ports:
        socks = _bind_port(port)
        if socks:
            return port, socks
    return None, []


def _single(query, name):
    values = query.get(name, [])
    return values[0] if len(values) == 1 else None


class LoopbackReceiver:
    """Waits for the browser to return to ``http://localhost:<port>/callback``."""

    def __init__(self, port, socks, portal_url):
        self.port = port
        self._socks = socks
        self._portal_url = portal_url

    @property
    def redirect_uri(self):
        return f"http://localhost:{self.port}/callback"

    def close(self):
        for s in self._socks:
            s.close()
        self._socks = []

    @staticmethod
    def _read_request(conn):
        conn.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        line = data.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split(" ")
        if len(parts) != 3:
            return None, None
        return parts[0], parts[1]

    @staticmethod
    def _send(conn, status, headers=(), body=b""):
        lines = [f"HTTP/1.1 {status}"]
        lines += [f"{k}: {v}" for k, v in headers]
        lines += [
            "Cache-Control: no-store",
            "Referrer-Policy: no-referrer",
            f"Content-Length: {len(body)}",
            "Connection: close",
            "",
            "",
        ]
        try:
            conn.sendall("\r\n".join(lines).encode("latin-1") + body)
        except OSError:
            pass
        finally:
            conn.close()

    def finish(self, conn, ok):
        """Send the browser to the portal's branded landing page."""
        target = f"{self._portal_url}/cli/done" + ("" if ok else "?result=error")
        self._send(conn, "302 Found", [("Location", target)])

    def _next_callback(self, key):
        """Accept one connection; return ``(conn, target)`` for ``GET /callback``, else None."""
        try:
            conn, _ = key.fileobj.accept()
        except OSError:
            return None
        try:
            method, target = self._read_request(conn)
        except OSError:
            conn.close()
            return None
        if method != "GET" or not target or urlsplit(target).path != "/callback":
            self._send(conn, "404 Not Found")
            return None
        return conn, target

    def _code_from_callback(self, conn, target, state):
        """Return the sign-in code; on any failure answer the browser and raise LoginError."""
        query = parse_qs(urlsplit(target).query, keep_blank_values=True)
        returned_state = _single(query, "state") or ""
        error = _single(query, "error")
        code = _single(query, "code")
        failure = None
        if not hmac.compare_digest(returned_state.encode(), state.encode()):
            failure = "The browser returned from a different sign-in attempt. Run `pty auth login` again."
        elif error:
            failure = self._error_message(query, error)
        elif not code or not _AUTH_CODE_RE.match(code):
            failure = "The browser returned without a sign-in code. Run `pty auth login` again."
        if failure:
            self.finish(conn, ok=False)
            raise LoginError(failure)
        return code

    @staticmethod
    def _error_message(query, error):
        if error == "access_denied":
            return "Sign-in was cancelled."
        # Cognito's answer for a user disabled by a suspension or deletion.
        if "user is disabled" in (_single(query, "error_description") or "").lower():
            return "This account is suspended or has been deleted. Contact support if you think this is a mistake."
        return f"Sign-in failed ({error})."

    def wait(self, state, timeout=LOOPBACK_TIMEOUT_SECONDS):
        """Return ``(code, conn)``; the caller must call ``finish(conn, ok)``.

        Raises:
            LoginError: On timeout, a denied sign-in or a mismatched state.
        """
        deadline = time.monotonic() + timeout
        selector = selectors.DefaultSelector()
        for s in self._socks:
            selector.register(s, selectors.EVENT_READ)
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LoginError(
                        "Timed out waiting for the browser sign-in. Run `pty auth login` again."
                    )
                for key, _ in selector.select(timeout=min(remaining, 1.0)):
                    request = self._next_callback(key)
                    if request:
                        conn, target = request
                        return self._code_from_callback(conn, target, state), conn
        finally:
            selector.close()


# --------------------------------------------------------------------------- copy-paste receiver


def read_pasted_code(
    state, input_fn=input, out=None, timeout=PASTE_TIMEOUT_SECONDS, clock=time.monotonic
):
    """Prompt for the ``<code>.<state>`` value shown on the portal's /cli/callback page.

    ``input()`` cannot be interrupted portably (Windows consoles, notebooks), so the
    timeout is checked after each paste rather than by cancelling the prompt.
    """
    out = out or sys.stderr
    deadline = clock() + timeout
    for attempt in range(1, PASTE_ATTEMPTS + 1):
        try:
            raw = input_fn("Paste the code from your browser here: ")
        except EOFError:
            raise LoginError("No code was entered.") from None
        if clock() > deadline:
            raise LoginError("Sign-in timed out. Run `pty auth login` again.")
        code, sep, returned_state = (raw or "").strip().rpartition(".")
        if sep and _AUTH_CODE_RE.match(code) and returned_state:
            if not hmac.compare_digest(returned_state.encode(), state.encode()):
                raise LoginError(
                    "That code belongs to a different sign-in attempt. Run `pty auth login` again."
                )
            return code
        if attempt < PASTE_ATTEMPTS:
            print(
                "That does not look like the code from the sign-in page. Copy it again and paste it.",
                file=out,
            )
    raise LoginError("No valid code was entered. Run `pty auth login` again.")


# --------------------------------------------------------------------------- token exchange and provisioning


def _exchange_code(disc, code, verifier, redirect_uri):
    try:
        tokens = token_request(
            disc["cognito_domain"],
            {
                "grant_type": "authorization_code",
                "client_id": disc["client_id"],
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except TokenEndpointError as e:
        if e.error == "invalid_grant":
            raise LoginError(
                "The sign-in code expired or was already used. Run `pty auth login` again."
            ) from None
        raise LoginError(f"Sign-in failed: {e}") from None
    id_token, refresh_token = tokens.get("id_token"), tokens.get("refresh_token")
    if not isinstance(id_token, str) or not isinstance(refresh_token, str):
        raise LoginError("The sign-in service did not return the expected tokens.")
    claims = jwt_claims(id_token)
    if claims.get("iss") != disc["issuer"] or claims.get("aud") != disc["client_id"]:
        raise LoginError(
            "The sign-in service returned a token for a different application."
        )
    return id_token, refresh_token, claims


def _response_body(response):
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _provision_retry_delay(response):
    try:
        return min(10.0, max(0.5, float(response.headers.get("Retry-After", "2"))))
    except ValueError:
        return 2.0


def _provision_failure(response, body):
    """Return the exception for a provisioning response that must not be retried."""
    status = response.status_code
    if status == 409 and body.get("error", "") == "TERMS_VERSION_MISMATCH":
        return _TermsChanged()
    if status == 429:
        return LoginError(
            "Too many requests. Wait a minute, then run `pty auth login` again."
        )
    if status == 401:
        return LoginError(
            "The service did not accept the sign-in. Run `pty auth login` again."
        )
    message = body.get("message") if isinstance(body.get("message"), str) else ""
    detail = message or f"the service returned {status}"
    return LoginError(f"Could not set up your account: {detail}")


def _provision(disc, id_token, out):
    url = f"{disc['api_base_url']}/v1/account/provision"
    for attempt in range(1, PROVISION_ATTEMPTS + 1):
        try:
            response = transport.post(
                url,
                json={"accepted_terms_version": disc["terms_version"]},
                headers={"Authorization": id_token, "Content-Type": "application/json"},
                timeout=HTTP_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            raise LoginError(
                f"Could not reach {disc['api_base_url']}: {e}. Check your network or proxy settings."
            ) from None
        body = _response_body(response)
        if (
            response.status_code == 200
            and isinstance(body.get("api_key"), str)
            and body["api_key"]
        ):
            return body["api_key"]
        if (
            response.status_code == 503
            and body.get("error", "") == "PROVISIONING_IN_PROGRESS"
        ):
            if attempt == PROVISION_ATTEMPTS:
                break
            print("Your account is still being set up…", file=out)
            time.sleep(_provision_retry_delay(response))
            continue
        raise _provision_failure(response, body)
    raise LoginError(
        "Your account is still being set up. Try `pty auth login` again in a minute."
    )


# --------------------------------------------------------------------------- login / logout


def _start_url(portal_url, disc, redirect_uri, challenge, state):
    query = urlencode(
        {
            "client_id": disc["client_id"],
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "terms_version": disc["terms_version"],
        }
    )
    return f"{portal_url}/cli/start?{query}"


def _login_once(portal_url, no_browser, input_fn, open_browser, out):
    disc = fetch_discovery(portal_url)

    verifier = secrets.token_urlsafe(64)
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    state = secrets.token_urlsafe(32)

    paste_mode = bool(no_browser) or (no_browser is None and remote_session())
    receiver = None
    if not paste_mode:
        port, socks = bind_loopback(disc["loopback_ports"])
        if port is None:
            print(
                "No local sign-in port is free; switching to copy-paste sign-in.",
                file=out,
            )
            paste_mode = True
        else:
            receiver = LoopbackReceiver(port, socks, portal_url)

    try:
        redirect_uri = (
            receiver.redirect_uri if receiver else f"{portal_url}/cli/callback"
        )
        url = _start_url(portal_url, disc, redirect_uri, challenge, state)
        conn = None
        if receiver:
            print(
                "Opening your browser to sign in to Protegrity AI Developer Edition.",
                file=out,
            )
            print(f"If it does not open, visit this link:\n\n  {url}\n", file=out)
            try:
                open_browser(url)
            except Exception:
                pass
            print("Waiting for you to finish signing in in the browser…", file=out)
            code, conn = receiver.wait(state)
        else:
            print(
                "To sign in to Protegrity AI Developer Edition, open this link in a browser:",
                file=out,
            )
            print(f"\n  {url}\n", file=out)
            print("After signing in, copy the code shown on the page.", file=out)
            code = read_pasted_code(state, input_fn=input_fn, out=out)

        ok = False
        try:
            id_token, refresh_token, claims = _exchange_code(
                disc, code, verifier, redirect_uri
            )
            api_key = _provision(disc, id_token, out)
            now = datetime.now(timezone.utc)
            path = save_credentials(
                {
                    "cognito_domain": disc["cognito_domain"],
                    "client_id": disc["client_id"],
                    "protect_host": disc["api_base_url"],
                    "provider": provider_from_claims(claims),
                    "refresh_token": refresh_token,
                    "api_key": api_key,
                    "obtained_at": _utc_iso(now),
                    "refresh_expires_at": _utc_iso(
                        now + timedelta(days=REFRESH_TOKEN_DAYS)
                    ),
                    **({"email": claims["email"]} if claims.get("email") else {}),
                }
            )
            ok = True
        finally:
            if conn is not None:
                receiver.finish(conn, ok)
    finally:
        if receiver:
            receiver.close()

    return {
        "email": claims.get("email"),
        "provider": provider_from_claims(claims),
        "protect_host": disc["api_base_url"],
        "api_key_masked": mask_key(api_key),
        "credentials_file": str(path),
        "refresh_expires_at": _utc_iso(now + timedelta(days=REFRESH_TOKEN_DAYS)),
    }


def login(
    no_browser=None,
    portal_url=None,
    *,
    input_fn=input,
    open_browser=webbrowser.open,
    out=None,
):
    """Sign in to the hosted Developer Edition and store credentials for the SDKs.

    Args:
        no_browser: True forces copy-paste sign-in; False forces the local browser
            flow; None (default) picks copy-paste on SSH, Codespaces, notebooks and
            machines without a display.
        portal_url: Account portal origin. Defaults to ``PTY_DE_PORTAL_URL`` or production.

    Returns:
        dict: email, provider, protect_host, api_key_masked,
        credentials_file and refresh_expires_at.

    Raises:
        LoginError: With a message meant for the user.
    """
    out = out or sys.stderr
    portal = resolve_portal_url(portal_url)
    try:
        return _login_once(portal, no_browser, input_fn, open_browser, out)
    except _TermsChanged:
        print(
            "The terms were updated during sign-in. Starting again so you can review them.",
            file=out,
        )
    try:
        return _login_once(portal, no_browser, input_fn, open_browser, out)
    except _TermsChanged:
        raise LoginError(
            "The terms changed again during sign-in. Try again in a few minutes."
        ) from None


def logout():
    """Revoke the stored refresh token and delete the credentials file.

    The API key is not affected, so other signed-in devices keep working.

    Returns:
        dict: credentials_file, signed_out (a file was removed), revoked, warning.
    """
    import json

    from appython.auth.credentials import (
        CredentialsError,
        delete_credentials,
        load_credentials,
    )

    path = credentials_path()
    result = {
        "credentials_file": str(path),
        "signed_out": False,
        "revoked": False,
        "warning": None,
    }
    if not path.is_file():
        return result
    try:
        creds = load_credentials(path)
    except CredentialsError:
        # Still revoke what we can before deleting a file we cannot otherwise use.
        try:
            with open(path, "r", encoding="utf-8") as f:
                creds = json.load(f)
        except (OSError, ValueError):
            creds = None
    creds = creds if isinstance(creds, dict) else {}
    domain = _https_origin(creds.get("cognito_domain"))
    token, client_id = creds.get("refresh_token"), creds.get("client_id")
    if domain and isinstance(token, str) and isinstance(client_id, str):
        try:
            response = transport.post(
                f"https://{domain}/oauth2/revoke",
                data={"token": token, "client_id": client_id},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=HTTP_TIMEOUT_SECONDS,
                allow_redirects=False,
            )
            result["revoked"] = response.status_code == 200
            if not result["revoked"]:
                result["warning"] = (
                    f"The sign-in service returned {response.status_code} when revoking the session."
                )
        except requests.RequestException as e:
            result["warning"] = (
                f"Could not reach the sign-in service to revoke the session: {e}"
            )
    result["signed_out"] = delete_credentials(path)
    return result
