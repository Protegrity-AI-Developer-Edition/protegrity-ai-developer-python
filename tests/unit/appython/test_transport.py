import http.server
import shutil
import ssl
import subprocess
import sys
import threading

import pytest
import requests
from requests.adapters import HTTPAdapter

from appython.service import request_handler, transport
from appython.service.transport import SystemCertsAdapter


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for var in ("PTY_USE_SYSTEM_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        monkeypatch.delenv(var, raising=False)


# --- settings ---------------------------------------------------------------


def test_enabled_by_default():
    assert transport.system_certs_enabled()


@pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "off", " Off "])
def test_env_var_turns_it_off(monkeypatch, value):
    monkeypatch.setenv("PTY_USE_SYSTEM_CERTS", value)
    assert not transport.system_certs_enabled()
    assert transport.system_ssl_context() is None
    assert type(transport.https_adapter()) is HTTPAdapter


@pytest.mark.parametrize("value", ["1", "true", "yes", ""])
def test_other_values_keep_it_on(monkeypatch, value):
    monkeypatch.setenv("PTY_USE_SYSTEM_CERTS", value)
    assert transport.system_certs_enabled()


@pytest.mark.parametrize("var", ["REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"])
def test_explicit_ca_bundle_takes_precedence(monkeypatch, var):
    monkeypatch.setenv(var, "/etc/company/ca.pem")
    assert not transport.system_certs_enabled()
    assert type(transport.https_adapter()) is HTTPAdapter


# --- context and adapter ----------------------------------------------------


def test_context_verifies_and_includes_certifi():
    ctx = transport.system_ssl_context()
    assert ctx is not None
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    # certifi roots are loaded on top of the OS store (truststore keeps them in its inner context)
    assert len(ctx._ctx.get_ca_certs()) > 50


def test_falls_back_to_default_when_truststore_is_unavailable(monkeypatch):
    monkeypatch.setitem(sys.modules, "truststore", None)
    assert transport.system_ssl_context() is None
    assert type(transport.https_adapter(max_retries=2)) is HTTPAdapter


def test_adapter_uses_context_for_direct_and_proxied_connections():
    ctx = transport.system_ssl_context()
    adapter = SystemCertsAdapter(ctx, max_retries=3)
    assert adapter.poolmanager.connection_pool_kw["ssl_context"] is ctx
    proxy = adapter.proxy_manager_for("http://proxy.example:8080")
    assert proxy.connection_pool_kw["ssl_context"] is ctx
    assert adapter.max_retries.total == 3
    assert adapter._plain.max_retries.total == 3


def test_adapter_does_not_reload_certifi_per_connection():
    adapter = SystemCertsAdapter(transport.system_ssl_context())

    class Conn:
        ca_certs = ca_cert_dir = cert_reqs = None

    conn = Conn()
    adapter.cert_verify(conn, "https://example.com", True, None)
    assert conn.cert_reqs == "CERT_REQUIRED"
    assert conn.ca_certs is None and conn.ca_cert_dir is None


@pytest.mark.parametrize(
    "verify,cert",
    [("/path/ca.pem", None), (True, ("c.pem", "k.pem")), (False, None)],
)
def test_explicit_verify_or_client_cert_uses_plain_adapter(monkeypatch, verify, cert):
    adapter = SystemCertsAdapter(transport.system_ssl_context())
    seen = {}

    def plain_send(request, **kwargs):
        seen.update(kwargs)
        return "plain"

    monkeypatch.setattr(adapter._plain, "send", plain_send)
    assert adapter.send(object(), verify=verify, cert=cert) == "plain"
    assert seen["verify"] == verify and seen["cert"] == cert


def test_new_session_mounts_adapter_for_https_only():
    session = transport.new_session()
    assert isinstance(session.get_adapter("https://api.example.com"), SystemCertsAdapter)
    assert not isinstance(session.get_adapter("http://localhost"), SystemCertsAdapter)


@pytest.mark.parametrize("max_retries", [0, 3])
def test_request_handler_sessions_use_system_certs(monkeypatch, max_retries):
    monkeypatch.setattr(request_handler, "_session_cache", {})
    session = request_handler._get_session(max_retries)
    adapter = session.get_adapter("https://api.example.com")
    assert isinstance(adapter, SystemCertsAdapter)
    assert adapter.max_retries.total == max_retries


def test_request_handler_respects_opt_out(monkeypatch):
    monkeypatch.setenv("PTY_USE_SYSTEM_CERTS", "0")
    monkeypatch.setattr(request_handler, "_session_cache", {})
    adapter = request_handler._get_session(3).get_adapter("https://api.example.com")
    assert type(adapter) is HTTPAdapter
    assert adapter.max_retries.total == 3


# --- end to end: a company root that only the OS store trusts ----------------

pytestmark_linux = pytest.mark.skipif(
    not sys.platform.startswith("linux") or shutil.which("openssl") is None,
    reason="uses openssl and SSL_CERT_FILE as the OS store (Linux)",
)


def _openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


@pytest.fixture
def company_server(tmp_path, monkeypatch):
    """HTTPS server on localhost whose certificate is signed by a 'company' root CA.

    The root is placed in the OS store (SSL_CERT_FILE) but is not in certifi,
    like a Zscaler root installed by IT.
    """
    d = tmp_path
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=Test Company Root", "-keyout", d / "ca.key", "-out", d / "ca.pem",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-keyout", d / "srv.key", "-out", d / "srv.csr")
    (d / "ext.cnf").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    _openssl("x509", "-req", "-in", d / "srv.csr", "-CA", d / "ca.pem", "-CAkey", d / "ca.key",
             "-CAcreateserial", "-days", "1", "-extfile", d / "ext.cnf", "-out", d / "srv.pem")

    empty_dir = d / "empty"
    empty_dir.mkdir()
    monkeypatch.setenv("SSL_CERT_FILE", str(d / "ca.pem"))
    monkeypatch.setenv("SSL_CERT_DIR", str(empty_dir))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "srv.pem", d / "srv.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytestmark_linux
def test_company_root_in_os_store_is_trusted(company_server):
    url = f"https://localhost:{company_server}/"
    with pytest.raises(requests.exceptions.SSLError):
        requests.get(url, timeout=5)  # plain requests: certifi only
    assert transport.get(url, timeout=5).text == "ok"


@pytestmark_linux
def test_opt_out_uses_certifi_only(company_server, monkeypatch):
    monkeypatch.setenv("PTY_USE_SYSTEM_CERTS", "0")
    with pytest.raises(requests.exceptions.SSLError):
        transport.get(f"https://localhost:{company_server}/", timeout=5)


@pytestmark_linux
def test_hostname_is_still_checked(company_server):
    # The certificate is for "localhost", not "127.0.0.1".
    with pytest.raises(requests.exceptions.SSLError):
        transport.get(f"https://127.0.0.1:{company_server}/", timeout=5)
