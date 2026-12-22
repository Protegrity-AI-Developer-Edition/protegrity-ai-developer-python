import base64
import hashlib
import http.client
import importlib
import io
import re
import socket
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from appython.auth.credentials import credentials_path, load_credentials
from appython.auth.login import (
    LoginError,
    LoopbackReceiver,
    bind_loopback,
    login,
    read_pasted_code,
)
from sso_fakes import (
    API,
    API_KEY,
    CLIENT_ID,
    DOMAIN,
    PORTAL,
    FakeResponse,
    discovery,
    happy_routes,
    id_token,
)

# `appython.auth.login` is also the name of the exported function.
login_mod = importlib.import_module("appython.auth.login")

PROVISION_URL = f"{API}/v1/account/provision"
TOKEN_URL = f"{DOMAIN}/oauth2/token"


def _start_query(out):
    urls = re.findall(r"https://\S+/cli/start\?\S+", out.getvalue())
    assert urls, out.getvalue()
    return {k: v[0] for k, v in parse_qs(urlsplit(urls[-1]).query).items()}


def _paster(out, code="auth-code"):
    return lambda prompt: f"{code}.{_start_query(out)['state']}"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Browser:
    """Plays the browser: follows the /cli/start URL to the loopback callback."""

    def __init__(self, query_for):
        self.query_for = query_for
        self.response = None
        self.thread = None

    def __call__(self, url):
        start = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        target = urlsplit(start["redirect_uri"])

        def run():
            conn = http.client.HTTPConnection("127.0.0.1", target.port, timeout=10)
            conn.request("GET", f"{target.path}?{self.query_for(start)}")
            resp = conn.getresponse()
            self.response = (resp.status, resp.getheader("Location"))
            conn.close()

        self.thread = threading.Thread(target=run)
        self.thread.start()
        return True


@pytest.fixture
def portal(monkeypatch, dev_test_host):
    monkeypatch.setenv("PTY_DE_PORTAL_URL", PORTAL)
    monkeypatch.setattr(login_mod.time, "sleep", lambda s: None)


def test_paste_login_saves_credentials(portal, http):
    happy_routes(http)
    out = io.StringIO()
    result = login(no_browser=True, input_fn=_paster(out), out=out)

    start = _start_query(out)
    assert start["redirect_uri"] == f"{PORTAL}/cli/callback"
    assert start["client_id"] == CLIENT_ID
    assert start["code_challenge_method"] == "S256"
    assert start["terms_version"] == "1"

    exchange = next(kw["data"] for m, u, kw in http.calls if u == TOKEN_URL)
    assert exchange["code"] == "auth-code"
    assert exchange["redirect_uri"] == f"{PORTAL}/cli/callback"
    digest = hashlib.sha256(exchange["code_verifier"].encode()).digest()
    assert (
        base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        == start["code_challenge"]
    )

    provision = next(kw for m, u, kw in http.calls if u == PROVISION_URL)
    assert provision["json"] == {"accepted_terms_version": "1"}
    assert provision["headers"]["Authorization"] == id_token()

    creds = load_credentials()
    assert creds["api_key"] == API_KEY
    assert creds["refresh_token"] == "refresh-secret"
    assert creds["protect_host"] == API
    assert creds["provider"] == "google"
    assert creds["email"] == "dev@example.com"
    assert not {"portal_url", "issuer", "environment"} & set(creds)
    assert result["email"] == "dev@example.com"
    assert result["api_key_masked"].startswith("0zum")
    assert API_KEY not in out.getvalue()


def test_loopback_login_redirects_browser_to_done_page(portal, http):
    happy_routes(http)
    port = _free_port()
    http.add(
        "GET",
        f"{PORTAL}/cli/config.json",
        FakeResponse(200, discovery(loopback_ports=[port])),
    )
    browser = Browser(lambda start: f"code=auth-code&state={start['state']}")

    login(no_browser=False, open_browser=browser, out=io.StringIO())
    browser.thread.join(5)

    assert browser.response == (302, f"{PORTAL}/cli/done")
    exchange = next(kw["data"] for m, u, kw in http.calls if u == TOKEN_URL)
    assert exchange["redirect_uri"] == f"http://localhost:{port}/callback"
    assert load_credentials()["api_key"] == API_KEY


def test_loopback_failure_sends_browser_to_error_page(portal, http):
    happy_routes(http)
    port = _free_port()
    http.add(
        "GET",
        f"{PORTAL}/cli/config.json",
        FakeResponse(200, discovery(loopback_ports=[port])),
    )
    http.add(
        "POST",
        PROVISION_URL,
        FakeResponse(
            403, {"error": "ACCOUNT_SUSPENDED", "message": "Account suspended."}
        ),
    )
    browser = Browser(lambda start: f"code=auth-code&state={start['state']}")

    with pytest.raises(LoginError, match="Account suspended."):
        login(no_browser=False, open_browser=browser, out=io.StringIO())
    browser.thread.join(5)
    assert browser.response == (302, f"{PORTAL}/cli/done?result=error")
    assert not credentials_path().exists()


@pytest.mark.parametrize(
    "query, match",
    [
        (
            lambda s: "code=auth-code&state=someone-elses-state",
            "different sign-in attempt",
        ),
        (lambda s: f"error=access_denied&state={s['state']}", "cancelled"),
        (
            lambda s: f"error_description=User+is+disabled.&error=invalid_request&state={s['state']}",
            "suspended or has been deleted",
        ),
        (lambda s: f"state={s['state']}", "without a sign-in code"),
    ],
)
def test_loopback_rejections(portal, http, query, match):
    happy_routes(http)
    port = _free_port()
    http.add(
        "GET",
        f"{PORTAL}/cli/config.json",
        FakeResponse(200, discovery(loopback_ports=[port])),
    )
    browser = Browser(query)
    with pytest.raises(LoginError, match=match):
        login(no_browser=False, open_browser=browser, out=io.StringIO())
    browser.thread.join(5)
    assert browser.response == (302, f"{PORTAL}/cli/done?result=error")
    assert TOKEN_URL not in http.urls()


def test_loopback_ignores_unrelated_requests_and_times_out():
    port, socks = bind_loopback([_free_port()])
    receiver = LoopbackReceiver(port, socks, PORTAL)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        statuses = []

        def probe():
            conn.request("GET", "/favicon.ico")
            statuses.append(conn.getresponse().status)

        t = threading.Thread(target=probe)
        t.start()
        with pytest.raises(LoginError, match="Timed out"):
            receiver.wait("s" * 32, timeout=0.5)
        t.join(5)
        assert statuses == [404]
    finally:
        receiver.close()


def test_busy_port_moves_to_next():
    first, socks1 = bind_loopback([_free_port()])
    try:
        second_candidate = _free_port()
        port, socks2 = bind_loopback([first, second_candidate])
        assert port == second_candidate
        for s in socks2:
            s.close()
    finally:
        for s in socks1:
            s.close()


def test_all_ports_busy_falls_back_to_paste(portal, http):
    happy_routes(http)
    port, socks = bind_loopback([_free_port()])
    try:
        http.add(
            "GET",
            f"{PORTAL}/cli/config.json",
            FakeResponse(200, discovery(loopback_ports=[port])),
        )
        out = io.StringIO()
        login(
            no_browser=False,
            input_fn=_paster(out),
            open_browser=lambda u: pytest.fail("browser"),
            out=out,
        )
        assert "copy-paste" in out.getvalue()
        assert _start_query(out)["redirect_uri"] == f"{PORTAL}/cli/callback"
    finally:
        for s in socks:
            s.close()


def test_terms_change_restarts_once(portal, http):
    happy_routes(http)
    http.add(
        "POST",
        PROVISION_URL,
        [
            FakeResponse(409, {"error": "TERMS_VERSION_MISMATCH"}),
            FakeResponse(200, {"api_key": API_KEY}),
        ],
    )
    out = io.StringIO()
    login(no_browser=True, input_fn=_paster(out), out=out)
    assert "terms were updated" in out.getvalue()
    assert http.urls("GET").count(f"{PORTAL}/cli/config.json") == 2
    assert load_credentials()["api_key"] == API_KEY


def test_terms_change_twice_gives_up(portal, http):
    happy_routes(http)
    http.add(
        "POST", PROVISION_URL, FakeResponse(409, {"error": "TERMS_VERSION_MISMATCH"})
    )
    out = io.StringIO()
    with pytest.raises(LoginError, match="terms changed again"):
        login(no_browser=True, input_fn=_paster(out), out=out)
    assert not credentials_path().exists()


def test_provisioning_in_progress_is_retried(portal, http):
    happy_routes(http)
    busy = FakeResponse(
        503, {"error": "PROVISIONING_IN_PROGRESS"}, headers={"Retry-After": "2"}
    )
    http.add("POST", PROVISION_URL, [busy, FakeResponse(200, {"api_key": API_KEY})])
    out = io.StringIO()
    login(no_browser=True, input_fn=_paster(out), out=out)
    assert http.urls("POST").count(PROVISION_URL) == 2


def test_provisioning_in_progress_gives_up(portal, http):
    happy_routes(http)
    http.add(
        "POST", PROVISION_URL, FakeResponse(503, {"error": "PROVISIONING_IN_PROGRESS"})
    )
    out = io.StringIO()
    with pytest.raises(LoginError, match="still being set up"):
        login(no_browser=True, input_fn=_paster(out), out=out)
    assert http.urls("POST").count(PROVISION_URL) == login_mod.PROVISION_ATTEMPTS


@pytest.mark.parametrize(
    "response, match",
    [
        (
            FakeResponse(
                403,
                {"error": "EMAIL_NOT_VERIFIED", "message": "Verify your email first."},
            ),
            "Verify your email",
        ),
        (
            FakeResponse(
                404, {"error": "ACCOUNT_NOT_FOUND", "message": "Account not found."}
            ),
            "Account not found",
        ),
        (FakeResponse(401, {"message": "Unauthorized"}), "did not accept the sign-in"),
        (FakeResponse(429, {"message": "Too Many Requests"}), "Too many requests"),
        (FakeResponse(502, None), "returned 502"),
    ],
)
def test_provision_errors(portal, http, response, match):
    happy_routes(http)
    http.add("POST", PROVISION_URL, response)
    out = io.StringIO()
    with pytest.raises(LoginError, match=match):
        login(no_browser=True, input_fn=_paster(out), out=out)
    assert not credentials_path().exists()


def test_expired_code(portal, http):
    happy_routes(http)
    http.add("POST", TOKEN_URL, FakeResponse(400, {"error": "invalid_grant"}))
    out = io.StringIO()
    with pytest.raises(LoginError, match="expired or was already used"):
        login(no_browser=True, input_fn=_paster(out), out=out)


def test_token_for_another_client_is_rejected(portal, http):
    happy_routes(http, token=id_token(aud="someone-else"))
    out = io.StringIO()
    with pytest.raises(LoginError, match="different application"):
        login(no_browser=True, input_fn=_paster(out), out=out)
    assert PROVISION_URL not in http.urls()


def test_discovery_error_stops_before_browser(portal, http):
    http.add(
        "GET",
        f"{PORTAL}/cli/config.json",
        FakeResponse(200, discovery(schema_version=9)),
    )
    with pytest.raises(LoginError, match="schema_version"):
        login(
            no_browser=False,
            open_browser=lambda u: pytest.fail("browser"),
            out=io.StringIO(),
        )


def test_paste_rejects_other_state_and_retries_garbage():
    out = io.StringIO()
    answers = iter(["", "not a code", "abc.right-state"])
    assert (
        read_pasted_code("right-state", input_fn=lambda p: next(answers), out=out)
        == "abc"
    )
    assert out.getvalue().count("does not look like") == 2
    with pytest.raises(LoginError, match="different sign-in attempt"):
        read_pasted_code("right-state", input_fn=lambda p: "abc.wrong-state", out=out)
    with pytest.raises(LoginError, match="No valid code"):
        read_pasted_code("right-state", input_fn=lambda p: "junk", out=out)


def test_paste_after_timeout_is_rejected_before_use():
    now = [0.0]

    def slow_paste(prompt):
        now[0] += 601
        return "abc.right-state"

    with pytest.raises(LoginError, match="timed out"):
        read_pasted_code(
            "right-state", input_fn=slow_paste, out=io.StringIO(), clock=lambda: now[0]
        )
    assert (
        read_pasted_code(
            "right-state",
            input_fn=lambda p: "abc.right-state",
            out=io.StringIO(),
            clock=lambda: now[0],
        )
        == "abc"
    )


def test_remote_session_detection(monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "1.2.3.4 22 5.6.7.8 22")
    assert login_mod.remote_session() is True
    monkeypatch.delenv("SSH_CONNECTION")
    monkeypatch.setattr(login_mod.sys, "platform", "linux")
    monkeypatch.setattr(login_mod, "_is_wsl", lambda: False)
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "BROWSER"):
        monkeypatch.delenv(name, raising=False)
    assert login_mod.remote_session() is True
    monkeypatch.setenv("DISPLAY", ":0")
    assert login_mod.remote_session() is False
