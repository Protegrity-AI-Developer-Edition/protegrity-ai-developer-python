"""Edge cases of `pty auth login`/`logout`: network failures, environment detection and token parsing."""

import base64
import importlib
import io
import json
import socket

import pytest
import requests

from appython.auth.credentials import credentials_path, load_credentials
from appython.auth.login import (
    LoginError,
    bind_loopback,
    login,
    logout,
    read_pasted_code,
)
from appython.auth.tokens import (
    TokenEndpointError,
    jwt_claims,
    provider_from_claims,
    token_request,
)
from sso_fakes import API, DOMAIN, PORTAL, FakeResponse, discovery, happy_routes

login_mod = importlib.import_module("appython.auth.login")

REVOKE_URL = f"{DOMAIN}/oauth2/revoke"


def offline(_kwargs):
    raise requests.ConnectionError("network down")


@pytest.fixture
def portal(monkeypatch, dev_test_host):
    monkeypatch.setenv("PTY_DE_PORTAL_URL", PORTAL)
    monkeypatch.setattr(login_mod.time, "sleep", lambda s: None)


def paste_from(out):
    def answer(_prompt):
        state = out.getvalue().split("state=")[1].split("&")[0].split()[0]
        return f"auth-code.{state}"

    return answer


# --------------------------------------------------------------------------- network failures


def test_unreachable_portal_names_the_portal(portal, http):
    http.add("GET", f"{PORTAL}/cli/config.json", offline)
    with pytest.raises(LoginError, match=f"Could not reach {PORTAL}"):
        login(
            no_browser=True,
            input_fn=lambda p: pytest.fail("prompted"),
            out=io.StringIO(),
        )


def test_unreachable_api_suggests_network_or_proxy_and_saves_nothing(portal, http):
    happy_routes(http)
    http.add("POST", f"{API}/v1/account/provision", offline)
    out = io.StringIO()
    with pytest.raises(LoginError, match="Check your network or proxy settings"):
        login(no_browser=True, input_fn=paste_from(out), out=out)
    assert not credentials_path().exists()


@pytest.mark.parametrize("body", [None, ["not", "a", "dict"]])
def test_provision_error_without_a_json_object_is_reported(portal, http, body):
    happy_routes(http)
    http.add("POST", f"{API}/v1/account/provision", FakeResponse(502, body))
    out = io.StringIO()
    with pytest.raises(LoginError):
        login(no_browser=True, input_fn=paste_from(out), out=out)
    assert not credentials_path().exists()


def test_a_browser_that_fails_to_open_still_prints_the_link(portal, http, monkeypatch):
    happy_routes(http)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    http.add(
        "GET",
        f"{PORTAL}/cli/config.json",
        FakeResponse(200, discovery(loopback_ports=[port])),
    )

    def broken_browser(_url):
        raise OSError("no browser")

    def stop_waiting(self, state, timeout=None):
        raise LoginError("stopped")

    monkeypatch.setattr(login_mod.LoopbackReceiver, "wait", stop_waiting)
    out = io.StringIO()
    with pytest.raises(LoginError, match="stopped"):
        login(no_browser=False, open_browser=broken_browser, out=out)
    assert "/cli/start?" in out.getvalue()


def test_closed_input_is_reported_as_no_code():
    def closed(_prompt):
        raise EOFError

    with pytest.raises(LoginError, match="No code was entered"):
        read_pasted_code("state", input_fn=closed, out=io.StringIO())


# --------------------------------------------------------------------------- logout


def test_logout_without_network_still_signs_out_with_a_warning(creds_file, http):
    http.add("POST", REVOKE_URL, offline)
    result = logout()
    assert result["signed_out"] is True and result["revoked"] is False
    assert "Could not reach the sign-in service" in result["warning"]
    assert not creds_file.exists()


def test_logout_revokes_from_a_damaged_but_readable_file(creds_file, http):
    data = json.loads(creds_file.read_text())
    del data["api_key"]
    creds_file.write_text(json.dumps(data))
    http.add("POST", REVOKE_URL, FakeResponse(200, {}))
    result = logout()
    assert result["revoked"] is True and result["signed_out"] is True


def test_logout_deletes_an_unreadable_file_without_revoking(creds_file, http):
    creds_file.write_text("{not json")
    result = logout()
    assert result == {
        "credentials_file": str(creds_file),
        "signed_out": True,
        "revoked": False,
        "warning": None,
    }
    assert http.calls == []
    assert load_credentials() is None


# --------------------------------------------------------------------------- environment detection


@pytest.fixture
def desktop_linux(monkeypatch):
    for name in (
        "SSH_CONNECTION",
        "SSH_TTY",
        "CODESPACES",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "BROWSER",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delitem(login_mod.sys.modules, "google.colab", raising=False)
    monkeypatch.setattr(login_mod.sys, "platform", "linux")
    monkeypatch.setattr(login_mod, "_is_wsl", lambda: False)
    monkeypatch.setenv("DISPLAY", ":0")
    return monkeypatch


@pytest.mark.parametrize("name", ["SSH_TTY", "CODESPACES"])
def test_ssh_and_codespaces_use_copy_paste(desktop_linux, name):
    desktop_linux.setenv(name, "1")
    assert login_mod.remote_session() is True


def test_colab_uses_copy_paste(desktop_linux):
    desktop_linux.setitem(login_mod.sys.modules, "google.colab", object())
    assert login_mod.remote_session() is True


@pytest.mark.parametrize("name", ["WAYLAND_DISPLAY", "BROWSER"])
def test_wayland_or_a_browser_command_counts_as_a_display(desktop_linux, name):
    desktop_linux.delenv("DISPLAY")
    desktop_linux.setenv(name, "x")
    assert login_mod.remote_session() is False


def test_wsl_without_display_uses_the_windows_browser(desktop_linux):
    desktop_linux.delenv("DISPLAY")
    desktop_linux.setattr(login_mod, "_is_wsl", lambda: True)
    assert login_mod.remote_session() is False


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_windows_and_macos_without_display_variables_use_the_browser(
    desktop_linux, platform
):
    desktop_linux.delenv("DISPLAY")
    desktop_linux.setattr(login_mod.sys, "platform", platform)
    assert login_mod.remote_session() is False


@pytest.mark.parametrize(
    "content,expected",
    [
        ("Linux version 5.15.0-microsoft-standard-WSL2", True),
        ("Linux version 6.1.0-generic", False),
        (None, False),
    ],
)
def test_wsl_detection_reads_proc_version(monkeypatch, content, expected):
    def fake_open(path, *args, **kwargs):
        assert path == "/proc/version"
        if content is None:
            raise FileNotFoundError(path)
        return io.StringIO(content)

    monkeypatch.setattr(login_mod, "open", fake_open, raising=False)
    assert login_mod._is_wsl() is expected


def test_loopback_binds_ipv4_only_when_ipv6_is_unavailable(monkeypatch):
    monkeypatch.setattr(login_mod.socket, "has_ipv6", False)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    bound, socks = bind_loopback([port])
    try:
        assert bound == port
        assert [s.family for s in socks] == [socket.AF_INET]
    finally:
        for s in socks:
            s.close()


# --------------------------------------------------------------------------- token helpers


def test_token_request_reports_network_errors(http):
    http.add("POST", f"{DOMAIN}/oauth2/token", offline)
    with pytest.raises(TokenEndpointError, match="Could not reach") as err:
        token_request(DOMAIN, {})
    assert err.value.error is None and err.value.status is None


@pytest.mark.parametrize(
    "response,error",
    [
        (FakeResponse(400, {"error": "invalid_grant"}), "invalid_grant"),
        (FakeResponse(500, None), None),
        (FakeResponse(200, ["not", "a", "dict"]), None),
    ],
)
def test_token_request_rejects_errors_and_non_objects(http, response, error):
    http.add("POST", f"{DOMAIN}/oauth2/token", response)
    with pytest.raises(TokenEndpointError) as err:
        token_request(DOMAIN + "/", {})
    assert err.value.error == error
    assert err.value.status == response.status_code


def _jwt(payload):
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"h.{body}.s"


@pytest.mark.parametrize(
    "token", [None, "", "only-one-part", "h.!!!.s", _jwt(["a", "list"])]
)
def test_unreadable_jwts_have_no_claims(token):
    assert jwt_claims(token) == {}


def test_jwt_claims_handle_missing_padding():
    assert jwt_claims(_jwt({"email": "a@b.co"})) == {"email": "a@b.co"}


@pytest.mark.parametrize(
    "identities,expected",
    [
        (json.dumps([{"providerName": "GitHub"}]), "github"),
        ([{"providerName": "Google"}], "google"),
        ([{"providerName": "SAML-Corp"}], "saml-corp"),
        ([{"providerName": ""}], "unknown"),
        ("{not json", "unknown"),
        ([], "unknown"),
        (None, "unknown"),
    ],
)
def test_provider_from_claims(identities, expected):
    assert provider_from_claims({"identities": identities}) == expected


# --------------------------------------------------------------------------- status


def test_status_of_a_damaged_credentials_file_warns_and_is_signed_out(
    creds_file, dev_test_host
):
    from appython.auth import status

    creds_file.write_text("{not json")
    info = status()
    assert info["signed_in"] is False
    assert "pty auth login" in info["warnings"][0]


def test_status_reports_a_configuration_error(creds_file, monkeypatch):
    from appython.auth import status

    monkeypatch.setenv("PTY_AUTH_MODE", "aws_iam")
    info = status()
    assert info["signed_in"] is True
    assert "PTY_CP_HOST" in info["error"]
    assert info["source"] == "none"


def test_status_names_an_explicit_auth_mode_as_the_source(creds_file, monkeypatch):
    from appython.auth import status

    monkeypatch.setenv("PTY_AUTH_MODE", "aws_iam")
    monkeypatch.setenv("PTY_CP_HOST", "https://protect.team.example.com")
    info = status()
    assert info["source"] == "PTY_AUTH_MODE=aws_iam"
    assert any("not used" in w for w in info["warnings"])


def test_status_ignores_an_unparseable_expiry(dev_test_host):
    from appython.auth import status
    from appython.auth.credentials import save_credentials
    from sso_fakes import stored_credentials

    save_credentials(stored_credentials(refresh_expires_at="someday"))
    assert status()["warnings"] == []
