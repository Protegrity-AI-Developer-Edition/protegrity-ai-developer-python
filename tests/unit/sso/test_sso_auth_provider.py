import threading
import time

import pytest
import requests

from appython.service.auth_provider import SSOAuthProvider, create_auth_provider
from appython.service.config import load_config
from appython.utils.exceptions import InitializationError
from sso_fakes import API, API_KEY, CLIENT_ID, DOMAIN, FakeResponse, id_token

TOKEN_URL = f"{DOMAIN}/oauth2/token"


def _token_ok(expires_in=3600, delay=0.0):
    def respond(kwargs):
        if delay:
            time.sleep(delay)
        return FakeResponse(
            200, {"id_token": id_token(), "access_token": "a", "expires_in": expires_in}
        )

    return respond


def _provider():
    return create_auth_provider(load_config())


def test_refresh_and_headers(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, _token_ok())
    provider = _provider()
    assert isinstance(provider, SSOAuthProvider)
    form = http.calls[0][2]["data"]
    assert form == {
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": "refresh-secret",
    }
    headers = provider.authenticate_request("POST", f"{API}/v1/protect", {}, {})
    assert headers["x-api-key"] == API_KEY
    assert headers["Authorization"] == id_token()
    assert not headers["Authorization"].startswith("Bearer")
    assert len(http.calls) == 1


def test_refresh_is_scheduled_before_expiry(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, _token_ok(expires_in=3600))
    provider = _provider()
    remaining = provider._refresh_at - time.monotonic()
    assert 3600 - 300 - 120 - 1 <= remaining <= 3600 - 300


def test_due_refresh_happens_once_under_concurrency(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, _token_ok(delay=0.05))
    provider = _provider()
    provider._refresh_at = 0.0
    threads = [
        threading.Thread(
            target=provider.authenticate_request, args=("POST", API, {}, {})
        )
        for _ in range(10)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(http.calls) == 2


@pytest.mark.parametrize(
    "error", ["invalid_grant", "unauthorized_client", "invalid_client"]
)
def test_revoked_or_expired_refresh_token(creds_file, dev_test_host, http, error):
    http.add("POST", TOKEN_URL, FakeResponse(400, {"error": error}))
    with pytest.raises(InitializationError) as exc:
        _provider()
    assert "Your sign-in expired. Run `pty auth login`." in str(exc.value)


def test_other_token_errors_are_reported(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, FakeResponse(500, None))
    with pytest.raises(InitializationError, match="Could not refresh your sign-in"):
        _provider()


def test_stored_host_must_be_allowlisted(creds_file, http):
    # DEV_EDITION_HOST is not set, so the non-production API host is not allowed.
    with pytest.raises(InitializationError, match="not an allowed"):
        _provider()
    assert http.calls == []


def test_explicit_sso_with_team_edition_host_sends_nothing(
    creds_file, dev_test_host, http, monkeypatch
):
    monkeypatch.setenv("PTY_AUTH_MODE", "sso")
    monkeypatch.setenv("PTY_CP_HOST", "https://protect.team.example.com")
    with pytest.raises(EnvironmentError):
        _provider()
    assert http.calls == []


def test_configured_host_must_match_signed_in_host(
    creds_file, dev_test_host, http, monkeypatch
):
    monkeypatch.setenv("PTY_CP_HOST", "https://api.developer-edition.protegrity.com")
    with pytest.raises(InitializationError, match="Unset PTY_CP_HOST"):
        _provider()
    assert http.calls == []


def test_provider_without_credentials():
    with pytest.raises(InitializationError, match="pty auth login"):
        SSOAuthProvider({"protect_host": API}).initialize()


def test_sessions_share_one_signed_in_provider(creds_file, dev_test_host, http, monkeypatch):
    from appython import Protector

    monkeypatch.setenv("PTY_STATS", "false")
    http.add("POST", TOKEN_URL, _token_ok())
    protector = Protector()
    sessions = [protector.create_session("superuser") for _ in range(10)]
    assert len(http.calls) == 1
    assert all(s._auth_provider is sessions[0]._auth_provider for s in sessions)


def test_failed_refresh_is_not_retried_for_30_seconds(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, FakeResponse(403, None))
    for _ in range(10):
        with pytest.raises(InitializationError, match="returned 403"):
            _provider()
    assert len(http.calls) == 1

    token, message, retry_at = SSOAuthProvider._last_failure
    assert retry_at - time.monotonic() > 25
    SSOAuthProvider._last_failure = (token, message, time.monotonic() - 1)
    with pytest.raises(InitializationError, match="returned 403"):
        _provider()
    assert len(http.calls) == 2


def test_new_sign_in_is_not_held_back_by_an_earlier_failure(creds_file, dev_test_host, http):
    http.add("POST", TOKEN_URL, FakeResponse(403, None))
    with pytest.raises(InitializationError):
        _provider()
    SSOAuthProvider._last_failure = ("an-older-refresh-token",) + SSOAuthProvider._last_failure[1:]
    http.add("POST", TOKEN_URL, _token_ok())
    assert isinstance(_provider(), SSOAuthProvider)
    assert len(http.calls) == 2


def test_session_sends_sso_headers_and_never_writes_the_file(
    creds_file, dev_test_host, http, monkeypatch
):
    from appython import Protector
    from appython.service.payload_builder import get_base_url
    from appython.service.request_handler import RequestHandler

    monkeypatch.setenv("PTY_STATS", "false")
    http.add("POST", TOKEN_URL, _token_ok())
    before = creds_file.read_bytes(), creds_file.stat().st_mtime_ns

    def no_writes(*a, **k):
        raise AssertionError("the SDK must not write the credentials file")

    monkeypatch.setattr("appython.auth.credentials.save_credentials", no_writes)
    sent = {}

    def fake_post(self, url, json=None, headers=None, **kwargs):
        sent.update(url=url, headers=headers)
        return FakeResponse(200, {})

    monkeypatch.setattr(requests.Session, "post", fake_post)

    session = Protector().create_session("superuser")
    session._auth_provider._refresh_at = 0.0
    url = get_base_url("protect", session._config)
    RequestHandler.send_request({}, url, session._auth_provider, session._config)

    assert sent["url"] == f"{API}/v1/protect"
    assert sent["headers"]["x-api-key"] == API_KEY
    assert sent["headers"]["Authorization"] == id_token()
    assert len(http.calls) == 2
    assert (creds_file.read_bytes(), creds_file.stat().st_mtime_ns) == before


SIGNED_IN = 1_900_000_000.0
FORBIDDEN = {"message": "Forbidden"}


def _new_key_provider(obtained_at="2030-03-17T17:46:40Z", now=SIGNED_IN):
    from sso_fakes import stored_credentials

    provider = SSOAuthProvider(
        {"sso_credentials": stored_credentials(obtained_at=obtained_at), "protect_host": API}
    )
    clock = {"now": now}
    provider._clock = lambda: clock["now"]
    provider._activation_deadline = provider._key_activation_deadline()
    provider._jwt_token = id_token()
    provider._refresh_at = float("inf")
    return provider, clock


def _send(provider, clock, responses, monkeypatch):
    from appython.service import request_handler

    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(request_handler, "_sleep", fake_sleep)
    monkeypatch.setattr(requests.Session, "post", lambda self, url, **kw: responses.pop(0))
    response = request_handler.RequestHandler.send_request({}, f"{API}/v1/protect", provider, {})
    return response, sleeps


def test_new_api_key_403_is_retried_until_it_works(monkeypatch, capsys):
    provider, clock = _new_key_provider(now=SIGNED_IN + 10)
    responses = [FakeResponse(403, FORBIDDEN), FakeResponse(403, FORBIDDEN), FakeResponse(200, {})]
    response, sleeps = _send(provider, clock, responses, monkeypatch)
    assert response.status_code == 200
    assert sleeps == [5, 5]
    assert capsys.readouterr().err.count("API key is being activated") == 1


def test_new_api_key_retry_stops_at_the_activation_deadline(monkeypatch):
    provider, clock = _new_key_provider(now=SIGNED_IN + 100)
    responses = [FakeResponse(403, FORBIDDEN) for _ in range(10)]
    response, sleeps = _send(provider, clock, responses, monkeypatch)
    assert response.status_code == 403
    assert sleeps == [5, 5, 5, 5]
    assert clock["now"] == SIGNED_IN + 120


@pytest.mark.parametrize(
    "obtained_at, now, status, body",
    [
        ("2030-03-17T17:46:40Z", SIGNED_IN + 121, 403, FORBIDDEN),
        ("2030-03-17T17:46:40Z", SIGNED_IN, 403, {"Message": "User is not authorized"}),
        ("2030-03-17T17:46:40Z", SIGNED_IN, 401, {"message": "Unauthorized"}),
        ("2030-03-17T17:46:40Z", SIGNED_IN, 403, None),
        ("not-a-date", SIGNED_IN, 403, FORBIDDEN),
    ],
    ids=["after-window", "authorizer-403", "401", "non-json-403", "bad-obtained-at"],
)
def test_other_failures_are_not_retried(obtained_at, now, status, body):
    provider, _ = _new_key_provider(obtained_at=obtained_at, now=now)
    assert provider.retry_delay(FakeResponse(status, body)) is None


def test_future_sign_in_time_waits_at_most_the_window():
    provider, _ = _new_key_provider(obtained_at="2031-01-01T00:00:00Z")
    assert provider._activation_deadline == SIGNED_IN + 120
