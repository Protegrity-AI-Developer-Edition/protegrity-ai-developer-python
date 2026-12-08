import pytest
import requests

from sso_fakes import API_HOST, FakeHttp

_ENV = (
    "PTY_AUTH_MODE",
    "PTY_CP_HOST",
    "PTY_CONFIG_FILE",
    "PTY_STATS",
    "DEV_EDITION_EMAIL",
    "DEV_EDITION_PASSWORD",
    "DEV_EDITION_API_KEY",
    "DEV_EDITION_HOST",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "PTY_PPC_USER",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch, tmp_path):
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PTY_CONFIG_FILE", str(tmp_path / "no-config.yaml"))
    monkeypatch.setenv(
        "PTY_CREDENTIALS_FILE",
        str(tmp_path / "home" / ".protegrity" / "credentials.json"),
    )


@pytest.fixture
def dev_test_host(monkeypatch):
    monkeypatch.setenv("DEV_EDITION_HOST", API_HOST)


@pytest.fixture
def http(monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(requests, "get", fake.get)
    monkeypatch.setattr(requests, "post", fake.post)
    monkeypatch.setattr("appython.service.transport.get", fake.get)
    monkeypatch.setattr("appython.service.transport.post", fake.post)
    return fake


@pytest.fixture
def creds_file():
    from appython.auth.credentials import credentials_path, save_credentials
    from sso_fakes import stored_credentials

    path = credentials_path()
    save_credentials(stored_credentials(), path)
    return path
