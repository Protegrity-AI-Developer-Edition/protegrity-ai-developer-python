"""Credential resolution precedence and usage-stats gating."""

import os

import pytest

from appython.service.config import load_config
from appython.stats.collector import UsageCollector, _stats_enabled
from sso_fakes import API, API_KEY

TE_HOST = "https://protect.team.example.com"
PROD = "https://api.developer-edition.protegrity.com"


def _trio(monkeypatch):
    monkeypatch.setenv("DEV_EDITION_EMAIL", "dev@example.com")
    monkeypatch.setenv("DEV_EDITION_PASSWORD", "pw")
    monkeypatch.setenv("DEV_EDITION_API_KEY", "legacy-key")


def test_no_credentials_means_no_mode():
    cfg = load_config()
    assert cfg["auth_mode"] is None
    assert cfg["sso_credentials"] is None


def test_credentials_file_selects_sso_and_its_host(creds_file):
    cfg = load_config()
    assert cfg["auth_mode"] == "sso"
    assert cfg["protect_host"] == API
    assert cfg["sso_credentials"]["api_key"] == API_KEY


def test_legacy_trio_shadows_sso(creds_file, monkeypatch):
    _trio(monkeypatch)
    cfg = load_config()
    assert cfg["auth_mode"] == "cognito"
    assert cfg["sso_credentials"] is None


@pytest.mark.parametrize(
    "present",
    [
        ("DEV_EDITION_API_KEY",),
        ("DEV_EDITION_EMAIL",),
        ("DEV_EDITION_EMAIL", "DEV_EDITION_API_KEY"),
        ("DEV_EDITION_EMAIL", "DEV_EDITION_PASSWORD"),
    ],
)
def test_partial_trio_is_an_error(present, monkeypatch, creds_file):
    for name in present:
        monkeypatch.setenv(name, "x")
    with pytest.raises(
        EnvironmentError, match="Incomplete Developer Edition credentials"
    ):
        load_config()


def test_team_edition_host_skips_partial_trio_check(monkeypatch):
    monkeypatch.setenv("DEV_EDITION_EMAIL", "dev@example.com")
    monkeypatch.setenv("DEV_EDITION_PASSWORD", "pw")
    monkeypatch.setenv("PTY_CP_HOST", TE_HOST)
    monkeypatch.setenv("AWS_PROFILE", "x")
    assert load_config()["auth_mode"] == "aws_iam"


def test_full_trio_with_team_edition_host_conflicts(monkeypatch):
    _trio(monkeypatch)
    monkeypatch.setenv("PTY_CP_HOST", TE_HOST)
    with pytest.raises(EnvironmentError, match="Conflicting credentials"):
        load_config()


def test_dev_edition_host_alone_is_not_a_credential(creds_file, dev_test_host):
    cfg = load_config()
    assert cfg["auth_mode"] == "sso"
    assert cfg["protect_host"] == API


@pytest.mark.parametrize("mode", [None, "bearer_token", "none"])
def test_team_edition_host_never_uses_sso(creds_file, monkeypatch, mode):
    monkeypatch.setenv("PTY_CP_HOST", TE_HOST)
    if mode:
        monkeypatch.setenv("PTY_AUTH_MODE", mode)
    cfg = load_config()
    assert cfg["auth_mode"] != "sso"
    assert cfg["sso_credentials"] is None
    assert cfg["protect_host"] == TE_HOST


def test_team_edition_host_from_config_file_never_uses_sso(
    creds_file, monkeypatch, tmp_path
):
    config = tmp_path / "config.yaml"
    config.write_text(f"protect_host: {TE_HOST}\n")
    if os.name != "nt":
        os.chmod(config, 0o600)
    monkeypatch.setenv("PTY_CONFIG_FILE", str(config))
    assert load_config()["sso_credentials"] is None


def test_explicit_sso_with_team_edition_host_is_an_error(creds_file, monkeypatch):
    monkeypatch.setenv("PTY_AUTH_MODE", "sso")
    monkeypatch.setenv("PTY_CP_HOST", TE_HOST)
    with pytest.raises(EnvironmentError, match="Team Edition host"):
        load_config()


def test_explicit_sso_without_file_is_an_error(monkeypatch):
    monkeypatch.setenv("PTY_AUTH_MODE", "sso")
    with pytest.raises(EnvironmentError, match="pty auth login"):
        load_config()


def test_explicit_cognito_ignores_sso_file(creds_file, monkeypatch):
    monkeypatch.setenv("PTY_AUTH_MODE", "cognito")
    assert load_config()["sso_credentials"] is None


def test_production_host_override_still_loads_sso(creds_file, monkeypatch):
    monkeypatch.setenv("PTY_CP_HOST", PROD)
    cfg = load_config()
    assert cfg["auth_mode"] == "sso"
    assert cfg["protect_host"] == PROD


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_insecure_file_is_an_error_not_a_silent_skip(creds_file):
    os.chmod(creds_file, 0o644)
    with pytest.raises(EnvironmentError, match="chmod 600"):
        load_config()


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("sso", True),
        ("cognito", True),
        ("aws_iam", False),
        ("bearer_token", False),
        ("mtls", False),
        ("none", False),
    ],
)
def test_stats_follow_the_resolved_mode(mode, expected, monkeypatch):
    monkeypatch.setenv("DEV_EDITION_HOST", "leftover")
    assert _stats_enabled(mode) is expected
    assert UsageCollector("u", auth_mode=mode).enabled is expected


def test_pty_stats_wins(monkeypatch):
    monkeypatch.setenv("PTY_STATS", "false")
    assert _stats_enabled("sso") is False
    monkeypatch.setenv("PTY_STATS", "true")
    assert _stats_enabled("aws_iam") is True


def test_stats_without_mode_fall_back_to_env(monkeypatch):
    assert _stats_enabled() is False
    monkeypatch.setenv("DEV_EDITION_EMAIL", "x")
    assert _stats_enabled() is True
