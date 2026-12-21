"""logout, status, the `pty` CLI and parity with `pty-migrate`."""

import io
import json
import os
import subprocess
import sys
from argparse import Namespace

import pytest

from appython.auth import logout, status
from appython.auth.credentials import save_credentials
from pty_cli import auth_cmd
from pty_cli.main import main as pty_main
from sso_fakes import API, API_KEY, DOMAIN, FakeResponse, stored_credentials

REVOKE_URL = f"{DOMAIN}/oauth2/revoke"


# --------------------------------------------------------------------------- logout


def test_logout_revokes_then_deletes(creds_file, http):
    order = []
    http.add(
        "POST",
        REVOKE_URL,
        lambda kw: order.append(creds_file.exists()) or FakeResponse(200, {}),
    )
    result = logout()
    assert result["revoked"] is True and result["signed_out"] is True
    assert order == [True]
    assert http.calls[0][2]["data"] == {
        "token": "refresh-secret",
        "client_id": stored_credentials()["client_id"],
    }
    assert not creds_file.exists()


def test_logout_deletes_even_when_revoke_fails(creds_file, http):
    http.add("POST", REVOKE_URL, FakeResponse(400, {"error": "unsupported_token_type"}))
    result = logout()
    assert result["revoked"] is False and result["signed_out"] is True
    assert "400" in result["warning"]
    assert not creds_file.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_logout_cleans_up_an_insecure_file(creds_file, http):
    os.chmod(creds_file, 0o644)
    http.add("POST", REVOKE_URL, FakeResponse(200, {}))
    assert logout()["signed_out"] is True
    assert REVOKE_URL in http.urls()


def test_logout_when_signed_out(http):
    assert logout()["signed_out"] is False
    assert http.calls == []


# --------------------------------------------------------------------------- status


def test_status_signed_in(creds_file, dev_test_host):
    info = status()
    assert info["auth_mode"] == "sso" and info["signed_in"] is True
    assert info["protect_host"] == API
    assert info["warnings"] == [] and info["error"] is None
    assert API_KEY not in json.dumps(info) and "refresh-secret" not in json.dumps(info)


def test_status_warns_when_shadowed_by_legacy_vars(creds_file, monkeypatch):
    for name in ("DEV_EDITION_EMAIL", "DEV_EDITION_PASSWORD", "DEV_EDITION_API_KEY"):
        monkeypatch.setenv(name, "x")
    info = status()
    assert info["auth_mode"] == "cognito"
    assert any("DEV_EDITION_*" in w for w in info["warnings"])


def test_status_warns_when_shadowed_by_team_edition(creds_file, monkeypatch):
    monkeypatch.setenv("PTY_CP_HOST", "https://protect.team.example.com")
    info = status()
    assert any("Team Edition host" in w for w in info["warnings"])


def test_status_warns_when_expired(dev_test_host):
    save_credentials(stored_credentials(refresh_expires_at="2020-01-01T00:00:00Z"))
    assert any("expired" in w for w in status()["warnings"])


def test_status_reports_disallowed_host(creds_file):
    assert any("not an allowed" in w for w in status()["warnings"])


# --------------------------------------------------------------------------- pty CLI


def test_status_command_exit_codes(capsys, creds_file, dev_test_host):
    assert pty_main(["auth", "status"]) == 0
    out = capsys.readouterr().out
    assert "Source:      SSO sign-in\n" in out
    assert "Auth mode" not in out
    assert "API key:" in out and API_KEY not in out  # masked hint for troubleshooting
    assert "valid for 30 days" in out and "Valid until" not in out


def test_status_command_shows_the_signed_in_account(capsys, creds_file, dev_test_host):
    from appython.auth.credentials import save_credentials
    from sso_fakes import stored_credentials

    save_credentials(stored_credentials(email="dev@example.com"), creds_file)
    pty_main(["auth", "status"])
    out = capsys.readouterr().out
    assert "SSO sign-in: dev@example.com (Google)" in out
    assert "example-sso" not in out


def test_status_command_hides_saved_sso_details_when_not_in_use(
    capsys, creds_file, monkeypatch
):
    for name in ("DEV_EDITION_EMAIL", "DEV_EDITION_PASSWORD", "DEV_EDITION_API_KEY"):
        monkeypatch.setenv(name, "x")
    pty_main(["auth", "status"])
    out = capsys.readouterr().out
    assert "SSO sign-in: " in out and ", not in use" in out
    assert "API key" not in out and "Signed in:" not in out
    assert "Your SSO sign-in is not used" in out


def test_status_command_shows_api_host_only_when_not_the_default(
    capsys, creds_file, dev_test_host, monkeypatch
):
    pty_main(["auth", "status"])
    assert "API host:" in capsys.readouterr().out
    save_credentials(
        stored_credentials(protect_host="https://api.developer-edition.protegrity.com")
    )
    monkeypatch.delenv("DEV_EDITION_HOST", raising=False)
    pty_main(["auth", "status"])
    assert "API host" not in capsys.readouterr().out


def test_status_command_not_signed_in(capsys):
    assert pty_main(["auth", "status"]) == 1
    assert "Run `pty auth login`" in capsys.readouterr().out


def test_status_command_json(capsys, creds_file, dev_test_host):
    pty_main(["auth", "status", "--json"])
    assert json.loads(capsys.readouterr().out)["auth_mode"] == "sso"


def test_logout_command(capsys, http):
    assert pty_main(["auth", "logout"]) == 0
    assert "not signed in" in capsys.readouterr().out


def test_login_command_reports_errors(capsys, monkeypatch):
    from appython import auth

    def fail(**kwargs):
        raise auth.LoginError("boom")

    monkeypatch.setattr(auth, "login", fail)
    assert pty_main(["auth", "login", "--no-browser"]) == 1
    assert "Error: boom" in capsys.readouterr().err


def test_login_command_passes_flags(monkeypatch, capsys):
    from appython import auth

    seen = {}

    def fake_login(**kwargs):
        seen.update(kwargs)
        return {
            "email": "dev@example.com",
            "provider": "google",
            "protect_host": API,
            "api_key_masked": "0zum\u2022\u2022",
            "credentials_file": "/x",
            "refresh_expires_at": "2026-12-03T10:00:00Z",
        }

    monkeypatch.setattr(auth, "login", fake_login)
    assert (
        pty_main(
            ["auth", "login", "--no-browser", "--portal-url", "https://p.example.com"]
        )
        == 0
    )
    assert seen == {"no_browser": True, "portal_url": "https://p.example.com"}
    out = capsys.readouterr().out
    assert "Signed in as dev@example.com with Google." in out
    assert "Sign-in is valid for 30 days" in out
    assert "0zum" not in out and "API key" not in out  # shown only by `pty auth status`
    assert "Environment" not in out and "API host" not in out and "Saved to" not in out
    pty_main(["auth", "login"])
    assert seen["no_browser"] is None


def test_ctrl_c_exits_130(monkeypatch):
    def interrupted(args, out):
        raise KeyboardInterrupt

    monkeypatch.setattr(auth_cmd, "_status", interrupted)
    assert auth_cmd.run(Namespace(auth_command="status", json=False)) == 130


@pytest.mark.parametrize("argv", [[], ["auth"], ["migrate"]])
def test_missing_subcommand_prints_help(argv, capsys):
    assert pty_main(argv) == 1
    assert "usage:" in capsys.readouterr().out


# --------------------------------------------------------------------------- pty migrate == pty-migrate


@pytest.mark.parametrize(
    "argv, runner, attrs",
    [
        (["stats", "--json"], "run_stats", {"json": True}),
        (
            ["create-policy", "--dry-run"],
            "run_create_policy",
            {"ppc_user": None, "_ppc_user_explicit": False},
        ),
        (
            ["create-policy", "--dry-run", "--ppc-user", "admin"],
            "run_create_policy",
            {"ppc_user": "admin", "_ppc_user_explicit": True},
        ),
        (
            ["check", "--sdk", "java", "--ppc-user", "w"],
            "run_check",
            {"sdk": "java", "ppc_user": "w"},
        ),
    ],
)
def test_migrate_parity(monkeypatch, argv, runner, attrs, creds_file, http):
    import pty_migrate.cli as migrate_cli

    seen = []
    monkeypatch.setattr(migrate_cli, runner, lambda args: seen.append(args) or 0)
    monkeypatch.setattr(sys, "argv", ["pty-migrate", *argv])
    assert migrate_cli.main() == 0
    assert pty_main(["migrate", *argv]) == 0

    old, new = seen
    for name, value in attrs.items():
        assert getattr(old, name) == getattr(new, name) == value
    assert {k: v for k, v in vars(old).items() if k != "group"} == {
        k: v for k, v in vars(new).items() if k != "group"
    }
    assert http.calls == []


def test_ppc_user_detection_does_not_read_sys_argv(monkeypatch):
    import pty_migrate.cli as migrate_cli

    seen = []
    monkeypatch.setattr(
        migrate_cli, "run_create_policy", lambda args: seen.append(args) or 0
    )
    monkeypatch.setattr(
        sys, "argv", ["pty", "migrate", "create-policy", "--ppc-user", "admin"]
    )
    pty_main(["migrate", "create-policy"])
    assert seen[0]._ppc_user_explicit is False


def test_import_has_no_side_effects(tmp_path):
    code = (
        "import socket, builtins\n"
        "def no(*a, **k): raise AssertionError('side effect on import')\n"
        "socket.socket.connect = no; builtins.input = no\n"
        "import appython, appython.auth, pty_cli.main, pty_migrate.cli\n"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path), "HOME": str(tmp_path)}
    subprocess.run([sys.executable, "-c", code], check=True, env=env, timeout=60)
    assert not (tmp_path / ".protegrity").exists()
