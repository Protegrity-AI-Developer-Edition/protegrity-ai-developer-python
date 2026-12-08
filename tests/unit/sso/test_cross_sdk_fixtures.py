"""Cross-SDK auth resolution fixtures.

Runs every case in ``tests/cross_sdk/cases.json``. The Java SDK runs the same
file, so both SDKs pick the same auth mode or raise the same error for the same
credentials file and environment. See ``tests/cross_sdk/README.md``.

Run one case: ``pytest tests/unit/sso/test_cross_sdk_fixtures.py -k <case id>``.
"""

import json
import os
from pathlib import Path

import pytest

from appython.service.auth_provider import create_auth_provider
from appython.service.config import load_config
from appython.utils.exceptions import InitializationError
from sso_fakes import FakeResponse

CASES_FILE = Path(__file__).resolve().parents[2] / "cross_sdk" / "cases.json"
SUPPORTED_FORMAT_VERSION = 1
_ENV_PREFIXES = ("PTY_", "DEV_EDITION_", "AWS_")
_KEEP_ENV = ("PTY_STATS_FILE",)

_DOC = json.loads(CASES_FILE.read_text(encoding="utf-8"))
_CASES = _DOC["cases"]


def test_fixture_file_format():
    assert _DOC["format_version"] == SUPPORTED_FORMAT_VERSION
    ids = [case["id"] for case in _CASES]
    assert len(ids) == len(set(ids)), "case ids must be unique"
    for case in _CASES:
        expect = case["expect"]
        assert ("mode" in expect) != ("error" in expect), case["id"]


def _credentials_text(spec):
    if "raw" in spec:
        return spec["raw"]
    data = dict(_DOC["base_credentials"])
    data.update(spec.get("set", {}))
    for key in spec.get("remove", []):
        data.pop(key, None)
    return json.dumps(data, indent=2) + "\n"


def _write_private(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, mode)


def _setup(case, tmp_path, monkeypatch, http):
    for name in list(os.environ):
        if name.startswith(_ENV_PREFIXES) and name not in _KEEP_ENV:
            monkeypatch.delenv(name, raising=False)

    creds_path = tmp_path / "home" / ".protegrity" / "credentials.json"
    config_path = tmp_path / "home" / ".protegrity" / "config.yaml"
    monkeypatch.setenv("PTY_CREDENTIALS_FILE", str(creds_path))
    monkeypatch.setenv("PTY_CONFIG_FILE", str(config_path))
    for name, value in case.get("env", {}).items():
        monkeypatch.setenv(name, value)

    if "credentials" in case:
        mode = int(case.get("credentials_file_mode", "0600"), 8)
        _write_private(creds_path, _credentials_text(case["credentials"]), mode)
    if "config_file" in case:
        _write_private(config_path, case["config_file"])

    token = case.get("token_response", _DOC["default_token_response"])
    domain = _DOC["base_credentials"]["cognito_domain"]
    http.add(
        "POST",
        f"{domain}/oauth2/token",
        FakeResponse(token["status"], token.get("body")),
    )


def _resolve():
    """Resolve the auth mode the way ``Protector`` does, without protect calls."""
    config = load_config()
    mode = config["auth_mode"]
    # sso (and "no mode") are fully checked by the provider; other providers
    # would contact a real service, so only their selection is compared.
    if mode in (None, "sso"):
        create_auth_provider(config)
    return mode, config["protect_host"]


@pytest.mark.parametrize("case", _CASES, ids=[case["id"] for case in _CASES])
def test_cross_sdk_case(case, tmp_path, monkeypatch, http):
    if case.get("posix_only") and os.name == "nt":
        pytest.skip("POSIX file permissions")
    _setup(case, tmp_path, monkeypatch, http)
    expect = case["expect"]

    if "error" in expect:
        with pytest.raises((EnvironmentError, InitializationError)) as info:
            _resolve()
        message = str(info.value)
        for fragment in expect["error"]:
            assert fragment in message
        return

    mode, protect_host = _resolve()
    assert mode == expect["mode"]
    if "protect_host" in expect:
        assert protect_host == expect["protect_host"]
