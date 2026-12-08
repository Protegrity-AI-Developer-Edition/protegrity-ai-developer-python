import json
import os
import stat

import pytest

from appython.auth.credentials import (
    CredentialsError,
    credentials_path,
    delete_credentials,
    load_credentials,
    mask_key,
    save_credentials,
)
from sso_fakes import stored_credentials

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


def test_path_honours_override(tmp_path, monkeypatch):
    monkeypatch.setenv("PTY_CREDENTIALS_FILE", str(tmp_path / "c.json"))
    assert credentials_path() == tmp_path / "c.json"


def test_default_path_is_under_home(monkeypatch, tmp_path):
    monkeypatch.delenv("PTY_CREDENTIALS_FILE")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert credentials_path() == tmp_path / ".protegrity" / "credentials.json"


def test_missing_file_returns_none():
    assert load_credentials() is None


def test_round_trip_adds_schema_version():
    path = save_credentials(stored_credentials())
    data = load_credentials(path)
    assert data["schema_version"] == 1
    assert data["api_key"] == stored_credentials()["api_key"]


@posix_only
def test_file_and_directory_are_owner_only():
    path = save_credentials(stored_credentials())
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


@posix_only
def test_overwrite_is_atomic_and_leaves_no_temp_files(monkeypatch):
    path = save_credentials(stored_credentials(api_key="first-key"))
    real_replace = os.replace

    def failing_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError):
        save_credentials(stored_credentials(api_key="second-key"))
    monkeypatch.setattr(os, "replace", real_replace)
    assert load_credentials(path)["api_key"] == "first-key"
    assert sorted(p.name for p in path.parent.iterdir()) == ["credentials.json"]


@posix_only
def test_group_or_world_readable_file_is_rejected():
    path = save_credentials(stored_credentials())
    os.chmod(path, 0o644)
    with pytest.raises(CredentialsError, match="chmod 600"):
        load_credentials(path)


@pytest.mark.parametrize(
    "content, match",
    [
        ("not json", "Cannot read"),
        ("[]", "not a credentials file"),
        (
            json.dumps({**stored_credentials(), "schema_version": 2}),
            "unsupported schema_version",
        ),
        (
            json.dumps({**stored_credentials(), "schema_version": 1, "api_key": ""}),
            "missing api_key",
        ),
    ],
)
def test_unusable_file_is_an_error(content, match):
    path = credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    if os.name != "nt":
        os.chmod(path, 0o600)
    with pytest.raises(CredentialsError, match=match):
        load_credentials(path)


def test_delete():
    path = save_credentials(stored_credentials())
    assert delete_credentials(path) is True
    assert not path.exists()
    assert delete_credentials(path) is False


def test_mask_key():
    assert mask_key("0zumABCDEFG") == "0zum" + "\u2022" * 8
    assert mask_key("") == ""
    assert mask_key(None) == ""
