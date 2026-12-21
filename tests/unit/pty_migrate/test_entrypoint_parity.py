"""`pty migrate …` and `pty-migrate …` must behave identically.

Runs both real entry points as subprocesses with an isolated HOME and no PPC/SDK
environment, then compares exit code, stdout and stderr (program name normalized).
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.migration

_SRC_DIR = str(Path(__file__).resolve().parents[3] / "src")

LEGACY = [sys.executable, "-m", "pty_migrate.cli"]
UNIFIED = [sys.executable, "-m", "pty_cli.main", "migrate"]

STATS = {
    "schema_version": "1.0",
    "collected_since": "2025-06-01T00:00:00Z",
    "last_updated": "2025-06-10T12:00:00Z",
    "sdk": "appython",
    "sdk_version": "1.2.1",
    "data_elements": {
        "SSN": {
            "protect_count": 100,
            "unprotect_count": 50,
            "reprotect_source_count": 5,
            "reprotect_target_count": 0,
            "first_used": "2025-06-01",
            "last_used": "2025-06-10",
        }
    },
    "policy_users": {
        "alice": {
            "session_count": 10,
            "first_used": "2025-06-01",
            "last_used": "2025-06-10",
        }
    },
}


@pytest.fixture
def isolated_env(tmp_path):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PTY_", "DEV_EDITION_", "PROTEGRITY_"))
    }
    home = tmp_path / "home"
    home.mkdir()
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        PYTHONPATH=_SRC_DIR + os.pathsep + env.get("PYTHONPATH", ""),
        PYTHONIOENCODING="utf-8",
        COLUMNS="100",
    )
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps(STATS))
    return env, str(stats)


def _run(cmd, argv, env, cwd):
    proc = subprocess.run(
        cmd + argv, env=env, cwd=cwd, capture_output=True, text=True, timeout=60
    )
    norm = lambda s: s.replace("pty migrate", "pty-migrate")
    return proc.returncode, norm(proc.stdout), norm(proc.stderr)


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--help"],
        ["bogus"],
        ["stats", "--help"],
        ["check", "--help"],
        ["create-policy", "--help"],
        ["stats"],
        ["stats", "--json"],
        ["stats", "--stats-file", "{stats}"],
        ["stats", "--stats-file", "{stats}", "--json"],
        ["create-policy", "--dry-run"],
        ["create-policy", "--dry-run", "--stats-file", "{stats}"],
        ["create-policy", "--dry-run", "--full", "--ppc-user", "admin"],
        ["check", "--sdk", "bogus"],
    ],
    ids=lambda argv: " ".join(argv) or "no-args",
)
def test_pty_migrate_and_pty_migrate_subcommand_match(isolated_env, tmp_path, argv):
    env, stats = isolated_env
    argv = [a.replace("{stats}", stats) for a in argv]

    legacy = _run(LEGACY, argv, env, tmp_path)
    unified = _run(UNIFIED, argv, env, tmp_path)

    assert unified == legacy
    assert "Traceback" not in legacy[2]
