import atexit
import os
import shutil
import tempfile

import pytest


def pytest_configure(config):
    # Usage stats are flushed by atexit handlers after per-test monkeypatching has
    # been undone, so the override must live for the whole process. This cleanup is
    # registered before any collector handler, so it runs after them (LIFO).
    stats_dir = tempfile.mkdtemp(prefix="pty-test-stats-")
    os.environ["PTY_STATS_FILE"] = os.path.join(stats_dir, "usage_stats.json")
    atexit.register(shutil.rmtree, stats_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def _isolate_sso_credentials(tmp_path, monkeypatch):
    """Never let a developer's real ~/.protegrity/credentials.json change test results."""
    monkeypatch.setenv(
        "PTY_CREDENTIALS_FILE", str(tmp_path / "no-such-credentials.json")
    )
    for name in ("PTY_DE_PORTAL_URL", "SSH_CONNECTION", "SSH_TTY", "CODESPACES"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _reset_sso_state():
    """The SSO provider and its last refresh failure are shared per process."""
    from appython.service.auth_provider import _reset_sso_state

    _reset_sso_state()
    yield
    _reset_sso_state()
