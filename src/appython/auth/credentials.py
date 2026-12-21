"""
SSO credential store: ``~/.protegrity/credentials.json`` (or ``PTY_CREDENTIALS_FILE``).

The file format is shared with the Java SDK. Only ``pty auth login`` / ``logout``
write it; the SDK only reads it.
"""

import json
import os
import stat
import tempfile
from pathlib import Path

SCHEMA_VERSION = 1

REQUIRED_FIELDS = (
    "cognito_domain",
    "client_id",
    "protect_host",
    "provider",
    "refresh_token",
    "api_key",
    "obtained_at",
    "refresh_expires_at",
)


class CredentialsError(Exception):
    """The credentials file exists but cannot be used."""


def credentials_path():
    """Return the credentials file path (``PTY_CREDENTIALS_FILE`` overrides the default)."""
    custom = os.getenv("PTY_CREDENTIALS_FILE")
    if custom:
        return Path(custom).expanduser()
    return Path.home() / ".protegrity" / "credentials.json"


def _is_owner_only(path):
    if os.name == "nt":
        # No POSIX bits on Windows; rely on the per-user ACL of %USERPROFILE%.
        return True
    return (os.stat(path).st_mode & (stat.S_IRWXG | stat.S_IRWXO)) == 0


def load_credentials(path=None):
    """Read and validate the credentials file.

    Returns:
        dict or None: The credentials, or None if the file does not exist.

    Raises:
        CredentialsError: If the file is insecure, unreadable or not a supported version.
    """
    path = Path(path) if path else credentials_path()
    if not path.is_file():
        return None
    if not _is_owner_only(path):
        raise CredentialsError(
            f"Refusing to read {path}: it is readable by other users. "
            f"Run: chmod 600 {path}"
        )
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise CredentialsError(
            f"Cannot read {path}: {e}. Run `pty auth login` to sign in again."
        ) from None
    if not isinstance(data, dict):
        raise CredentialsError(
            f"{path} is not a credentials file. Run `pty auth login`."
        )
    if data.get("schema_version") != SCHEMA_VERSION:
        raise CredentialsError(
            f"{path} has an unsupported schema_version "
            f"({data.get('schema_version')!r}). Upgrade the SDK or run `pty auth login`."
        )
    missing = [
        k for k in REQUIRED_FIELDS if not isinstance(data.get(k), str) or not data[k]
    ]
    if missing:
        raise CredentialsError(
            f"{path} is missing {', '.join(missing)}. Run `pty auth login`."
        )
    return data


def save_credentials(data, path=None):
    """Atomically write the credentials file with owner-only permissions."""
    path = Path(path) if path else credentials_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {"schema_version": SCHEMA_VERSION}
    payload.update({k: v for k, v in data.items() if k != "schema_version"})
    fd, tmp = tempfile.mkstemp(prefix=".credentials-", suffix=".tmp", dir=path.parent)
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def delete_credentials(path=None):
    """Delete the credentials file. Returns True if a file was removed."""
    path = Path(path) if path else credentials_path()
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False


def mask_key(value):
    """Show the first 4 characters of a secret and hide the rest."""
    if not value:
        return ""
    return value[:4] + "\u2022" * 8
