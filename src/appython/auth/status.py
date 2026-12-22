"""``pty auth status``: which credentials the SDK will use, and whether SSO is shadowed."""

import os
from datetime import datetime, timezone

from appython.auth.credentials import (
    CredentialsError,
    credentials_path,
    load_credentials,
    mask_key,
)


def _parse_utc(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def _source(mode, file_config):
    if os.getenv("PTY_AUTH_MODE"):
        return f"PTY_AUTH_MODE={os.getenv('PTY_AUTH_MODE')}"
    if file_config.get("auth_mode"):
        return f"config file (auth_mode: {file_config['auth_mode']})"
    if mode == "cognito":
        return "DEV_EDITION_* environment variables"
    if mode == "sso":
        return "SSO sign-in"
    if mode:
        return f"Team Edition ({mode})"
    return "none"


def _sso_warning(creds, cfg, file_config, source):
    """Return why the stored SSO sign-in is unused or mismatched, or None."""
    from appython.service import config as config_mod

    mode = cfg.get("auth_mode")
    if mode != "sso":
        if mode == "cognito":
            by = "the DEV_EDITION_* environment variables"
        elif config_mod._team_edition_host(file_config):
            by = f"the Team Edition host {config_mod._team_edition_host(file_config)}"
        else:
            by = source
        return f"Your SSO sign-in is not used: {by} take precedence. Unset them to use SSO."
    if not cfg.get("protect_host"):
        return None
    stored = config_mod.de_base_url(creds["protect_host"])
    if not stored:
        return (
            f"The signed-in host {creds['protect_host']} is not an allowed Developer Edition host. "
            "For a test environment, set DEV_EDITION_HOST to that host."
        )
    if config_mod.de_base_url(cfg["protect_host"]) != stored:
        return f"PTY_CP_HOST ({cfg['protect_host']}) does not match the signed-in host {stored}."
    return None


def status():
    """Describe the active credential source.

    Returns:
        dict: source, auth_mode, protect_host, credentials_file, signed_in,
        email, provider, api_key_masked, obtained_at, refresh_expires_at,
        warnings (list of str) and error (str or None). Never contains secrets.
    """
    from appython.service import config as config_mod

    path = credentials_path()
    info = {
        "source": "none",
        "auth_mode": None,
        "protect_host": None,
        "credentials_file": str(path),
        "signed_in": False,
        "email": None,
        "provider": None,
        "api_key_masked": None,
        "obtained_at": None,
        "refresh_expires_at": None,
        "warnings": [],
        "error": None,
    }

    creds = None
    try:
        creds = load_credentials(path)
    except CredentialsError as e:
        info["warnings"].append(str(e))
    if creds:
        info.update(
            signed_in=True,
            email=creds.get("email"),
            provider=creds["provider"],
            api_key_masked=mask_key(creds["api_key"]),
            obtained_at=creds["obtained_at"],
            refresh_expires_at=creds["refresh_expires_at"],
        )
        expires = _parse_utc(creds["refresh_expires_at"])
        if expires and expires <= datetime.now(timezone.utc):
            info["warnings"].append("Your sign-in has expired. Run `pty auth login`.")

    file_config = config_mod._load_file_config()
    try:
        cfg = config_mod.load_config()
    except Exception as e:
        info["error"] = str(e)
        return info

    mode = cfg.get("auth_mode")
    info["auth_mode"] = mode
    info["protect_host"] = cfg.get("protect_host")
    info["source"] = _source(mode, file_config)

    if creds:
        warning = _sso_warning(creds, cfg, file_config, info["source"])
        if warning:
            info["warnings"].append(warning)
    return info
