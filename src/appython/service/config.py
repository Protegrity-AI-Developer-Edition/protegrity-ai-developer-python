"""
SDK configuration loader.

Resolution order (highest priority wins):
1. Environment variables (PTY_*, DEV_EDITION_*, AWS_*)
2. Config file (~/.protegrity/config.yaml or PTY_CONFIG_FILE path)
3. Built-in defaults
"""

import os
import stat
import sys
from pathlib import Path
from urllib.parse import urlsplit

_DEFAULTS = {
    "version": "1",
    "request_timeout": "30",
    "max_retries": "3",
}

# Legacy DE host
_DE_HOST = "api.developer-edition.protegrity.com"

_LEGACY_TRIO = ("DEV_EDITION_EMAIL", "DEV_EDITION_PASSWORD", "DEV_EDITION_API_KEY")

# Keys that hold secrets-at-rest. Dropped from file_config if the file is
# group/world readable (POSIX). Mirrors `~/.pgpass` behavior.
_SECRET_FILE_KEYS = ("static_token", "client_secret")


def _file_is_secure(path):
    """True if `path` is readable only by the owner (mode & 077 == 0).

    On Windows we can't check POSIX bits, so we trust the filesystem ACL.
    """
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    if os.name == "nt":
        return True
    return (mode & (stat.S_IRWXG | stat.S_IRWXO)) == 0


def _load_file_config():
    """Load optional YAML config file. Returns empty dict if not found or yaml unavailable.

    Secret-bearing keys (see `_SECRET_FILE_KEYS`) are dropped with a stderr
    warning if the file is group/world readable. Non-secret keys are still
    returned so the rest of the SDK config keeps working.
    """
    config_path = os.getenv(
        "PTY_CONFIG_FILE", str(Path.home() / ".protegrity" / "config.yaml")
    )
    if not Path(config_path).is_file():
        return {}
    try:
        import yaml

        with open(config_path) as f:
            cfg = yaml.safe_load(f) or {}
    except ImportError:
        return {}

    if not _file_is_secure(config_path):
        for k in _SECRET_FILE_KEYS:
            if k in cfg:
                print(
                    f"  ⚠ Refusing to read '{k}' from {config_path}: file is "
                    f"group/world readable. Run: chmod 600 {config_path}",
                    file=sys.stderr,
                )
                cfg.pop(k, None)
    return cfg


def _host_of(value):
    value = (value or "").strip()
    if "://" not in value:
        value = "https://" + value
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def de_allowed_hosts():
    """Developer Edition hosts the SDK may send SSO credentials to.

    The production host, plus DEV_EDITION_HOST when set (non-production environments).
    """
    hosts = {_DE_HOST}
    extra = _host_of(os.getenv("DEV_EDITION_HOST"))
    if extra:
        hosts.add(extra)
    return hosts


def is_de_host(value):
    """True if the host of `value` (a URL or bare host name) is a Developer Edition host."""
    return bool(value) and _host_of(value) in de_allowed_hosts()


def de_base_url(value):
    """Return ``https://<host>`` if `value` is a bare https origin on an allowlisted host, else None."""
    try:
        parts = urlsplit((value or "").strip())
        port = parts.port
    except ValueError:
        return None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or port is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        return None
    host = parts.hostname.lower()
    return f"https://{host}" if host in de_allowed_hosts() else None


def _resolve(env_var, file_config, file_key, default=None):
    """Resolve a config value: env > file > default."""
    return os.getenv(env_var) or file_config.get(file_key) or _DEFAULTS.get(file_key) or default


def _detect_auth_mode():
    """Auto-detect auth mode from environment when PTY_AUTH_MODE is not set."""
    # The full legacy DE trio selects cognito (a partial trio is rejected by _check_legacy_trio)
    if all(os.getenv(k) for k in _LEGACY_TRIO):
        return "cognito"

    # If PTY_CP_HOST is set, try to detect further
    if os.getenv("PTY_CP_HOST"):
        # Check for AWS credentials
        if (
            os.getenv("AWS_ACCESS_KEY_ID")
            or os.getenv("AWS_PROFILE")
            or os.getenv("AWS_SESSION_TOKEN")
        ):
            return "aws_iam"

    return None


def _check_legacy_trio():
    """Raise if only part of the legacy DEV_EDITION_* credential set is present.

    DEV_EDITION_HOST is not a credential. Any partial set, including email +
    password without the API key, is an error.
    """
    present = [k for k in _LEGACY_TRIO if os.getenv(k)]
    if not present or len(present) == len(_LEGACY_TRIO):
        return
    missing = [k for k in _LEGACY_TRIO if k not in present]
    raise EnvironmentError(
        f"Incomplete Developer Edition credentials: {', '.join(present)} "
        f"set but {', '.join(missing)} missing. Set all three, or unset them "
        "and run `pty auth login` to sign in with SSO."
    )


def _team_edition_host(file_config):
    """The configured protect host if it is a Team Edition (non-allowlisted) host, else None."""
    host = os.getenv("PTY_CP_HOST") or file_config.get("protect_host")
    return host if host and not is_de_host(host) else None


def _load_sso_credentials(file_config, explicit):
    """Return the stored SSO credentials when they may be used, else None.

    Never loads them for a Team Edition host. A file that exists but is
    insecure, corrupt or of an unknown version is an error, not a silent skip.
    """
    from appython.auth.credentials import (
        CredentialsError,
        credentials_path,
        load_credentials,
    )

    te_host = _team_edition_host(file_config)
    if te_host:
        if explicit:
            raise EnvironmentError(
                f"PTY_AUTH_MODE=sso cannot be used with the Team Edition host {te_host}. "
                "Unset PTY_CP_HOST to use Developer Edition, or choose a Team Edition auth mode."
            )
        return None
    try:
        creds = load_credentials()
    except CredentialsError as e:
        raise EnvironmentError(str(e)) from None
    if creds is None and explicit:
        raise EnvironmentError(
            f"PTY_AUTH_MODE=sso but no credentials file was found at {credentials_path()}. "
            "Run `pty auth login`."
        )
    return creds


def _warn_leftover_vars(explicit_mode, has_de_vars, has_aws_creds, has_te_host):
    """Warn when an explicit mode is set but variables of another mode are left over."""
    import warnings

    # explicit aws_iam but DE vars also present (leftover from previous session)
    if explicit_mode == "aws_iam" and has_te_host and has_de_vars:
        warnings.warn(
            "PTY_AUTH_MODE=aws_iam but Developer Edition variables are also set "
            "(DEV_EDITION_*). These will be ignored. "
            "To silence this warning, unset: DEV_EDITION_EMAIL, "
            "DEV_EDITION_PASSWORD, DEV_EDITION_API_KEY.",
            stacklevel=3,
        )

    # explicit cognito but TE vars also present (leftover from previous session)
    if explicit_mode == "cognito" and has_aws_creds and has_te_host:
        warnings.warn(
            "PTY_AUTH_MODE=cognito but Team Edition variables are also set "
            "(PTY_CP_HOST, AWS credentials). These will be ignored. "
            "To silence this warning, unset: PTY_CP_HOST, AWS_ACCESS_KEY_ID, "
            "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE.",
            stacklevel=3,
        )


def _check_env_conflicts(file_config):
    """Raise early if environment variables indicate conflicting auth configurations."""
    explicit_mode = _resolve("PTY_AUTH_MODE", file_config, "auth_mode")
    has_de_vars = bool(os.getenv("DEV_EDITION_EMAIL") and os.getenv("DEV_EDITION_PASSWORD"))
    has_aws_creds = bool(
        os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_PROFILE")
    )
    has_te_host = bool(os.getenv("PTY_CP_HOST") or file_config.get("protect_host"))

    # Conflict: PTY_AUTH_MODE=aws_iam but no PTY_CP_HOST
    if explicit_mode == "aws_iam" and not has_te_host:
        msg = (
            "PTY_AUTH_MODE=aws_iam but PTY_CP_HOST is not set. "
            "The SDK cannot use SigV4 without a Team Edition endpoint. "
        )
        if has_de_vars:
            msg += (
                "To use Developer Edition, unset: PTY_AUTH_MODE, AWS_ACCESS_KEY_ID, "
                "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE"
            )
        else:
            msg += "Set PTY_CP_HOST to your Team Edition endpoint."
        raise EnvironmentError(msg)

    _warn_leftover_vars(explicit_mode, has_de_vars, has_aws_creds, has_te_host)

    # Conflict: DE credentials with TE credentials or a Team Edition host, without explicit mode.
    # Only the full trio conflicts; a partial one is ignored for a Team Edition host.
    # A Team Edition host requires a Team Edition mode, so never fall back to cognito.
    has_full_trio = all(os.getenv(k) for k in _LEGACY_TRIO)
    if not explicit_mode and has_full_trio and (
        (has_aws_creds and has_te_host) or _team_edition_host(file_config)
    ):
        raise EnvironmentError(
            "Conflicting credentials: both DEV_EDITION_* and AWS/PTY_CP_HOST variables are set. "
            "To use Team Edition, unset: DEV_EDITION_EMAIL, DEV_EDITION_PASSWORD, DEV_EDITION_API_KEY. "
            "To use Developer Edition, unset: PTY_CP_HOST, AWS_ACCESS_KEY_ID, "
            "AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_PROFILE."
        )


def load_config():
    """Load SDK configuration with resolution order: env > file > defaults.

    Returns:
        dict: Resolved configuration dictionary.

    Raises:
        EnvironmentError: If conflicting credential variables are detected.
    """
    file_config = _load_file_config()

    # Detect conflicting environment variables early
    _check_env_conflicts(file_config)

    auth_mode = _resolve("PTY_AUTH_MODE", file_config, "auth_mode")
    if not auth_mode:
        # A Team Edition host takes precedence over the legacy variables
        if not _team_edition_host(file_config):
            _check_legacy_trio()
        auth_mode = _detect_auth_mode()

    sso_credentials = None
    if auth_mode in (None, "sso"):
        sso_credentials = _load_sso_credentials(file_config, explicit=auth_mode == "sso")
        if sso_credentials:
            auth_mode = "sso"

    protect_host = _resolve("PTY_CP_HOST", file_config, "protect_host")

    # SSO: the host comes from the credentials file unless one is configured;
    # SSOAuthProvider then checks that the two agree.
    if not protect_host and sso_credentials:
        protect_host = sso_credentials["protect_host"]

    # Backward compat: if no PTY_CP_HOST but DE vars exist, build from DE host
    if not protect_host and auth_mode == "cognito":
        runtime_host = os.getenv("DEV_EDITION_HOST", _DE_HOST)
        protect_host = f"https://{runtime_host}"

    return {
        "protect_host": protect_host,
        "auth_mode": auth_mode,
        "version": _resolve("PTY_API_VERSION", file_config, "version", "1"),
        "request_timeout": int(
            _resolve("PTY_REQUEST_TIMEOUT", file_config, "request_timeout", "30")
        ),
        "max_retries": int(
            _resolve("PTY_MAX_RETRIES", file_config, "max_retries", "3")
        ),
        # Bearer token mode
        "token_endpoint": _resolve("PTY_TOKEN_ENDPOINT", file_config, "token_endpoint"),
        "client_id": _resolve("PTY_CLIENT_ID", file_config, "client_id"),
        "client_secret": _resolve("PTY_CLIENT_SECRET", file_config, "client_secret"),
        "static_token": _resolve("PTY_STATIC_TOKEN", file_config, "static_token"),
        # mTLS mode
        "client_cert": _resolve("PTY_CLIENT_CERT", file_config, "client_cert"),
        "client_key": _resolve("PTY_CLIENT_KEY", file_config, "client_key"),
        "ca_cert": _resolve("PTY_CA_CERT", file_config, "ca_cert"),
        # pty-migrate CLI settings (PPC admin endpoint; passwords stay env-only)
        "ppc_host": _resolve("PTY_PPC_HOST", file_config, "ppc_host"),
        "ppc_user": _resolve("PTY_PPC_USER", file_config, "ppc_user"),
        "ppc_port": _resolve("PTY_PPC_PORT", file_config, "ppc_port"),
        "workbench_user": _resolve("PTY_WORKBENCH_USER", file_config, "workbench_user"),
        "stats_file": _resolve("PTY_STATS_FILE", file_config, "stats_file"),
        # Legacy DE vars (for cognito provider)
        "de_email": os.getenv("DEV_EDITION_EMAIL"),
        "de_password": os.getenv("DEV_EDITION_PASSWORD"),
        "de_api_key": os.getenv("DEV_EDITION_API_KEY"),
        # SSO credentials from `pty auth login` (sso mode only)
        "sso_credentials": sso_credentials,
    }
