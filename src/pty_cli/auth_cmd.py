"""``pty auth login | status | logout``."""

import argparse
import json
import sys

_SSO_LABEL = "SSO sign-in"


def register(parser):
    """Add the auth sub-commands to the ``pty auth`` parser."""
    sub = parser.add_subparsers(dest="auth_command", metavar="{login,status,logout}")

    login_p = sub.add_parser(
        "login",
        help="Sign in with your browser and save credentials for the SDKs",
        description="Sign in to Protegrity AI Developer Edition. Opens your browser; on a remote "
        "machine (SSH, container, notebook) it prints a link and asks for the code shown after sign-in.",
    )
    login_p.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not use a browser on this machine: open the link on any device and paste the code shown",
    )
    login_p.add_argument(
        "--portal-url",
        help=argparse.SUPPRESS,
    )

    status_p = sub.add_parser("status", help="Show which credentials the SDKs will use")
    status_p.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser(
        "logout",
        help="Sign out on this machine (your API key keeps working on other devices)",
    )


def _login(args, out):
    from appython import auth
    from appython.auth.login import REFRESH_TOKEN_DAYS

    try:
        result = auth.login(
            no_browser=True if args.no_browser else None, portal_url=args.portal_url
        )
    except auth.LoginError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    provider = {"google": "Google", "github": "GitHub"}.get(
        result["provider"], result["provider"]
    )
    who = f" as {result['email']}" if result.get("email") else ""
    print(f"\nSigned in{who} with {provider}.", file=out)
    print(
        f"Sign-in is valid for {REFRESH_TOKEN_DAYS} days; then run `pty auth login` again.",
        file=out,
    )
    for warning in auth.status()["warnings"]:
        print(f"Warning: {warning}", file=sys.stderr)
    return 0


def sso_label(info):
    provider = {"google": "Google", "github": "GitHub"}.get(
        info["provider"], info["provider"]
    )
    return f"{info['email']} ({provider})" if info.get("email") else provider


def _status_rows(info):
    from appython.auth.login import REFRESH_TOKEN_DAYS
    from appython.service.config import _DE_HOST, _host_of

    rows = [("Source", info["source"])]
    # The default host is the same for everyone; show it only when it is not.
    if info["protect_host"] and _host_of(info["protect_host"]) != _DE_HOST:
        rows.append(("API host", info["protect_host"]))
    if info["signed_in"] and info["auth_mode"] == "sso":
        rows += [
            (_SSO_LABEL, sso_label(info)),
            ("API key", info["api_key_masked"]),
            (
                "Signed in",
                f"{info['obtained_at']} (valid for {REFRESH_TOKEN_DAYS} days)",
            ),
        ]
    elif info["signed_in"]:
        rows.append((_SSO_LABEL, f"{sso_label(info)}, not in use"))
    else:
        rows.append((_SSO_LABEL, "none"))
    rows.append(("Credentials", info["credentials_file"]))
    return rows


def _print_status(info, out):
    for label, value in _status_rows(info):
        print(f"{label + ':':<13}{value}", file=out)
    for warning in info["warnings"]:
        print(f"Warning: {warning}", file=out)
    if info["error"]:
        print(f"Error: {info['error']}", file=out)
    elif not info["auth_mode"]:
        print(
            "Not signed in. Run `pty auth login` (Developer Edition) or set PTY_CP_HOST (Team Edition).",
            file=out,
        )


def _status(args, out):
    from appython import auth

    info = auth.status()
    if args.json:
        print(json.dumps(info, indent=2), file=out)
    else:
        _print_status(info, out)
    return 0 if info["auth_mode"] and not info["error"] else 1


def _logout(args, out):
    from appython import auth

    result = auth.logout()
    if result["warning"]:
        print(f"Warning: {result['warning']}", file=sys.stderr)
    if not result["signed_out"]:
        print("You are not signed in on this machine.", file=out)
        return
    print(
        "Signed out on this machine. Your API key keeps working on your other devices.",
        file=out,
    )


def run(args, out=None):
    out = out or sys.stdout
    handlers = {"login": _login, "status": _status, "logout": _logout}
    try:
        return handlers[args.auth_command](args, out) or 0
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
