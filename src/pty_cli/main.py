"""Entry point for the ``pty`` command."""

import argparse
import sys

from pty_cli import auth_cmd
from pty_migrate.cli import DESCRIPTION as MIGRATE_DESCRIPTION
from pty_migrate.cli import dispatch as migrate_dispatch
from pty_migrate.cli import register_subcommands as register_migrate_subcommands

PACKAGE = "protegrity-ai-developer-python"


def _version():
    try:
        from importlib.metadata import PackageNotFoundError, version

        return version(PACKAGE)
    except PackageNotFoundError:
        return "unknown"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pty",
        description="Protegrity AI Developer Edition command-line tool",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    groups = parser.add_subparsers(dest="group", metavar="{auth,migrate}")

    auth_parser = groups.add_parser(
        "auth",
        help="Sign in to the hosted Developer Edition",
        description="Sign in to the hosted Developer Edition",
    )
    auth_cmd.register(auth_parser)

    migrate_parser = groups.add_parser(
        "migrate",
        help="Developer Edition to Team Edition migration (same as pty-migrate)",
        description=MIGRATE_DESCRIPTION,
    )
    register_migrate_subcommands(
        migrate_parser.add_subparsers(dest="command", help="Available commands")
    )
    return parser, {"auth": auth_parser, "migrate": migrate_parser}


def main(argv=None):
    parser, groups = build_parser()
    args = parser.parse_args(argv)

    if args.group is None:
        parser.print_help()
        return 1
    if args.group == "auth":
        if args.auth_command is None:
            groups["auth"].print_help()
            return 1
        return auth_cmd.run(args)
    if args.command is None:
        groups["migrate"].print_help()
        return 1
    return migrate_dispatch(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
