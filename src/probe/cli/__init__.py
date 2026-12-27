"""Probe CLI entry point."""

import sys

from probe import __version__

VERSION = f"probe-mcp {__version__}"


def main() -> None:
    # Only the exact command can bypass Typer. Help, options and errors need its parser.
    if sys.argv[1:] == ["version"]:
        print(VERSION)
        return

    from probe.cli.app import main as run_cli

    run_cli()
