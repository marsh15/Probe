"""Tests for the version command."""

from importlib.metadata import version

from typer.testing import CliRunner

from probe.cli.app import app

runner = CliRunner()


def test_version() -> None:
    """Test that the version command outputs the correct version."""
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"probe-mcp {version('probe-mcp')}"


def test_installed_version_command() -> None:
    import subprocess
    import sys
    from pathlib import Path

    executable = Path(sys.executable).with_name("probe")
    result = subprocess.run([executable, "version"], capture_output=True, text=True, check=True)  # noqa: S603
    assert result.stdout == f"probe-mcp {version('probe-mcp')}\n"
    invalid = subprocess.run([executable, "version", "extra"], capture_output=True, check=False)  # noqa: S603
    assert invalid.returncode == 2
