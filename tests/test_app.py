"""Tests for CLI app entrypoint behavior."""

from click.testing import CliRunner

from cli.app import app
from config.settings import get_settings


def test_help_returns_zero():
    runner = CliRunner()
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0


def test_version_command_output():
    runner = CliRunner()
    result = runner.invoke(app, ["version"])
    settings = get_settings()
    assert result.exit_code == 0
    assert f"{settings.CLI_APP_NAME} {settings.CLI_VERSION}" in result.output

