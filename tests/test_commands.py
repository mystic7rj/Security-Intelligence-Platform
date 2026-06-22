"""Tests for CLI command registration and invalid input handling."""

from click.testing import CliRunner

from cli.app import app


def test_command_groups_registered():
    runner = CliRunner()
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "ingest" in result.output
    assert "analyze" in result.output
    assert "report" in result.output
    assert "search" in result.output


def test_invalid_input_handled_gracefully():
    runner = CliRunner()
    result = runner.invoke(app, ["search", "by-severity", "--level", "bad"])
    assert result.exit_code != 0
    assert "Invalid value for '--level'" in result.output

