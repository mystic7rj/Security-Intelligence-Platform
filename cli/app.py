"""Main SecIntel CLI entrypoint."""

from __future__ import annotations

import json

import click

from cli.commands.analyze import analyze
from cli.commands.ingest import ingest
from cli.commands.report import report
from cli.commands.search import search
from config.settings import get_settings
from runtime_utils import force_utf8_output

force_utf8_output()

@click.group(name=get_settings().CLI_APP_NAME)
@click.option("--verbose", is_flag=True, help="Enable verbose CLI output.")
@click.option(
    "--output-format",
    type=click.Choice(get_settings().CLI_OUTPUT_FORMAT_CHOICES),
    default=get_settings().CLI_OUTPUT_FORMAT_DEFAULT,
    show_default=True,
    help="Output format.",
)
@click.pass_context
def app(ctx: click.Context, verbose: bool, output_format: str) -> None:
    """SecIntel command-line interface."""
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = bool(verbose)
    ctx.obj["output_format"] = output_format


@app.command("version")
@click.pass_context
def version(ctx: click.Context) -> None:
    """Print CLI version."""
    settings = get_settings()
    fmt = ctx.obj.get("output_format", settings.CLI_OUTPUT_FORMAT_DEFAULT)
    payload = {"app_name": settings.CLI_APP_NAME, "version": settings.CLI_VERSION}
    if fmt == "json":
        click.echo(json.dumps(payload))
    else:
        click.echo(f"{settings.CLI_APP_NAME} {settings.CLI_VERSION}")


app.add_command(ingest)
app.add_command(analyze)
app.add_command(report)
app.add_command(search)


if __name__ == "__main__":
    app()

