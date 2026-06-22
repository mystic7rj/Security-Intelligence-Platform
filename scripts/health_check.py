"""Health check script for the Security Intelligence Platform.

Validates all subsystems are operational:
- Config loaded
- Data directories exist
- ThreatStore readable
- ChromaDB accessible
- ML models present
- LLM API key configured

Usage: python -m scripts.health_check
"""

from __future__ import annotations

import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from runtime_utils import force_utf8_output

force_utf8_output()


def check_config() -> tuple[bool, str]:
    """Check that configuration can be loaded."""
    try:
        from config.settings import get_settings
        settings = get_settings()
        if settings is None:
            return False, "Settings returned None"
        return True, "Configuration loaded successfully"
    except ImportError as e:
        return False, f"Import error: {e}"
    except Exception as e:
        return False, f"Error loading config: {e}"


def check_data_directories() -> tuple[bool, str]:
    """Check that required data directories exist or can be created."""
    try:
        from config.settings import get_settings
        settings = get_settings()

        dirs_to_check = [
            ("DATA_DIR", settings.DATA_DIR),
            ("PROCESSED_DATA_DIR", settings.PROCESSED_DATA_DIR),
            ("MODELS_DIR", settings.MODELS_DIR),
            ("CHROMA_PERSIST_DIR", settings.CHROMA_PERSIST_DIR),
            ("ALERT_OUTPUT_DIR", settings.ALERT_OUTPUT_DIR),
            ("REPORT_OUTPUT_DIR", settings.REPORT_OUTPUT_DIR),
        ]

        missing = []
        created = []

        for name, dir_path in dirs_to_check:
            path = Path(dir_path)
            if not path.is_absolute():
                path = Path(__file__).resolve().parent.parent / path

            if not path.exists():
                try:
                    path.mkdir(parents=True, exist_ok=True)
                    created.append(name)
                except OSError as e:
                    missing.append(f"{name} (cannot create: {e})")

        if missing:
            return False, f"Cannot create directories: {', '.join(missing)}"

        if created:
            return True, f"Directories OK (created: {', '.join(created)})"

        return True, "All data directories exist"
    except Exception as e:
        return False, f"Error checking directories: {e}"


def check_threat_store() -> tuple[bool, str]:
    """Check that ThreatStore is readable."""
    try:
        from storage.threat_store import ThreatStore
        store = ThreatStore()
        records = store.get_all()
        return True, f"ThreatStore readable ({len(records)} records)"
    except FileNotFoundError:
        return True, "ThreatStore readable (empty, no data file yet)"
    except Exception as e:
        return False, f"Error accessing ThreatStore: {e}"


def check_chromadb() -> tuple[bool, str]:
    """Check that ChromaDB is accessible."""
    try:
        from vectorstore.chroma_store import ChromaStore
        store = ChromaStore()
        count = store.count()
        return True, f"ChromaDB accessible ({count} vectors indexed)"
    except ImportError as e:
        return False, f"ChromaDB import error: {e}"
    except Exception as e:
        return False, f"Error accessing ChromaDB: {e}"


def check_ml_models() -> tuple[bool, str]:
    """Check that ML models are present."""
    try:
        from ml.model_registry import list_models, _models_dir

        model_dir = _models_dir()
        if not model_dir.exists():
            model_dir.mkdir(parents=True, exist_ok=True)
            return True, "Models directory created (no models trained yet)"

        models = list_models()
        if not models:
            return True, "No trained models yet (train with: analyze train)"

        model_names = set()
        for m in models:
            metadata = m.get("metadata", {})
            name = metadata.get("model_name", "unknown")
            model_names.add(name)

        return True, f"ML models present: {', '.join(sorted(model_names))}"
    except Exception as e:
        return False, f"Error checking ML models: {e}"


def check_embedder() -> tuple[bool, str]:
    """Check that sentence-transformers embedder can load."""
    try:
        from vectorstore.embedder import ThreatEmbedder
        embedder = ThreatEmbedder()
        dim = embedder.get_embedding_dimension()
        return True, f"Embedder ready (dimension: {dim})"
    except ImportError as e:
        return False, f"Embedder import error: {e}"
    except Exception as e:
        return False, f"Error loading embedder: {e}"


def check_llm_api_key() -> tuple[bool, str]:
    """Check if LLM API key is configured."""
    try:
        from config.settings import get_settings
        settings = get_settings()

        if settings.LLM_API_KEY and len(settings.LLM_API_KEY) > 10:
            masked = settings.LLM_API_KEY[:4] + "****" + settings.LLM_API_KEY[-4:]
            return True, f"LLM API key configured ({masked})"
        else:
            return True, "LLM API key not set (optional for basic operation)"
    except Exception as e:
        return False, f"Error checking LLM config: {e}"


def check_cli() -> tuple[bool, str]:
    """Check that CLI app can be imported."""
    try:
        from cli.app import app
        commands = list(app.commands.keys())
        return True, f"CLI ready ({len(commands)} commands: {', '.join(commands)})"
    except ImportError as e:
        return False, f"CLI import error: {e}"
    except Exception as e:
        return False, f"Error loading CLI: {e}"


def run_health_check() -> int:
    """Run all health checks and print results table.

    Returns:
        0 if all critical systems healthy, 1 if any critical system fails.
    """
    console = Console()

    checks = [
        ("Config", check_config, True),
        ("Data Directories", check_data_directories, True),
        ("ThreatStore", check_threat_store, True),
        ("ChromaDB", check_chromadb, False),
        ("ML Models", check_ml_models, False),
        ("Embedder", check_embedder, False),
        ("LLM API Key", check_llm_api_key, False),
        ("CLI", check_cli, True),
    ]

    table = Table(title="Security Intelligence Platform Health Check")
    table.add_column("Subsystem", style="cyan")
    table.add_column("Status", justify="center")
    table.add_column("Message", style="dim")

    critical_failures = []

    for name, check_fn, is_critical in checks:
        try:
            success, message = check_fn()
        except Exception as e:
            success, message = False, f"Unexpected error: {e}"

        if success:
            status = "[green]✓[/green]"
        else:
            status = "[red]✗[/red]"
            if is_critical:
                critical_failures.append(name)

        table.add_row(name, status, message)

    console.print()
    console.print(table)
    console.print()

    if critical_failures:
        console.print(
            f"[red]CRITICAL FAILURE:[/red] {', '.join(critical_failures)} failed health check.",
            style="bold red",
        )
        return 1
    else:
        console.print("[green]All critical systems healthy.[/green]", style="bold green")
        return 0


def main() -> None:
    """Entry point for health check script."""
    exit_code = run_health_check()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
