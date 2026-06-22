"""Small runtime helpers shared by CLI/script entry points."""

from __future__ import annotations

import sys


def force_utf8_output() -> None:
    """Force stdout/stderr to UTF-8 so Unicode output never crashes.

    On Windows the console (or a redirected pipe) often defaults to cp1252,
    which raises ``UnicodeEncodeError`` on characters like ✓/✗. Reconfiguring
    to UTF-8 with ``errors="replace"`` makes Rich output safe everywhere.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
