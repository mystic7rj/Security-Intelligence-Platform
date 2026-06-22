"""
Local JSON storage with file locking.

All file I/O in the project should go through this module so that
paths are validated and concurrent writes are safe.
"""

import json
import logging
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Platform-aware file locking
_IS_WINDOWS = sys.platform == "win32"

if _IS_WINDOWS:
    import msvcrt

    # NOTE: msvcrt has no true shared/read lock, so on Windows a "shared"
    # lock is implemented as an exclusive byte-range lock. This is stricter
    # than POSIX (concurrent readers serialise) but never unsafe. Durable
    # write safety comes from the atomic temp-file + os.replace in save().
    def _lock_exclusive(fh):  # type: ignore[no-untyped-def]
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)

    def _lock_shared(fh):  # type: ignore[no-untyped-def]
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)

    def _unlock(fh):  # type: ignore[no-untyped-def]
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _lock_exclusive(fh):  # type: ignore[no-untyped-def]
        fcntl.flock(fh, fcntl.LOCK_EX)

    def _lock_shared(fh):  # type: ignore[no-untyped-def]
        fcntl.flock(fh, fcntl.LOCK_SH)

    def _unlock(fh):  # type: ignore[no-untyped-def]
        fcntl.flock(fh, fcntl.LOCK_UN)


class LocalStore:
    """Read/write JSON files under a controlled root directory.

    Args:
        base_dir: Root directory for all stored files.
    """

    def __init__(self, base_dir: Path) -> None:
        self._base_dir = Path(base_dir).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, filename: str) -> Path:
        """Resolve *filename* under base_dir, rejecting path traversal."""
        resolved = (self._base_dir / filename).resolve()
        # ``is_relative_to`` does a proper path-component comparison, so a
        # sibling like ``data/raw_evil`` no longer slips past ``data/raw``.
        if not resolved.is_relative_to(self._base_dir):
            raise ValueError(f"Path traversal blocked: {filename!r}")
        return resolved

    def save(self, filename: str, data: Any) -> Path:
        """Atomically write *data* as JSON.

        Serialises to a temporary file in the same directory and then
        ``os.replace``s it over the target — an atomic operation on both
        POSIX and Windows. This guarantees readers never observe a
        half-written or truncated file even if the process crashes mid-write
        (the original truncate-then-write approach could corrupt the file).

        Returns:
            The absolute path of the written file.
        """
        path = self._safe_path(filename)
        path.parent.mkdir(parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                _lock_exclusive(fh)
                try:
                    json.dump(data, fh, indent=2, default=str)
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    _unlock(fh)
            os.replace(tmp_name, path)
        except BaseException:
            # Clean up the temp file on any failure so we don't leak it.
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        logger.info("Saved %s", path)
        return path

    def load(self, filename: str) -> Any:
        """Read and parse a JSON file.

        Returns:
            The deserialised Python object.

        Raises:
            FileNotFoundError: If the file does not exist.
        """
        path = self._safe_path(filename)
        if not path.exists():
            raise FileNotFoundError(f"No such file: {path}")

        with open(path, "r", encoding="utf-8") as fh:
            _lock_shared(fh)
            try:
                return json.load(fh)
            finally:
                _unlock(fh)

    def exists(self, filename: str) -> bool:
        """Check whether a file exists under the store."""
        return self._safe_path(filename).exists()
