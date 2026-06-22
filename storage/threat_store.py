"""
Indexed JSON store for ``ThreatRecord`` objects.

Extends the local-storage pattern from Week 1 with record-level indexing
and severity-based filtering.  Uses file locking inherited from
``LocalStore`` to prevent concurrent-write corruption.
"""

import json
import logging
from pathlib import Path

from mapping.normalizer import ThreatRecord
from storage.local_store import LocalStore

logger = logging.getLogger(__name__)

_STORE_FILENAME = "threat_records.json"


class ThreatStore:
    """Persist and query ``ThreatRecord`` objects as indexed JSON.

    Args:
        base_dir: Root directory for data files (default: ``data/raw``).
    """

    def __init__(self, base_dir: Path | None = None) -> None:
        if base_dir is None:
            from config.settings import get_settings
            base_dir = get_settings().DATA_DIR
        self._store = LocalStore(base_dir)
        self._filename = _STORE_FILENAME

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _read_index(self) -> dict[str, dict]:
        """Load the full index from disk (empty dict if absent)."""
        if not self._store.exists(self._filename):
            return {}
        data = self._store.load(self._filename)
        if not isinstance(data, dict):
            logger.warning("Corrupt threat-records file — resetting.")
            return {}
        return data

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def save(self, record: ThreatRecord) -> None:
        """Upsert a single ``ThreatRecord`` (keyed by ``record_id``)."""
        index = self._read_index()
        index[record.record_id] = record.model_dump()
        self._store.save(self._filename, index)
        logger.info("Saved threat record: %s", record.record_id)

    def save_many(self, records: list[ThreatRecord]) -> None:
        """Bulk-upsert a list of ``ThreatRecord`` objects."""
        if not records:
            return
        index = self._read_index()
        for rec in records:
            index[rec.record_id] = rec.model_dump()
        self._store.save(self._filename, index)
        logger.info("Saved %d threat records.", len(records))

    def get_by_id(self, record_id: str) -> ThreatRecord | None:
        """Retrieve a single record by its ``record_id``."""
        index = self._read_index()
        raw = index.get(record_id)
        if raw is None:
            return None
        return ThreatRecord(**raw)

    def get_all(self) -> list[ThreatRecord]:
        """Return every stored ``ThreatRecord``."""
        index = self._read_index()
        return [ThreatRecord(**v) for v in index.values()]

    def filter_by_severity(
        self, min_score: float, max_score: float
    ) -> list[ThreatRecord]:
        """Return records whose ``severity_score`` falls in [min, max]."""
        results: list[ThreatRecord] = []
        for raw in self._read_index().values():
            score = raw.get("severity_score")
            if score is not None and min_score <= float(score) <= max_score:
                results.append(ThreatRecord(**raw))
        return results
