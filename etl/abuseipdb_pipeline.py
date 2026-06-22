"""
AbuseIPDB ETL pipeline.

Fetches the IP blacklist via ``AbuseIPDBClient``, normalises entries into
``ThreatRecord`` objects, and persists through ``ThreatStore``.

Run standalone::

    python -m etl.abuseipdb_pipeline
"""

import logging

from etl.pipeline import Pipeline
from ingestion.abuseipdb_client import AbuseIPDBClient
from mapping.feed_normalizer import abuseipdb_to_threat_record
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)


class AbuseIPDBPipeline(Pipeline):
    """ETL pipeline for AbuseIPDB blacklist entries.

    Args:
        abuseipdb_client: An initialised ``AbuseIPDBClient``.
        threat_store: A ``ThreatStore`` for persistence.
        confidence_minimum: Minimum abuse-confidence score (0-100).
        limit: Maximum entries per fetch.
    """

    def __init__(
        self,
        abuseipdb_client: AbuseIPDBClient,
        threat_store: ThreatStore,
        confidence_minimum: int = 90,
        limit: int = 100,
    ) -> None:
        super().__init__(name="AbuseIPDBPipeline")
        self._client = abuseipdb_client
        self._store = threat_store
        self._confidence_minimum = confidence_minimum
        self._limit = limit

    def extract(self) -> list[dict]:
        """Fetch blacklisted IPs from AbuseIPDB."""
        entries = self._client.get_blacklist(
            confidence_minimum=self._confidence_minimum,
            limit=self._limit,
        )
        logger.info("Extracted %d AbuseIPDB entries.", len(entries))
        return entries

    def transform(self, raw_data: list[dict]) -> list:
        """Normalise blacklist entries into ``ThreatRecord`` objects."""
        records = []
        for entry in raw_data:
            if not isinstance(entry, dict):
                continue
            records.append(abuseipdb_to_threat_record(entry))
        logger.info(
            "Transformed %d / %d AbuseIPDB entries.", len(records), len(raw_data)
        )
        return records

    def load(self, transformed_data: list) -> None:
        """Persist ``ThreatRecord`` objects via threat store."""
        if not transformed_data:
            logger.warning("No AbuseIPDB data to save — skipping load step.")
            return
        self._store.save_many(transformed_data)
        logger.info("Loaded %d AbuseIPDB ThreatRecords.", len(transformed_data))


# ------------------------------------------------------------------
# Standalone entry-point
# ------------------------------------------------------------------

def main() -> None:
    """Run the AbuseIPDB pipeline end-to-end."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    from config.settings import get_settings

    settings = get_settings()

    if not settings.ABUSEIPDB_API_KEY:
        logger.error("ABUSEIPDB_API_KEY not set in .env — aborting.")
        return

    client = AbuseIPDBClient(
        api_key=settings.ABUSEIPDB_API_KEY,
        base_url=settings.ABUSEIPDB_BASE_URL,
        timeout=settings.REQUEST_TIMEOUT,
    )
    store = ThreatStore()
    pipeline = AbuseIPDBPipeline(abuseipdb_client=client, threat_store=store)
    try:
        pipeline.run()
    finally:
        client.close()


if __name__ == "__main__":
    main()
