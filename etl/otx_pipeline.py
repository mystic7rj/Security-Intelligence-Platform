"""
OTX ETL pipeline.

Fetches pulses via ``OTXClient``, normalises them into ``ThreatRecord``
objects, and persists through ``ThreatStore``.

Run standalone::

    python -m etl.otx_pipeline
"""

import logging

from etl.pipeline import Pipeline
from ingestion.otx_client import OTXClient
from mapping.feed_normalizer import otx_to_threat_record
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)


class OTXPipeline(Pipeline):
    """ETL pipeline for AlienVault OTX pulses.

    Args:
        otx_client: An initialised ``OTXClient``.
        threat_store: A ``ThreatStore`` for persistence.
        pulse_limit: Max pulses to fetch per run.
    """

    def __init__(
        self,
        otx_client: OTXClient,
        threat_store: ThreatStore,
        pulse_limit: int = 20,
    ) -> None:
        super().__init__(name="OTXPipeline")
        self._client = otx_client
        self._store = threat_store
        self._pulse_limit = pulse_limit

    def extract(self) -> list[dict]:
        """Fetch subscribed pulses from OTX."""
        pulses = self._client.get_subscribed_pulses(limit=self._pulse_limit)
        logger.info("Extracted %d OTX pulses.", len(pulses))
        return pulses

    def transform(self, raw_data: list[dict]) -> list:
        """Normalise pulses into ``ThreatRecord`` objects."""
        records = []
        for pulse in raw_data:
            if not isinstance(pulse, dict):
                continue
            records.append(otx_to_threat_record(pulse))
        logger.info("Transformed %d / %d OTX pulses.", len(records), len(raw_data))
        return records

    def load(self, transformed_data: list) -> None:
        """Persist ``ThreatRecord`` objects via threat store."""
        if not transformed_data:
            logger.warning("No OTX data to save — skipping load step.")
            return
        self._store.save_many(transformed_data)
        logger.info("Loaded %d OTX ThreatRecords.", len(transformed_data))


# ------------------------------------------------------------------
# Standalone entry-point
# ------------------------------------------------------------------

def main() -> None:
    """Run the OTX pipeline end-to-end."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    from config.settings import get_settings

    settings = get_settings()

    if not settings.OTX_API_KEY:
        logger.error("OTX_API_KEY not set in .env — aborting.")
        return

    client = OTXClient(
        api_key=settings.OTX_API_KEY,
        base_url=settings.OTX_BASE_URL,
        timeout=settings.REQUEST_TIMEOUT,
    )
    store = ThreatStore()
    pipeline = OTXPipeline(otx_client=client, threat_store=store)
    try:
        pipeline.run()
    finally:
        client.close()


if __name__ == "__main__":
    main()
