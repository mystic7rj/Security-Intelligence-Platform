"""
MITRE ATT&CK ETL pipeline.

Pulls techniques and tactics via ``MitreClient``, flattens them to
normalised dicts, and persists the results through ``ThreatStore``.

Run standalone::

    python -m etl.mitre_pipeline
"""

import logging

from etl.pipeline import Pipeline
from ingestion.mitre_client import MitreClient
from mapping.normalizer import mitre_to_threat_record
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)


class MitrePipeline(Pipeline):
    """ETL pipeline for the MITRE ATT&CK Enterprise matrix.

    Args:
        mitre_client: An initialised ``MitreClient``.
        threat_store: A ``ThreatStore`` for persistence.
    """

    def __init__(
        self,
        mitre_client: MitreClient,
        threat_store: ThreatStore,
    ) -> None:
        super().__init__(name="MitrePipeline")
        self._client = mitre_client
        self._store = threat_store

    def extract(self) -> dict:
        """Pull techniques and tactics from the ATT&CK data source."""
        techniques = self._client.get_all_techniques()
        tactics = self._client.get_tactics()
        logger.info(
            "Extracted %d techniques, %d tactics",
            len(techniques),
            len(tactics),
        )
        return {"techniques": techniques, "tactics": tactics}

    def transform(self, raw_data: dict) -> list[dict]:
        """Flatten each technique to a canonical dict.

        Ensures every record contains: id, name, tactic, description,
        detection, platforms.
        """
        techniques = raw_data.get("techniques", [])
        required_keys = {"id", "name", "tactic", "description", "detection", "platforms"}
        cleaned: list[dict] = []

        for tech in techniques:
            if not isinstance(tech, dict):
                continue
            if not tech.get("id"):
                continue

            record = {
                "id": str(tech.get("id", "")),
                "name": str(tech.get("name", "")),
                "tactic": tech.get("tactic", []),
                "description": str(tech.get("description", "")),
                "detection": str(tech.get("detection", "")),
                "platforms": tech.get("platforms", []),
            }
            cleaned.append(record)

        logger.info("Transformed %d / %d techniques", len(cleaned), len(techniques))
        return cleaned

    def load(self, transformed_data: list[dict]) -> None:
        """Persist transformed techniques as ``ThreatRecord`` objects."""
        if not transformed_data:
            logger.warning("No MITRE data to save — skipping load step.")
            return

        records = [mitre_to_threat_record(t) for t in transformed_data]
        self._store.save_many(records)
        logger.info("Loaded %d MITRE techniques into threat store.", len(records))


# ------------------------------------------------------------------
# Standalone entry-point
# ------------------------------------------------------------------

def main() -> None:
    """Run the MITRE pipeline end-to-end."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    client = MitreClient()
    store = ThreatStore()
    pipeline = MitrePipeline(mitre_client=client, threat_store=store)
    pipeline.run()


if __name__ == "__main__":
    main()
