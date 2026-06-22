"""
CVE-specific ETL pipeline.

Pulls CVE data via NVDClient, normalises fields, and persists
via LocalStore.  Week 2: also enriches records through the normalizer
and CVE↔MITRE mapper, saving ``ThreatRecord`` objects via ``ThreatStore``.
"""

import logging
from datetime import datetime

from etl.pipeline import Pipeline
from ingestion.nvd_client import NVDClient
from mapping.normalizer import cve_to_threat_record
from mapping.cve_mitre_mapper import map_cve_to_mitre
from storage.local_store import LocalStore
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)


class CVEPipeline(Pipeline):
    """ETL pipeline for NVD CVE records.

    Args:
        nvd_client: An initialised NVD API client.
        store: A LocalStore instance for persistence.
        start_date: Start of the CVE publication window.
        end_date: End of the CVE publication window.
        threat_store: Optional ``ThreatStore`` for enriched records.
        mitre_techniques: Optional list of MITRE technique dicts for mapping.
    """

    def __init__(
        self,
        nvd_client: NVDClient,
        store: LocalStore,
        start_date: datetime,
        end_date: datetime,
        threat_store: ThreatStore | None = None,
        mitre_techniques: list[dict] | None = None,
    ) -> None:
        super().__init__(name="CVEPipeline")
        self._client = nvd_client
        self._store = store
        self._start_date = start_date
        self._end_date = end_date
        self._threat_store = threat_store
        self._mitre_techniques = mitre_techniques or []

    def extract(self) -> list[dict]:
        """Fetch raw CVE records from the NVD API."""
        logger.info(
            "Fetching CVEs from %s to %s",
            self._start_date.isoformat(),
            self._end_date.isoformat(),
        )
        return self._client.fetch_cves(self._start_date, self._end_date)

    def transform(self, raw_data: list[dict]) -> list[dict]:
        """Validate and clean the normalised CVE dicts.

        Ensures every record has the required keys and that types are
        consistent.  Records missing an ``id`` are dropped.
        """
        required_keys = {"id", "description", "cvss_score", "published_date", "references"}
        cleaned: list[dict] = []

        for record in raw_data:
            if not isinstance(record, dict):
                logger.warning("Skipping non-dict record: %s", type(record).__name__)
                continue

            if not record.get("id"):
                logger.warning("Skipping record with missing id")
                continue

            # Ensure all required keys exist with safe defaults
            cleaned_record = {
                "id": str(record["id"]),
                "description": str(record.get("description", "")),
                "cvss_score": record.get("cvss_score"),
                "published_date": str(record.get("published_date", "")),
                "references": record.get("references", []),
            }

            # Coerce cvss_score to float or None
            score = cleaned_record["cvss_score"]
            if score is not None:
                try:
                    cleaned_record["cvss_score"] = float(score)
                except (ValueError, TypeError):
                    cleaned_record["cvss_score"] = None

            # Ensure references is a list of strings
            refs = cleaned_record["references"]
            if not isinstance(refs, list):
                cleaned_record["references"] = []
            else:
                cleaned_record["references"] = [
                    str(r) for r in refs if r
                ]

            cleaned.append(cleaned_record)

        logger.info("Transformed %d / %d records", len(cleaned), len(raw_data))
        return cleaned

    def load(self, transformed_data: list[dict]) -> None:
        """Persist transformed CVE records to local JSON storage.

        If a ``ThreatStore`` was provided, records are also normalised,
        enriched via the CVE↔MITRE mapper, and saved as ``ThreatRecord``
        objects.
        """
        if not transformed_data:
            logger.warning("No CVE data to save — skipping load step.")
            return

        filename = (
            f"cves_{self._start_date.strftime('%Y%m%d')}"
            f"_{self._end_date.strftime('%Y%m%d')}.json"
        )
        self._store.save(filename, transformed_data)
        logger.info("Loaded %d CVEs into %s", len(transformed_data), filename)

        # Week 2: enrich and persist as ThreatRecords
        if self._threat_store is not None:
            threat_records = []
            for raw in transformed_data:
                tr = cve_to_threat_record(raw)
                tr = map_cve_to_mitre(tr, self._mitre_techniques)
                threat_records.append(tr)
            self._threat_store.save_many(threat_records)
            logger.info(
                "Saved %d enriched ThreatRecords via threat_store.",
                len(threat_records),
            )
