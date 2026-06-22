"""Bulk NVD CVE ingestion for building a real-sized training dataset.

The standard ``cli.app ingest nvd`` command fetches only a single recent
window (~100 CVEs). This script walks backwards over many monthly windows,
normalises each CVE into a ``ThreatRecord``, and upserts them into the
``ThreatStore`` so the ML pipeline has a varied, real-world dataset.

Usage:
    python -m scripts.bulk_ingest --target 1500 --months-back 18
"""

from __future__ import annotations

import argparse
import logging
from datetime import UTC, datetime, timedelta

from config.settings import get_settings
from ingestion.nvd_client import NVDClient
from mapping.normalizer import cve_to_threat_record
from storage.threat_store import ThreatStore

logger = logging.getLogger(__name__)

_WINDOW_DAYS = 30
_PER_PAGE = 2000


def bulk_ingest(target: int = 1500, months_back: int = 18) -> int:
    """Fetch up to *target* CVEs across monthly windows and store them.

    Returns the number of unique CVE records ingested.
    """
    settings = get_settings()
    client = NVDClient(
        api_key=settings.NVD_API_KEY,
        timeout=settings.REQUEST_TIMEOUT,
    )
    store = ThreatStore()

    collected: dict[str, dict] = {}
    end = datetime.now(UTC)
    windows = max(1, (months_back * 30) // _WINDOW_DAYS)

    try:
        for i in range(windows):
            window_end = end - timedelta(days=_WINDOW_DAYS * i)
            window_start = window_end - timedelta(days=_WINDOW_DAYS)
            try:
                raw = client.fetch_cves(
                    window_start,
                    window_end,
                    start_index=0,
                    results_per_page=_PER_PAGE,
                )
            except Exception:  # noqa: BLE001 - keep going on a bad window
                logger.exception(
                    "Window %s..%s failed; continuing",
                    window_start.date(),
                    window_end.date(),
                )
                continue

            for item in raw:
                cve_id = item.get("id")
                if cve_id:
                    collected[cve_id] = item

            logger.info(
                "Window %s..%s -> %d fetched, %d unique total",
                window_start.date(),
                window_end.date(),
                len(raw),
                len(collected),
            )
            if len(collected) >= target:
                break
    finally:
        client.close()

    records = [cve_to_threat_record(item) for item in collected.values()]
    store.save_many(records)

    scored = sum(1 for r in records if r.severity_score is not None)
    logger.info(
        "Ingested %d unique CVEs (%d with CVSS score) into ThreatStore.",
        len(records),
        scored,
    )
    return len(records)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )
    parser = argparse.ArgumentParser(description="Bulk-ingest CVEs from NVD.")
    parser.add_argument("--target", type=int, default=1500)
    parser.add_argument("--months-back", type=int, default=18)
    args = parser.parse_args()
    bulk_ingest(target=args.target, months_back=args.months_back)


if __name__ == "__main__":
    main()
