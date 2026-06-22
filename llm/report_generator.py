"""Generate and persist full threat intelligence reports."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path

from pydantic import BaseModel, Field

from config.settings import get_settings
from llm.translator import ThreatTranslator, TranslationResult
from mapping.normalizer import ThreatRecord


class ThreatReport(BaseModel):
    """Structured report model for executive threat communication."""

    title: str = "Threat Intelligence Report"
    generated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    executive_summary: str = ""
    total_threats: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    translations: list[TranslationResult] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)


class ReportGenerator:
    """Generate report objects and write them to disk as JSON."""

    def __init__(self) -> None:
        self._settings = get_settings()
        self._translator = ThreatTranslator()

    def _count_levels(self, translations: list[TranslationResult]) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in translations:
            key = item.risk_level if item.risk_level in counts else "medium"
            counts[key] += 1
        return counts

    def generate_report(self, records: list[ThreatRecord]) -> ThreatReport:
        """Translate and aggregate records into a full report object."""
        if not isinstance(records, list):
            raise ValueError("records must be a list of ThreatRecord objects.")
        valid_records = [record for record in records if isinstance(record, ThreatRecord)]
        translations = self._translator.translate_batch(valid_records)
        counts = self._count_levels(translations)

        recommendations = [
            "Prioritize remediation for critical/high threats.",
            "Track affected systems and verify patch coverage.",
            "Escalate unresolved high-risk items to leadership.",
        ]
        summary = (
            f"Processed {len(valid_records)} threats. "
            f"Critical={counts['critical']}, High={counts['high']}, "
            f"Medium={counts['medium']}, Low={counts['low']}."
        )

        return ThreatReport(
            executive_summary=summary,
            total_threats=len(valid_records),
            critical_count=counts["critical"],
            high_count=counts["high"],
            medium_count=counts["medium"],
            low_count=counts["low"],
            translations=translations,
            recommendations=recommendations,
        )

    def save_report(self, report: ThreatReport, filename: str) -> str:
        """Persist report as JSON under configured report directory."""
        if not isinstance(report, ThreatReport):
            raise ValueError("report must be a ThreatReport instance.")
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("filename must be a non-empty string.")

        output_dir = Path(self._settings.REPORT_OUTPUT_DIR)
        if not output_dir.is_absolute():
            output_dir = Path(__file__).resolve().parent.parent / output_dir
        output_dir.mkdir(parents=True, exist_ok=True)

        safe_name = filename.strip().replace(" ", "_")
        output_path = output_dir / f"{safe_name}.json"
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report.model_dump(), fh, indent=2, default=str)
        return str(output_path)


def main() -> None:
    """Standalone report-generation entrypoint."""
    generator = ReportGenerator()
    demo_records = [
        ThreatRecord(record_id="demo-1", title="Demo Threat", description="Demo description")
    ]
    report = generator.generate_report(demo_records)
    saved = generator.save_report(report, "threat_report")
    print(f"Saved report: {saved}")


if __name__ == "__main__":
    main()

