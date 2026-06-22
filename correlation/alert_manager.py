"""Alert creation and persistence for impact assessments."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, Field

from config.settings import get_settings
from correlation.impact_analyzer import ImpactAssessment
from storage.local_store import LocalStore


class Alert(BaseModel):
    """Operational alert generated from an impact assessment."""

    alert_id: str
    title: str
    severity: str
    impact_score: float = Field(ge=0.0, le=10.0)
    blast_radius: str
    recommended_priority: int = Field(ge=1, le=5)
    created_at: str
    status: str = "open"


class AlertManager:
    """Creates and manages alerts derived from impact assessments."""

    def __init__(self) -> None:
        self._settings = get_settings()
        output_path = Path(self._settings.ALERT_OUTPUT_DIR)
        self._store = LocalStore(output_path)
        self._active_alerts: list[Alert] = []

    def create_alert(self, assessment: ImpactAssessment) -> Alert:
        """Create one alert from an assessment."""
        now = datetime.now(UTC).isoformat()
        return Alert(
            alert_id=f"alert-{uuid4().hex[:10]}",
            title=f"{assessment.impact_level.title()} impact threat group {assessment.group_id}",
            severity=assessment.impact_level,
            impact_score=assessment.impact_score,
            blast_radius=assessment.blast_radius,
            recommended_priority=assessment.recommended_priority,
            created_at=now,
            status="open",
        )

    def create_alerts(self, assessments: list[ImpactAssessment]) -> list[Alert]:
        """Create alerts for assessments above medium threshold with per-run cap."""
        eligible = [
            assessment
            for assessment in assessments
            if assessment.impact_score >= self._settings.IMPACT_MEDIUM_THRESHOLD
        ]
        capped = eligible[: self._settings.MAX_ALERTS_PER_RUN]
        alerts = [self.create_alert(assessment) for assessment in capped]
        self._active_alerts.extend(alerts)
        return alerts

    def save_alerts(self, alerts: list[Alert]) -> str:
        """Persist alerts to configured alert output directory."""
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        filename = f"alerts_{timestamp}.json"
        payload = [alert.model_dump() for alert in alerts]
        path = self._store.save(filename, payload)
        return str(path)

    def get_active_alerts(self) -> list[Alert]:
        """Return in-memory active alerts."""
        return list(self._active_alerts)

