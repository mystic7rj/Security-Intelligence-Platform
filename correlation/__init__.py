"""Correlation, impact analysis, and alerting package."""

from correlation.alert_manager import Alert, AlertManager
from correlation.engine import CorrelatedGroup, CorrelationEngine
from correlation.impact_analyzer import ImpactAssessment, ImpactAnalyzer
from correlation.rules import CorrelationRule, RuleEngine

__all__ = [
    "Alert",
    "AlertManager",
    "CorrelatedGroup",
    "CorrelationEngine",
    "CorrelationRule",
    "ImpactAssessment",
    "ImpactAnalyzer",
    "RuleEngine",
]

