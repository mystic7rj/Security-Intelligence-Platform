"""Tests for feature dataset building and label assignment."""

import pandas as pd

from mapping.normalizer import ThreatRecord

from features import dataset_builder


def test_label_boundaries_assignment(monkeypatch):
    records = [
        ThreatRecord(record_id="r1", severity_score=2.4, description="a" * 20),
        ThreatRecord(record_id="r2", severity_score=2.5, description="b" * 20),
        ThreatRecord(record_id="r3", severity_score=5.0, description="c" * 20),
        ThreatRecord(record_id="r4", severity_score=7.5, description="d" * 20),
    ]
    monkeypatch.setattr(dataset_builder, "load_all_records", lambda: records)

    df = dataset_builder.build_dataset()
    labels = sorted(df["severity_label"].tolist())
    assert labels == ["critical", "high", "low", "medium"]


def test_empty_record_handling(monkeypatch):
    records = [ThreatRecord()]
    monkeypatch.setattr(dataset_builder, "load_all_records", lambda: records)

    df = dataset_builder.build_dataset()
    assert isinstance(df, pd.DataFrame)
    assert df.empty


def test_max_features_limit_applied(monkeypatch):
    records = [
        ThreatRecord(
            record_id="r1",
            source="OTX",
            description="CVE-2026-1111 with URL https://example.com and IP 203.0.113.5",
            severity_score=8.5,
            tags=["x", "y", "z"],
            mitre_technique_ids=["T1059", "T1204"],
        )
    ]
    monkeypatch.setattr(dataset_builder, "load_all_records", lambda: records)
    monkeypatch.setattr(
        dataset_builder,
        "get_settings",
        lambda: type("S", (), {"MAX_FEATURES": 3, "PROCESSED_DATA_DIR": "data/processed"})(),
    )

    df = dataset_builder.build_dataset()
    assert "severity_label" in df.columns
    # MAX_FEATURES caps only the numeric features; the raw `description`
    # text and the `severity_label` target are always preserved.
    assert "description" in df.columns
    numeric_cols = [c for c in df.columns if c not in {"severity_label", "description"}]
    assert len(numeric_cols) == 3

