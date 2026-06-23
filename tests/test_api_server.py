"""Tests for the FastAPI web service (api/server.py).

Asserts response *structure* rather than exact ML values so the suite stays
robust to model/data changes and to a missing model (which degrades to a safe
"unavailable" result instead of raising).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from api.server import app

client = TestClient(app)

VALID_LABELS = {"low", "medium", "high", "critical"}


def test_health_ok() -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "app_name" in body
    assert "version" in body


def test_model_info_shape() -> None:
    resp = client.get("/api/model")
    assert resp.status_code == 200
    body = resp.json()
    assert "model_name" in body
    assert isinstance(body["metrics"], dict)


def test_dashboard_summary_shape() -> None:
    resp = client.get("/api/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    for key in (
        "total_threats",
        "critical",
        "high",
        "medium",
        "low",
        "active_alerts",
    ):
        assert isinstance(body[key], int)
        assert body[key] >= 0
    assert isinstance(body["top_mitre"], list)
    # Severity buckets must sum to the total.
    bucket_sum = body["critical"] + body["high"] + body["medium"] + body["low"]
    assert bucket_sum == body["total_threats"]


def test_predict_returns_valid_bucket() -> None:
    payload = {
        "description": (
            "A remote attacker can execute arbitrary code via a crafted "
            "request that triggers a heap buffer overflow in the parser."
        ),
        "title": "CVE-TEST-0001",
        "source": "NVD",
    }
    resp = client.post("/api/predict", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["predicted_label"] in VALID_LABELS
    assert 0.0 <= body["confidence_score"] <= 1.0
    assert isinstance(body["model_used"], str)


def test_predict_empty_description_does_not_error() -> None:
    resp = client.post("/api/predict", json={"description": ""})
    assert resp.status_code == 200
    assert resp.json()["predicted_label"] in VALID_LABELS


def test_dashboard_summary_has_sources() -> None:
    body = client.get("/api/dashboard/summary").json()
    assert isinstance(body["sources"], list)
    # Source counts should not exceed the total record count.
    assert sum(s["count"] for s in body["sources"]) == body["total_threats"]


def test_search_returns_list() -> None:
    resp = client.get("/api/search", params={"q": "remote code execution", "k": 5})
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    assert len(body) <= 5
    for item in body:
        assert "record_id" in item
        assert "snippet" in item


def test_search_requires_query() -> None:
    # Missing required `q` -> 422 validation error.
    assert client.get("/api/search").status_code == 422


def test_alerts_list_shape() -> None:
    resp = client.get("/api/alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    for alert in body:
        assert "alert_id" in alert
        assert "severity" in alert


def test_correlation_groups_shape() -> None:
    resp = client.get("/api/correlation/groups")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    for group in body:
        assert "group_id" in group
        assert group["size"] >= 0
        assert group["impact_level"] in {"low", "medium", "high", "critical"}


def test_reports_list_shape() -> None:
    resp = client.get("/api/reports")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_get_report_rejects_traversal() -> None:
    assert client.get("/api/reports/..%2f..%2fsecret").status_code in {400, 404}


def test_get_missing_threat_404() -> None:
    assert client.get("/api/threats/does-not-exist-xyz").status_code == 404
