"""Health endpoint tests."""

from __future__ import annotations


def test_health_reports_application_and_database_status(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "Phishing Hunter API"
    assert body["version"] == "0.1.0"
    assert body["database"] == "connected"
    assert "timestamp" in body


def test_health_returns_503_when_database_check_fails(client, monkeypatch):
    monkeypatch.setattr("app.api.routes.health.check_database", lambda: False)

    response = client.get("/api/health")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database"] == "disconnected"
