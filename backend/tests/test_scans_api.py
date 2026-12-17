"""API tests for scanning, persistence, history, detail, and statistics."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.database.models import Scan
from app.main import app


def submit_scan(client: TestClient, url: str):
    return client.post("/api/scan", json={"url": url})


SAFE_URL = "https://example.com/"
MEDIUM_URL = "http://8.8.8.8/login"
HIGH_URL = (
    "http://8.8.8.8:8080/login/verify/account/secure?next=https://example.com/" + "a" * 60
)
CRITICAL_URL = (
    "http://8.8.8.8:8080/login@verify/account/secure/update/confirm/recover/unlock<<<"
    "?next=https://example.com/" + "a" * 150 + "&x=%40%2520&y=%2f"
)


def test_valid_scan_returns_structured_result_and_persists(client, db_session):
    response = submit_scan(client, "  HTTPS://Example.COM:443/Login?next=1#frag  ")

    assert response.status_code == 201
    body = response.json()
    assert isinstance(body["scan_id"], int)
    assert body["submitted_url"] == "HTTPS://Example.COM:443/Login?next=1#frag"
    assert body["normalized_url"] == "https://example.com/Login?next=1"
    assert body["hostname"] == "example.com"
    assert body["registered_domain"] == "example.com"
    assert body["scan_status"] == "completed"
    assert body["risk_score"] == 5  # one keyword ("login") only
    assert body["risk_level"] == "low"
    assert body["risk_label"] == "Low Risk"
    assert body["features"]["url_length"] == len("https://example.com/Login?next=1")
    assert body["features"]["suspicious_keywords"] == ["login"]
    assert body["features"]["uses_https"] is True
    assert body["findings"][0]["code"] == "suspicious_url_keywords"
    assert body["findings"][0]["contribution"] == 5
    assert {key["code"] for key in body["findings"]} >= {"suspicious_url_keywords", "https_enabled"}
    assert "not a confirmed phishing verdict" in body["explanation"]
    assert "HTTPS alone does not" in body["disclaimer"]
    assert body["created_at"]

    record = db_session.get(Scan, body["scan_id"])
    assert record is not None
    assert record.submitted_url == body["submitted_url"]
    assert record.normalized_url == body["normalized_url"]
    assert record.hostname == "example.com"
    assert record.risk_score == 5
    assert record.risk_level == "low"
    assert record.scan_status == "completed"
    stored_findings = json.loads(record.findings_json)
    assert isinstance(stored_findings, list)
    assert stored_findings == body["findings"]
    assert record.created_at is not None


def test_safe_scan_returns_zero_score_with_informational_https_finding(client):
    response = submit_scan(client, SAFE_URL)

    assert response.status_code == 201
    body = response.json()
    assert body["risk_score"] == 0
    assert body["risk_level"] == "low"
    assert body["findings"] == [
        {
            "code": "https_enabled",
            "name": "HTTPS enabled",
            "description": body["findings"][0]["description"],
            "severity": "info",
            "contribution": 0,
        }
    ]
    assert "HTTPS alone does not make a site legitimate" in body["explanation"]


def test_invalid_url_is_rejected_with_400_and_not_persisted(client, db_session):
    response = submit_scan(client, "not a url")

    assert response.status_code == 400
    detail = response.json()["detail"]
    assert detail["code"] == "invalid_url"
    assert "message" in detail
    assert db_session.query(Scan).count() == 0


def test_unsupported_scheme_is_rejected(client):
    for url in ("ftp://example.com/file", "javascript:alert(1)", "file:///etc/passwd"):
        response = submit_scan(client, url)
        assert response.status_code == 400
        assert response.json()["detail"]["code"] == "unsupported_scheme"


def test_private_and_internal_targets_are_rejected_by_api(client):
    for url in (
        "http://127.0.0.1/admin",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://localhost:8000/",
        "http://metadata.google.internal/",
        "http://2130706433/",
    ):
        response = submit_scan(client, url)
        assert response.status_code == 400, url
        assert response.json()["detail"]["code"] == "private_target_blocked", url


def test_blank_or_oversized_url_field_fails_validation(client):
    blank = submit_scan(client, "   ")
    assert blank.status_code == 422
    assert blank.json()["detail"]["code"] == "validation_error"

    too_long = submit_scan(client, "https://example.com/" + "a" * 2500)
    assert too_long.status_code == 422
    detail = too_long.json()["detail"]
    assert detail["code"] == "validation_error"
    assert "2048" in detail["message"]
    # Validation errors must not echo the sensitive submitted value back.
    assert "a" * 100 not in json.dumps(detail)

    missing = client.post("/api/scan", json={})
    assert missing.status_code == 422
    assert missing.json()["detail"]["code"] == "validation_error"

    wrong_type = client.post("/api/scan", json={"url": 123})
    assert wrong_type.status_code == 422


def test_oversized_request_body_returns_413(client):
    huge = {"url": "https://example.com/" + "a" * 20_000}
    response = client.post("/api/scan", json=huge)

    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "payload_too_large"


def test_malformed_json_returns_422(client):
    response = client.post(
        "/api/scan", content=b'{"url": ', headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "validation_error"


def test_scan_persists_across_new_application_client(client):
    created = submit_scan(client, MEDIUM_URL).json()

    with TestClient(app) as second_client:
        response = second_client.get(f"/api/scans/{created['scan_id']}")

    assert response.status_code == 200
    detail = response.json()
    assert detail["scan_id"] == created["scan_id"]
    assert detail["risk_score"] == created["risk_score"] == 35
    assert detail["findings"] == created["findings"]
    assert detail["features"] == created["features"]


def test_scan_history_pagination_newest_first_and_validation(client):
    empty = client.get("/api/scans")
    assert empty.status_code == 200
    assert empty.json() == {
        "items": [],
        "total": 0,
        "page": 1,
        "page_size": 10,
        "total_pages": 0,
        "query": None,
    }

    ids = []
    for url in (SAFE_URL, MEDIUM_URL, HIGH_URL):
        ids.append(submit_scan(client, url).json()["scan_id"])

    first_page = client.get("/api/scans", params={"page": 1, "page_size": 2}).json()
    assert first_page["total"] == 3
    assert first_page["total_pages"] == 2
    assert first_page["page"] == 1
    assert first_page["page_size"] == 2
    assert [item["scan_id"] for item in first_page["items"]] == [ids[2], ids[1]]
    assert first_page["items"][0]["risk_level"] == "high"
    assert first_page["items"][0]["risk_finding_count"] >= 1
    assert all(isinstance(item["findings"], list) for item in first_page["items"])

    second_page = client.get("/api/scans", params={"page": 2, "page_size": 2}).json()
    assert [item["scan_id"] for item in second_page["items"]] == [ids[0]]
    assert second_page["total_pages"] == 2

    beyond = client.get("/api/scans", params={"page": 5, "page_size": 2}).json()
    assert beyond["items"] == []
    assert beyond["total"] == 3

    for params in ({"page": 0}, {"page": -1}, {"page": "abc"}, {"page_size": 0}, {"page_size": 101}):
        response = client.get("/api/scans", params=params)
        assert response.status_code == 422, params
        assert response.json()["detail"]["code"] == "validation_error"


def test_scan_history_search_filters_by_url_and_hostname(client):
    submit_scan(client, "https://example.com/")
    submit_scan(client, "https://example.org/login")
    submit_scan(client, "https://shop.example.org/verify")

    org = client.get("/api/scans", params={"q": "EXAMPLE.ORG"}).json()
    assert org["total"] == 2
    assert org["query"] == "EXAMPLE.ORG"
    assert all("example.org" in item["hostname"] for item in org["items"])

    shop = client.get("/api/scans", params={"q": "shop"}).json()
    assert shop["total"] == 1
    assert shop["items"][0]["hostname"] == "shop.example.org"

    none = client.get("/api/scans", params={"q": "no-such-domain"}).json()
    assert none["total"] == 0
    assert none["total_pages"] == 0

    wildcard = client.get("/api/scans", params={"q": "%"}).json()
    assert wildcard["total"] == 0, "LIKE wildcards must be treated as literal characters"

    too_long_query = client.get("/api/scans", params={"q": "x" * 201})
    assert too_long_query.status_code == 422


def test_scan_detail_matches_submission_and_returns_404_when_missing(client):
    created = submit_scan(client, HIGH_URL)
    assert created.status_code == 201
    created_body = created.json()

    response = client.get(f"/api/scans/{created_body['scan_id']}")
    assert response.status_code == 200
    detail = response.json()
    for key in (
        "scan_id",
        "submitted_url",
        "normalized_url",
        "hostname",
        "registered_domain",
        "risk_score",
        "risk_level",
        "risk_label",
        "scan_status",
        "findings",
        "explanation",
        "features",
        "disclaimer",
        "created_at",
    ):
        assert key in detail
    assert detail["risk_score"] == created_body["risk_score"] == 65
    assert detail["risk_level"] == "high"
    assert detail["findings"] == created_body["findings"]
    assert detail["features"] == created_body["features"]
    assert detail["explanation"] == created_body["explanation"]

    missing = client.get("/api/scans/999999")
    assert missing.status_code == 404
    assert missing.json()["detail"]["code"] == "scan_not_found"

    invalid = client.get("/api/scans/0")
    assert invalid.status_code == 422
    assert invalid.json()["detail"]["code"] == "validation_error"


def test_statistics_reflect_real_database_records(client):
    initial = client.get("/api/stats")
    assert initial.status_code == 200
    assert initial.json() == {
        "total_scans": 0,
        "safe_urls": 0,
        "suspicious_urls": 0,
        "high_risk_urls": 0,
        "risk_distribution": {"low": 0, "medium": 0, "high": 0, "critical": 0},
        "average_risk_score": 0.0,
        "last_scan_at": None,
    }

    scores = []
    for url in (SAFE_URL, MEDIUM_URL, HIGH_URL, CRITICAL_URL):
        created = submit_scan(client, url)
        assert created.status_code == 201
        scores.append(created.json()["risk_score"])

    assert scores == [0, 35, 65, 100]

    response = client.get("/api/stats")
    assert response.status_code == 200
    stats = response.json()
    assert stats["total_scans"] == 4
    assert stats["safe_urls"] == 1
    assert stats["suspicious_urls"] == 1
    assert stats["high_risk_urls"] == 2
    assert stats["risk_distribution"] == {"low": 1, "medium": 1, "high": 1, "critical": 1}
    assert stats["average_risk_score"] == 50.0
    assert stats["last_scan_at"] is not None


def test_cors_uses_configured_origins(client):
    allowed = client.options(
        "/api/scan",
        headers={
            "Origin": "http://localhost:8081",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:8081"
    assert "POST" in allowed.headers.get("access-control-allow-methods", "")

    denied = client.options(
        "/api/scan",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert denied.status_code == 400
    assert "access-control-allow-origin" not in denied.headers


def test_unknown_route_uses_consistent_error_shape(client):
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404
    detail = response.json()["detail"]
    assert detail["code"] == "not_found"
    assert isinstance(detail["message"], str)


def test_oversized_request_body_is_rejected_before_parsing(client):
    response = client.post(
        "/api/scan",
        content=b"x" * 20_000,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["detail"]["code"] == "payload_too_large"
