"""Domain-intelligence orchestration, scoring, and API compatibility tests."""

from __future__ import annotations

import json
import socket
import urllib.request

import pytest

from app.database.models import Scan
from app.detectors.brand_catalog import load_catalog
from app.detectors.domain_intelligence import BRAND_DOMAIN_WEIGHTS, analyze_domain
from app.detectors.domain_utils import split_domain
from app.detectors.url_analyzer import analyze_url
from app.schemas.scan import ScanFeatures, ScanFinding


def submit_scan(client, url: str):
    return client.post("/api/scan", json={"url": url})


def test_official_brand_domain_is_informational_and_never_impersonation():
    result = analyze_url("https://www.paypal.com/")

    assert result.registered_domain == "paypal.com"
    assert result.risk_score == 0
    assert result.risk_level == "low"
    assert not any(f.contribution > 0 for f in result.findings)
    official = [f for f in result.findings if f.code == "protected_brand_domain"]
    assert len(official) == 1
    finding = official[0]
    assert finding.category == "brand"
    assert finding.severity == "info"
    assert finding.contribution == 0
    assert finding.matched_brand == "paypal"
    assert finding.expected_domain == "paypal.com"
    assert finding.observed_domain == "paypal.com"
    assert finding.evidence
    assert finding.evidence["allowed_subdomain"] is True
    assert finding.evidence["catalog_version"] == load_catalog().version
    paypal = load_catalog().get_brand("paypal")
    assert paypal is not None
    provenance = paypal.provenance_for("paypal.com")
    assert provenance is not None
    assert finding.evidence["source_url"] == provenance.source_url
    assert finding.evidence["source_reference"] == provenance.source_reference
    assert finding.evidence["provenance_verified_on"] == provenance.verified_on


def test_brand_in_subdomain_of_official_domain_is_not_impersonation():
    result = analyze_url("https://paypal-login.paypal.com/")

    assert result.registered_domain == "paypal.com"
    assert not any(f.matched_brand for f in result.findings if f.contribution > 0)
    assert any(f.code == "protected_brand_domain" for f in result.findings)


def test_weights_are_single_values_and_score_is_capped_and_explainable():
    assert BRAND_DOMAIN_WEIGHTS == {
        "homograph_brand_impersonation": 60,
        "typosquatting_domain": 35,
        "combosquatting_domain": 35,
        "brand_on_unofficial_domain": 35,
        "deceptive_subdomain": 30,
        "mixed_script_hostname": 30,
    }
    result = analyze_url("https://paypa1.com/verify")
    finding = next(f for f in result.findings if f.code == "typosquatting_domain")
    assert finding.contribution == BRAND_DOMAIN_WEIGHTS["typosquatting_domain"]
    assert result.risk_score == 35 + 5
    assert "Typosquatting look-alike domain (+35)" in result.explanation
    assert "not a probability of phishing" in result.explanation
    assert "not a confirmed phishing verdict" in result.explanation
    assert result.explanation.endswith("not a confirmed phishing verdict.")


@pytest.mark.parametrize(
    ("url", "expected_score", "expected_level"),
    [
        ("https://paypal-login.com/", 40, "medium"),
        ("http://paypal-login.com/verify", 55, "medium"),
        ("http://paypal-login.com/verify/account/secure", 60, "high"),
        ("https://paypa1.com/", 35, "medium"),
        ("https://xn--l-7sba6dbr.com/", 60, "high"),
        ("http://xn--l-7sba6dbr.com/", 70, "high"),
        ("http://xn--l-7sba6dbr.com/verify", 75, "high"),
        ("http://xn--l-7sba6dbr.com/verify/account/secure", 85, "critical"),
        ("https://paypal.example-attacker.com/", 30, "medium"),
        ("https://exаmple.com/", 30, "medium"),
        ("https://paypal.com/", 0, "low"),
        ("https://пример.рф/", 0, "low"),
        ("http://8.8.8.8/login", 35, "medium"),
    ],
)
def test_domain_findings_integrate_with_existing_risk_bands(
    url, expected_score, expected_level
):
    result = analyze_url(url)

    assert result.risk_score == expected_score
    assert result.risk_level == expected_level
    assert 0 <= result.risk_score <= 100
    assert result.risk_score == min(100, sum(f.contribution for f in result.findings))


def test_critical_indicator_can_produce_a_high_overall_risk_band():
    result = analyze_url("https://раураl.com/")

    homograph = next(
        f for f in result.findings if f.code == "homograph_brand_impersonation"
    )
    assert homograph.severity == "critical"
    assert homograph.contribution == 60
    assert result.risk_score == 60
    assert result.risk_level == "high"
    assert result.risk_label == "High Risk"


def test_homograph_with_combosquatting_keeps_only_the_primary_finding():
    result = analyze_url("https://раураl-login.com/")

    codes = [f.code for f in result.findings if f.contribution > 0]
    assert codes.count("homograph_brand_impersonation") == 1
    assert "combosquatting_domain" not in codes
    homograph = next(f for f in result.findings if f.code == "homograph_brand_impersonation")
    assert homograph.contribution == 60


def test_domain_analysis_handles_ip_hosts_without_domain_findings():
    domain_result = analyze_domain("8.8.8.8", is_ip_address=True)

    assert domain_result.findings == []
    assert domain_result.parts.is_ip_address is True
    assert domain_result.parts.subdomains == ()


def test_new_scan_api_exposes_extended_fields_without_breaking_old_routes(client):
    response = submit_scan(client, "https://PayPa1.com/")
    assert response.status_code == 201
    body = response.json()

    assert body["hostname"] == "paypa1.com"
    assert body["submitted_hostname"] == "PayPa1.com"
    assert body["unicode_hostname"] == "paypa1.com"
    assert body["effective_tld"] == "com"
    assert body["registered_domain"] == "paypa1.com"
    assert body["features"]["effective_tld"] == "com"
    assert body["features"]["subdomains"] == []
    assert body["features"]["is_private_suffix"] is False
    assert body["features"]["is_idn"] is False
    assert body["features"]["submitted_hostname"] == "PayPa1.com"
    assert body["risk_score"] == 35
    assert body["risk_level"] == "medium"

    finding = next(f for f in body["findings"] if f["code"] == "typosquatting_domain")
    for key in (
        "code",
        "name",
        "description",
        "severity",
        "contribution",
        "category",
        "detection_method",
        "evidence",
        "matched_brand",
        "matched_brand_name",
        "expected_domain",
        "observed_domain",
        "similarity",
        "confidence",
    ):
        assert key in finding, key
    assert finding["matched_brand"] == "paypal"
    assert finding["expected_domain"] == "paypal.com"
    assert finding["observed_domain"] == "paypa1.com"
    assert finding["category"] == "typosquatting"
    assert finding["detection_method"] == "number_substitution"
    assert 0.0 < finding["similarity"] < 1.0
    assert finding["evidence"]["registered_domain"] == "paypa1.com"

    # Phase 1 findings keep their original compact shape (no null extension keys).
    https_finding = next(f for f in body["findings"] if f["code"] == "https_enabled")
    assert set(https_finding) == {"code", "name", "description", "severity", "contribution"}

    detail = client.get(f"/api/scans/{body['scan_id']}")
    assert detail.status_code == 200
    detail_body = detail.json()
    assert detail_body["findings"] == body["findings"]
    assert detail_body["features"] == body["features"]
    assert detail_body["submitted_hostname"] == "PayPa1.com"
    assert detail_body["risk_score"] == 35

    history = client.get("/api/scans", params={"q": "paypa1"}).json()
    assert history["total"] == 1
    item = history["items"][0]
    assert item["scan_id"] == body["scan_id"]
    assert item["findings"] == body["findings"]


def test_unicode_submission_preserves_original_and_safe_representations_via_api(client):
    response = submit_scan(client, "https://раураl.com/")
    assert response.status_code == 201
    body = response.json()

    assert body["submitted_hostname"] == "раураl.com"
    assert body["hostname"] == "xn--l-7sba6dbr.com"
    assert body["unicode_hostname"] == "раураl.com"
    assert body["features"]["is_idn"] is True
    finding = next(f for f in body["findings"] if f["code"] == "homograph_brand_impersonation")
    assert finding["matched_brand"] == "paypal"
    assert finding["evidence"]["unicode_label"] == "раураl"
    assert finding["evidence"]["punycode_labels"] == ["xn--l-7sba6dbr"]


def test_old_stored_phase1_record_stays_readable_without_migration(client, db_session):
    old_findings = [
        {
            "code": "https_enabled",
            "name": "HTTPS enabled",
            "description": "The URL uses HTTPS. HTTPS alone does not make a site legitimate.",
            "severity": "info",
            "contribution": 0,
        }
    ]
    record = Scan(
        submitted_url="https://paypa1.com/",
        normalized_url="https://paypa1.com/",
        hostname="paypa1.com",
        risk_score=5,
        risk_level="low",
        scan_status="completed",
        findings_json=json.dumps(old_findings),
    )
    db_session.add(record)
    db_session.commit()
    db_session.refresh(record)

    response = client.get(f"/api/scans/{record.id}")
    assert response.status_code == 200
    body = response.json()

    # Stored score, level, and findings stay authoritative; no retroactive re-score.
    assert body["risk_score"] == 5
    assert body["risk_level"] == "low"
    assert body["findings"] == old_findings
    assert set(body["findings"][0]) == {"code", "name", "description", "severity", "contribution"}
    # New display-only feature fields get safe, recomputed values.
    assert body["registered_domain"] == "paypa1.com"
    assert body["effective_tld"] == "com"
    assert body["submitted_hostname"] == "paypa1.com"
    assert body["unicode_hostname"] == "paypa1.com"
    assert body["features"]["effective_tld"] == "com"
    assert body["features"]["subdomains"] == []
    assert body["features"]["is_private_suffix"] is False
    assert body["features"]["is_idn"] is False

    history = client.get("/api/scans").json()
    assert history["items"][0]["findings"] == old_findings
    assert history["items"][0]["risk_score"] == 5


def test_old_and_new_finding_shapes_deserialize_and_serialize_safely():
    old = ScanFinding.model_validate(
        {
            "code": "https_enabled",
            "name": "HTTPS enabled",
            "description": "Info.",
            "severity": "info",
            "contribution": 0,
        }
    )
    assert old.model_dump() == {
        "code": "https_enabled",
        "name": "HTTPS enabled",
        "description": "Info.",
        "severity": "info",
        "contribution": 0,
    }
    assert old.expected_domain is None
    assert old.similarity is None

    new = ScanFinding.model_validate(
        {
            "code": "typosquatting_domain",
            "name": "Typosquatting look-alike domain",
            "description": "Looks like a brand.",
            "severity": "high",
            "contribution": 35,
            "category": "typosquatting",
            "matched_brand": "paypal",
            "expected_domain": "paypal.com",
            "observed_domain": "paypa1.com",
            "similarity": 0.833,
        }
    )
    dumped = new.model_dump()
    assert dumped["matched_brand"] == "paypal"
    assert dumped["similarity"] == 0.833
    assert "confidence" not in dumped

    with pytest.raises(ValueError):
        ScanFinding.model_validate({**old.model_dump(), "similarity": 1.5})


def test_new_feature_fields_have_safe_defaults():
    features = ScanFeatures(
        hostname="example.com",
        registered_domain="example.com",
        url_length=20,
        subdomain_count=0,
        uses_https=True,
        is_ip_address=False,
        percent_encoding_count=0,
        has_double_encoding=False,
        unusual_port=False,
        excessive_subdomain_depth=False,
    )
    assert features.submitted_hostname == ""
    assert features.unicode_hostname == ""
    assert features.effective_tld == ""
    assert features.subdomains == []
    assert features.is_private_suffix is False
    assert features.is_idn is False


def test_api_scan_runs_offline_without_socket_or_urlopen(client, monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during scan")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)

    response = submit_scan(client, "https://paypal-login.example-attacker.com/")
    assert response.status_code == 201
    body = response.json()
    assert body["registered_domain"] == "example-attacker.com"
    assert any(f["code"] == "deceptive_subdomain" for f in body["findings"])

    parts = split_domain("a.b.example.co.uk")
    assert parts.registered_domain == "example.co.uk"
