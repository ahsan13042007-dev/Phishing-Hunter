"""Unit tests for the deterministic offline URL analyzer."""

from __future__ import annotations

import pytest

from app.core.security import URLValidationError, validate_and_normalize_url
from app.detectors.domain_utils import get_registered_domain
from app.detectors.url_analyzer import (
    PRELIMINARY_DISCLAIMER,
    analyze_url,
    build_explanation,
    classify_risk,
)
from app.schemas.scan import ScanFinding


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low"),
        (1, "low"),
        (29, "low"),
        (30, "medium"),
        (59, "medium"),
        (60, "high"),
        (79, "high"),
        (80, "critical"),
        (99, "critical"),
        (100, "critical"),
    ],
)
def test_risk_scoring_boundaries(score, expected):
    assert classify_risk(score) == expected


@pytest.mark.parametrize("score", [-1, 101, 50.5, "50", None, True])
def test_risk_classification_rejects_invalid_scores(score):
    with pytest.raises(ValueError):
        classify_risk(score)


def test_safe_https_url_scores_zero_and_marks_https_as_informational():
    result = analyze_url("https://example.com/")

    assert result.risk_score == 0
    assert result.risk_level == "low"
    assert result.risk_label == "Low Risk"
    assert result.hostname == "example.com"
    assert result.registered_domain == "example.com"
    assert result.features.uses_https is True
    assert result.features.url_length == 20
    assert result.features.subdomain_count == 0
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.code == "https_enabled"
    assert finding.severity == "info"
    assert finding.contribution == 0
    assert "HTTPS alone does not" in finding.description
    assert "not a confirmed phishing verdict" in result.explanation
    assert "not a confirmed phishing verdict" in PRELIMINARY_DISCLAIMER


def test_url_is_normalized_and_fragment_is_removed():
    normalized = validate_and_normalize_url(
        "  HTTPS://Example.COM:443/Login?next=1#section  "
    )

    assert normalized.submitted_url == "HTTPS://Example.COM:443/Login?next=1#section"
    assert normalized.normalized_url == "https://example.com/Login?next=1"
    assert normalized.scheme == "https"
    assert normalized.hostname == "example.com"
    assert normalized.port is None
    assert normalized.is_ip_address is False


def test_explicit_non_default_port_is_kept_and_flagged():
    result = analyze_url("https://example.com:8443/path")

    assert result.normalized_url == "https://example.com:8443/path"
    assert result.features.port == 8443
    assert result.features.unusual_port is True
    codes = {finding.code: finding for finding in result.findings}
    assert codes["unusual_port"].contribution == 10
    assert result.risk_score == 10


@pytest.mark.parametrize(
    ("hostname", "is_ip", "expected"),
    [
        ("example.com", False, "example.com"),
        ("www.example.co.uk", False, "example.co.uk"),
        ("a.b.example.co.uk", False, "example.co.uk"),
        ("shop.example.com.au", False, "example.com.au"),
        ("foo.blogspot.com", False, "foo.blogspot.com"),
        ("8.8.8.8", True, "8.8.8.8"),
    ],
)
def test_registered_domain_uses_public_suffix_list(hostname, is_ip, expected):
    assert get_registered_domain(hostname, is_ip_address=is_ip) == expected


def test_subdomain_count_and_excessive_depth():
    result = analyze_url("https://a.b.c.example.co.uk/path")

    assert result.features.registered_domain == "example.co.uk"
    assert result.features.subdomain_count == 3
    assert result.features.excessive_subdomain_depth is True
    depth = [f for f in result.findings if f.code == "excessive_subdomain_depth"]
    assert len(depth) == 1
    assert depth[0].contribution == 10
    assert result.risk_score == 10


def test_two_subdomains_do_not_trigger_depth_finding():
    result = analyze_url("https://www.mail.example.com/")

    assert result.features.subdomain_count == 2
    assert result.findings[0].code == "https_enabled"
    assert result.risk_score == 0


def test_url_length_uses_only_the_highest_tier():
    # 20 + 76 = 96 characters -> over 75, not over 120.
    low = analyze_url("https://example.com/" + "a" * 76)
    # 20 + 110 = 130 characters -> over 120, not over 200.
    medium = analyze_url("https://example.com/" + "a" * 110)
    # 20 + 190 = 210 characters -> over 200.
    high = analyze_url("https://example.com/" + "a" * 190)

    for result, expected_points, expected_severity in (
        (low, 5, "low"),
        (medium, 10, "medium"),
        (high, 20, "high"),
    ):
        length_findings = [f for f in result.findings if f.code == "url_length"]
        assert len(length_findings) == 1
        assert length_findings[0].contribution == expected_points
        assert length_findings[0].severity == expected_severity


def test_suspicious_keywords_use_one_tier_and_count_distinct_terms():
    safe = analyze_url("https://example.com/search?q=weather")
    one = analyze_url("https://example.com/login")
    two = analyze_url("https://example.com/login/verify")
    many = analyze_url("https://example.com/login/verify/account/secure/update")

    assert one.features.suspicious_keywords == ["login"]
    assert two.features.suspicious_keywords == ["login", "verify"]
    assert len(many.features.suspicious_keywords) == 5

    assert [f.contribution for f in one.findings if f.code == "suspicious_url_keywords"] == [5]
    assert [f.contribution for f in two.findings if f.code == "suspicious_url_keywords"] == [10]
    keyword_findings = [f for f in many.findings if f.code == "suspicious_url_keywords"]
    assert len(keyword_findings) == 1
    assert keyword_findings[0].contribution == 15
    assert keyword_findings[0].severity == "high"
    assert all(f.code != "suspicious_url_keywords" for f in safe.findings)


def test_encoding_uses_only_the_highest_applicable_tier():
    normal = analyze_url("https://example.com/search?q=hello%20world")
    heavy = analyze_url("https://example.com/a%20b%21c%22d%24e%25f")
    delimiter = analyze_url("https://example.com/a%2Fb%2Fc%2Fd%2Fe%2Ff")
    nested = analyze_url("https://example.com/?q=%2520test%2520again")

    assert normal.features.percent_encoding_count == 1
    assert all(not f.code.endswith("encoding") for f in normal.findings)

    assert heavy.features.percent_encoding_count == 5
    assert [f.code for f in heavy.findings if "encoding" in f.code] == ["heavy_url_encoding"]

    # Delimiters win over "heavy" even though there are many escapes.
    assert [f.code for f in delimiter.findings if "encod" in f.code] == [
        "encoded_url_delimiters"
    ]
    assert nested.features.has_double_encoding is True
    assert [f.code for f in nested.findings if "encoding" in f.code] == ["double_url_encoding"]


def test_suspicious_characters_are_grouped_into_one_finding():
    result = analyze_url("https://example.com/@user@@tag<<<")

    assert result.features.suspicious_characters == ["@", "<"]
    findings = [f for f in result.findings if f.code == "suspicious_url_characters"]
    assert len(findings) == 1
    assert findings[0].contribution == 10
    assert findings[0].severity == "medium"
    assert result.risk_score == 10


def test_http_and_public_ip_are_scored_separately():
    http_only = analyze_url("http://example.com/")
    ip_https = analyze_url("https://8.8.8.8/")
    ip_http = analyze_url("http://8.8.8.8/login")

    assert http_only.risk_score == 10
    assert ip_https.risk_score == 20
    assert ip_http.risk_score == 35
    assert ip_http.risk_level == "medium"
    assert [f.code for f in ip_http.findings] == [
        "ip_address_hostname",
        "unencrypted_scheme",
        "suspicious_url_keywords",
    ]


def test_known_samples_hit_medium_high_and_critical_bands():
    medium = analyze_url("http://8.8.8.8/login")
    high = analyze_url(
        "http://8.8.8.8:8080/login/verify/account/secure?next=https://example.com/" + "a" * 60
    )
    critical = analyze_url(
        "http://8.8.8.8:8080/login@verify/account/secure/update/confirm/recover/unlock<<<"
        "?next=https://example.com/" + "a" * 150 + "&x=%40%2520&y=%2f"
    )

    assert (medium.risk_score, medium.risk_level) == (35, "medium")
    assert (high.risk_score, high.risk_level) == (65, "high")
    assert (critical.risk_score, critical.risk_level) == (100, "critical")
    assert critical.risk_label == "Critical Risk"
    assert sum(f.contribution for f in critical.findings) == 100
    assert len({f.code for f in critical.findings}) == len(critical.findings)
    assert "not a confirmed phishing verdict" in critical.explanation


def test_explanation_mentions_every_scored_finding_and_cap():
    findings = [
        ScanFinding(
            code="a",
            name="First indicator",
            description="First.",
            severity="medium",
            contribution=60,
        ),
        ScanFinding(
            code="b",
            name="Second indicator",
            description="Second.",
            severity="high",
            contribution=55,
        ),
    ]

    explanation = build_explanation(100, "critical", findings)

    assert "First indicator (+60)" in explanation
    assert "Second indicator (+55)" in explanation
    assert "raw total of 115 points is capped at 100" in explanation
    assert explanation.endswith("not a confirmed phishing verdict.")


def test_backslash_is_rejected_before_analysis():
    with pytest.raises(URLValidationError) as exc_info:
        analyze_url("https://example.com\\@evil.test/")
    assert exc_info.value.code == "invalid_url"
