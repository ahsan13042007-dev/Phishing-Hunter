"""Combosquatting and deceptive-subdomain detection tests."""

from __future__ import annotations

import pytest

from app.detectors.url_analyzer import analyze_url


def _brand_risk_findings(url: str):
    result = analyze_url(url)
    return result, [f for f in result.findings if f.contribution > 0 and f.category in {
        "combosquatting", "deceptive_subdomain", "typosquatting", "homograph", "brand"
    }]


@pytest.mark.parametrize(
    ("label", "expected_brand", "expected_terms"),
    [
        ("paypal-login", "paypal", ["login"]),
        ("paypal-security", "paypal", ["security"]),
        ("paypal-verify", "paypal", ["verify"]),
        ("paypal-account", "paypal", ["account"]),
        ("paypal-support", "paypal", ["support"]),
        ("google-verify", "google", ["verify"]),
        ("microsoft-account", "microsoft", ["account"]),
        ("secure-paypal", "paypal", ["secure"]),
        ("paypalverify", "paypal", ["verify"]),
        ("loginapple", "apple", ["login"]),
        ("dhl-login", "dhl", ["login"]),
        ("paypal-login-support", "paypal", ["login", "support"]),
    ],
)
def test_combosquatting_patterns(label, expected_brand, expected_terms):
    result, findings = _brand_risk_findings(f"https://{label}.com/")

    assert len(findings) == 1
    finding = findings[0]
    assert finding.code == "combosquatting_domain"
    assert finding.category == "combosquatting"
    assert finding.detection_method == "brand_plus_lure_term"
    assert finding.severity == "high"
    assert finding.contribution == 35
    assert finding.matched_brand == expected_brand
    assert finding.expected_domain
    assert finding.observed_domain == f"{label}.com"
    assert finding.similarity == 1.0
    assert finding.evidence
    assert finding.evidence["lure_terms"] == expected_terms
    assert "not a confirmed phishing verdict" in finding.description
    assert result.risk_score >= 35


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal.com/login",
        "https://paypal.com/secure/account",
        "https://login.paypal.com/",
        "https://paypal-login.paypal.com/",
        "https://paypal-login.co.uk/",  # not an official domain: should be flagged
        "https://example-login.com/",
        "https://paypal-blog.com/",
        "https://shop.example.com/",
        "https://example.com/paypal-login",
    ],
)
def test_combosquatting_false_positive_controls(url):
    result, findings = _brand_risk_findings(url)
    if "paypal-login.co.uk" in url:
        assert len(findings) == 1
        assert findings[0].category == "combosquatting"
        return
    assert findings == []
    # Brand-owned domains may still produce the informational official-brand finding.
    if "paypal.com" in url:
        assert any(f.code == "protected_brand_domain" and f.contribution == 0 for f in result.findings)


@pytest.mark.parametrize(
    ("url", "expected_registered", "expected_brand"),
    [
        ("https://paypal.example-attacker.com/", "example-attacker.com", "paypal"),
        ("https://login.paypal.attacker.co.uk/", "attacker.co.uk", "paypal"),
        ("https://paypal.com.evil.com/", "evil.com", "paypal"),
        ("https://www.microsoft-login.attacker.com/", "attacker.com", "microsoft"),
        ("https://secure.apple-id.attacker.com/", "attacker.com", "apple"),
        ("https://github.verify-user.co.uk/", "verify-user.co.uk", "github"),
    ],
)
def test_deceptive_subdomain_detection_uses_psl_boundary(
    url, expected_registered, expected_brand
):
    result, findings = _brand_risk_findings(url)

    assert result.registered_domain == expected_registered
    deceptive = [f for f in findings if f.code == "deceptive_subdomain"]
    assert len(deceptive) == 1
    finding = deceptive[0]
    assert finding.category == "deceptive_subdomain"
    assert finding.detection_method == "brand_in_subdomain"
    assert finding.severity == "high"
    assert finding.contribution == 30
    assert finding.matched_brand == expected_brand
    assert finding.observed_domain == expected_registered
    assert finding.expected_domain
    assert finding.similarity == 1.0
    assert finding.evidence
    assert finding.evidence["registered_domain"] == expected_registered
    assert finding.evidence["matched_alias"] in finding.evidence["subdomain_tokens"]


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/paypal/login?brand=paypal.com",
        "https://example.com/?next=https://paypal.com/login",
        "https://login.paypal.com/",
        "https://www.paypal.co.uk/account",
        "https://example-paypal.com/",  # hyphenated registered domain is not a subdomain
    ],
)
def test_brand_in_path_query_or_official_domain_is_not_deceptive_subdomain(url):
    _, findings = _brand_risk_findings(url)

    assert not any(f.code == "deceptive_subdomain" for f in findings)


def test_one_primary_brand_finding_avoids_double_counting():
    result, findings = _brand_risk_findings("https://paypal.paypal-login.com/")

    domain_risk = [
        f
        for f in result.findings
        if f.contribution > 0
        and f.code
        in {
            "combosquatting_domain",
            "deceptive_subdomain",
            "typosquatting_domain",
            "homograph_brand_impersonation",
            "brand_on_unofficial_domain",
            "mixed_script_hostname",
        }
    ]
    assert len(domain_risk) == 1
    assert domain_risk[0].code == "combosquatting_domain"
    assert findings == domain_risk
