"""Unicode homograph and IDN security tests."""

from __future__ import annotations

import pytest

from app.detectors.domain_utils import to_safe_unicode
from app.detectors.url_analyzer import analyze_url


@pytest.mark.parametrize(
    ("submitted", "expected_brand", "expected_punycode"),
    [
        ("https://раураl.com/", "paypal", "xn--l-7sba6dbr.com"),
        ("https://xn--l-7sba6dbr.com/", "paypal", "xn--l-7sba6dbr.com"),
        ("https://аpple.com/", "apple", "xn--pple-43d.com"),
        ("https://xn--pple-43d.com/", "apple", "xn--pple-43d.com"),
        ("https://аррӏе.com/", "apple", "xn--80ak6aa92e.com"),
        ("https://xn--80ak6aa92e.com/", "apple", "xn--80ak6aa92e.com"),
        ("https://gооgle.com/", "google", "xn--ggle-55da.com"),
    ],
)
def test_brand_homographs_are_detected_online_and_via_punycode(
    submitted, expected_brand, expected_punycode
):
    result = analyze_url(submitted)

    assert result.hostname == expected_punycode
    assert result.features.is_idn is True
    assert result.features.unicode_hostname
    homographs = [f for f in result.findings if f.code == "homograph_brand_impersonation"]
    assert len(homographs) == 1
    finding = homographs[0]
    assert finding.category == "homograph"
    assert finding.detection_method == "unicode_confusable_brand"
    assert finding.severity == "critical"
    assert finding.contribution == 60
    assert finding.matched_brand == expected_brand
    assert finding.expected_domain
    assert finding.observed_domain == expected_punycode
    assert finding.similarity == 1.0
    assert finding.confidence == "high"
    assert finding.evidence
    assert finding.evidence["confusable_characters"]
    assert finding.evidence["skeleton_label"]
    assert expected_punycode.split(".")[0] in finding.evidence["punycode_labels"]
    assert result.risk_score == 60
    assert result.risk_level == "high"
    # Only one positive-point domain finding is returned.
    assert len([f for f in result.findings if f.contribution > 0]) == 1


def test_original_submitted_hostname_is_preserved_for_display():
    result = analyze_url("https://раураl.com/")

    assert result.features.submitted_hostname == "раураl.com"
    assert result.features.hostname == "xn--l-7sba6dbr.com"
    assert result.features.unicode_hostname == "раураl.com"


def test_mixed_script_without_brand_gets_a_suspicious_but_not_brand_finding():
    result = analyze_url("https://exаmple.com/")  # Cyrillic 'а'

    mixed = [f for f in result.findings if f.code == "mixed_script_hostname"]
    assert len(mixed) == 1
    finding = mixed[0]
    assert finding.category == "homograph"
    assert finding.detection_method == "mixed_script_label"
    assert finding.contribution == 30
    assert finding.severity == "high"
    assert finding.matched_brand is None
    assert finding.confidence == "medium"
    assert finding.evidence
    assert "CYRILLIC" in finding.evidence["scripts"]
    assert "LATIN" in finding.evidence["scripts"]
    assert result.risk_score == 30
    assert result.risk_level == "medium"


@pytest.mark.parametrize(
    "url",
    [
        "https://пример.рф/",
        "https://xn--e1afmkfd.xn--p1ai/",
        "https://bücher.example/",
        "https://xn--bcher-kva.example/",
        "https://münchen.de/",
    ],
)
def test_legitimate_internationalized_domains_are_informational_only(url):
    result = analyze_url(url)

    assert result.features.is_idn is True
    assert result.risk_score == 0
    assert result.risk_level == "low"
    assert not any(f.contribution > 0 for f in result.findings)
    info = [f for f in result.findings if f.code == "internationalized_domain"]
    assert len(info) == 1
    assert info[0].severity == "info"
    assert info[0].contribution == 0
    assert info[0].category == "idn"
    assert "Internationalized" in info[0].description


def test_punycode_label_detection_is_recorded_for_benign_idn():
    result = analyze_url("https://xn--bcher-kva.example/")

    info = [f for f in result.findings if f.code == "internationalized_domain"][0]
    assert info.evidence
    assert info.evidence["punycode_labels"] == ["xn--bcher-kva"]
    assert info.evidence["unicode_hostname"] == "bücher.example"
    assert result.features.unicode_hostname == "bücher.example"


def test_idn_homograph_does_not_add_a_separate_mixed_script_finding():
    result = analyze_url("https://раураl.com/")

    codes = [f.code for f in result.findings]
    assert "homograph_brand_impersonation" in codes
    assert "mixed_script_hostname" not in codes
    assert codes.count("homograph_brand_impersonation") == 1


def test_safe_unicode_helper_escapes_invisible_characters():
    assert to_safe_unicode("pay\u200bpal.com") == "pay\\u200Bpal.com"
    assert to_safe_unicode("\u202e.com") == "\\u202E.com"


def test_ascii_example_domain_has_no_idn_finding():
    result = analyze_url("https://example.com/")

    assert result.features.is_idn is False
    assert not any(f.category in {"idn", "homograph"} for f in result.findings)
