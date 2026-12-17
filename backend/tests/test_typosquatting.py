"""Typosquatting detection tests."""

from __future__ import annotations

import pytest

from app.detectors.brand_catalog import load_catalog
from app.detectors.domain_utils import split_domain
from app.detectors.typosquatting import detect_typosquatting, levenshtein_distance
from app.detectors.url_analyzer import analyze_url


def _brand_findings(url: str):
    result = analyze_url(url)
    return result, [f for f in result.findings if f.contribution > 0 and f.matched_brand]


@pytest.mark.parametrize(
    ("url", "expected_method", "expected_brand"),
    [
        ("https://paypael.com/", "character_insertion", "paypal"),
        ("https://paypa.com/", "character_deletion", "paypal"),
        ("https://paypar.com/", "character_substitution", "paypal"),
        ("https://paypla.com/", "transposition", "paypal"),
        ("https://payypal.com/", "repeated_characters", "paypal"),
        ("https://paypall.com/", "repeated_characters", "paypal"),
        ("https://pay-pal.com/", "hyphen_insertion", "paypal"),
        ("https://paypa1.com/", "number_substitution", "paypal"),
        ("https://g00gle.com/", "number_substitution", "google"),
        ("https://faceb00k.com/", "number_substitution", "meta"),
        ("https://rnicrosoft.com/", "ascii_lookalike", "microsoft"),
        ("https://vvhatsapp.com/", "ascii_lookalike", "meta"),
        ("https://paypaI.com/", "ascii_lookalike", "paypal"),
        ("https://gooogle.com/", "repeated_characters", "google"),
        ("https://outlok.com/", "character_deletion", "microsoft"),
        ("https://facebock.com/", "character_substitution", "meta"),
    ],
)
def test_typosquatting_methods_are_detected_with_explainable_fields(
    url, expected_method, expected_brand
):
    result, brand_findings = _brand_findings(url)

    assert len(brand_findings) == 1
    finding = brand_findings[0]
    assert finding.code == "typosquatting_domain"
    assert finding.category == "typosquatting"
    assert finding.detection_method == expected_method
    assert finding.severity == "high"
    assert finding.contribution == 35
    assert finding.matched_brand == expected_brand
    assert finding.matched_brand_name
    assert finding.expected_domain
    assert finding.observed_domain
    assert finding.similarity is not None and 0.0 < finding.similarity < 1.0
    assert finding.evidence is not None
    assert "observed_label" in finding.evidence
    assert "variant_details" in finding.evidence
    assert finding.confidence in {"low", "medium", "high"}
    assert "not a probability" in finding.description
    assert result.risk_score >= 35


def test_typosquatting_compares_registered_labels_not_paths_or_queries():
    result, brand_findings = _brand_findings("https://example.com/paypa1.com/login")

    assert brand_findings == []
    assert result.registered_domain == "example.com"
    assert not any(f.code == "typosquatting_domain" for f in result.findings)


@pytest.mark.parametrize(
    "url",
    [
        "https://paypal.com/",
        "https://www.paypal.co.uk/",
        "https://login.paypal.com/",
        "https://github.com/",
        "https://www.amazon.com.au/",
        "https://example.com/",
        "https://discard.com/",
        "https://goggle.com/",
        "https://cloud.com/",
        "https://papal.com/",
        "https://ample.com/",
        "https://apples.com/",
        "https://example-login.com/",
        "https://snapdeal.com/",
        "https://dh1.com/",  # short brand aliases are not fuzzy-matched
    ],
)
def test_legitimate_and_unrelated_domains_are_not_typosquatted(url):
    _, brand_findings = _brand_findings(url)

    assert brand_findings == []


def test_exact_brand_on_unofficial_domain_is_flagged_but_official_domain_is_not():
    result, brand_findings = _brand_findings("https://paypal.xyz/")

    assert len(brand_findings) == 1
    finding = brand_findings[0]
    assert finding.code == "brand_on_unofficial_domain"
    assert finding.category == "brand"
    assert finding.detection_method == "exact_brand_unofficial_domain"
    assert finding.matched_brand == "paypal"
    assert finding.expected_domain == "paypal.com"
    assert finding.observed_domain == "paypal.xyz"
    assert finding.similarity == 1.0
    assert result.risk_score == 35

    official = analyze_url("https://paypal.com/")
    assert not any(f.contribution > 0 for f in official.findings)
    assert any(f.code == "protected_brand_domain" for f in official.findings)


def test_official_regional_and_owned_domains_are_recognized():
    catalog = load_catalog()
    for domain in (
        "paypal.co.uk",
        "apple.com.au",
        "google.co.jp",
        "microsoftonline.com",
        "office365.com",
        "amazon.in",
        "discord.gg",
        "t.me",
        "lnkd.in",
    ):
        brand = catalog.find_official_brand(domain)
        assert brand is not None, domain
        parts = split_domain(domain)
        assert parts.registered_domain == domain


def test_typosquatting_output_uses_psl_domain_and_similarity_is_bounded():
    parts = split_domain("paypa1.co.uk")
    findings = detect_typosquatting(parts, load_catalog())

    assert len(findings) == 1
    finding = findings[0]
    assert finding.observed_domain == "paypa1.co.uk"
    assert finding.expected_domain == "paypal.com"
    assert finding.similarity == round(1 - levenshtein_distance("paypa1", "paypal") / 6, 3)
    assert 0.5 < finding.similarity <= 1.0


def test_levenshtein_distance_handles_edge_cases():
    assert levenshtein_distance("", "") == 0
    assert levenshtein_distance("abc", "") == 3
    assert levenshtein_distance("", "abc") == 3
    assert levenshtein_distance("paypal", "paypal") == 0
    assert levenshtein_distance("paypa1", "paypal") == 1
