"""Brand catalog validation and per-domain provenance tests."""

from __future__ import annotations

import copy

from urllib.parse import urlsplit

import pytest

from app.detectors.brand_catalog import (
    BrandCatalogError,
    load_catalog,
    parse_catalog,
)
from app.detectors.domain_utils import split_domain


def _provenance(domain: str, source_url: str | None = None) -> dict:
    return {
        "domain": domain,
        "source_url": source_url or f"https://www.{domain}/",
        "source_reference": f"Official test page for {domain}, reviewed for tests.",
        "verified_on": "2026-12-17",
    }


def _minimal_data():
    return {
        "catalog_version": "test.1",
        "updated": "2026-12-17",
        "description": "Test catalog.",
        "entries": [
            {
                "id": "examplebrand",
                "display_name": "Example Brand",
                "official_domains": [
                    _provenance("example.com"),
                    _provenance("example.co.uk"),
                ],
                "aliases": ["examplebrand", "exbrand"],
                "allowed_subdomains": ["login.example.com"],
                "source_reference": "Official company site, reviewed for tests.",
                "source_url": "https://www.example.com/",
                "catalog_version": "test.1",
            }
        ],
    }


def _reuse_source_url(data):
    shared = "https://www.example.com/provenance"
    data["entries"][0]["official_domains"][0]["source_url"] = shared
    data["entries"][0]["official_domains"][1]["source_url"] = shared


def test_bundled_catalog_is_versioned_and_has_per_domain_provenance():
    catalog = load_catalog()

    assert catalog.version == "2026.12.2"
    assert catalog.updated == "2026-12-17"
    assert len(catalog.brands) >= 10
    for brand in catalog.brands:
        assert brand.id
        assert brand.display_name
        assert brand.official_domains
        assert brand.aliases
        assert brand.source_reference
        assert brand.source_url.startswith("https://")
        assert brand.catalog_version == catalog.version
        assert len(brand.domain_provenance) == len(brand.official_domains)
        source_urls = set()
        for domain in brand.official_domains:
            provenance = brand.provenance_for(domain)
            assert provenance is not None, domain
            assert provenance.domain == domain
            assert provenance.source_url.startswith("https://")
            assert provenance.source_reference
            assert provenance.verified_on
            hostname = urlsplit(provenance.source_url).hostname
            assert hostname is not None
            assert split_domain(hostname).registered_domain in brand.official_domains
            assert provenance.source_url not in source_urls
            source_urls.add(provenance.source_url)


def test_official_domains_are_protected_and_lookup_is_exact():
    catalog = load_catalog()
    paypal = catalog.find_official_brand("paypal.com")
    assert paypal is not None and paypal.id == "paypal"
    assert catalog.find_official_brand("paypal.co.uk") is not None
    assert catalog.find_official_brand("paypa1.com") is None
    assert catalog.find_official_brand("paypal.com.evil.example") is None

    assert catalog.is_allowed_subdomain("login.microsoftonline.com", catalog.get_brand("microsoft"))
    assert not catalog.is_allowed_subdomain("evil.microsoft.com", catalog.get_brand("microsoft"))


def test_bundled_regional_domains_have_domain_specific_provenance():
    catalog = load_catalog()
    paypal = catalog.get_brand("paypal")
    assert paypal is not None
    uk = paypal.provenance_for("paypal.co.uk")
    de = paypal.provenance_for("paypal.de")
    assert uk is not None and de is not None
    assert uk.source_url != de.source_url
    assert uk.source_url.startswith("https://www.paypal.co.uk")
    assert de.source_url.startswith("https://www.paypal.de")


def test_catalog_can_be_extended_with_a_valid_entry():
    data = _minimal_data()
    data["entries"].append(
        {
            "id": "secondbrand",
            "display_name": "Second Brand",
            "official_domains": [_provenance("secondbrand.org")],
            "aliases": ["secondbrand"],
            "allowed_subdomains": [],
            "source_reference": "Official company site, reviewed for tests.",
            "source_url": "https://secondbrand.org/",
            "catalog_version": "test.1",
        }
    )

    catalog = parse_catalog(data)

    assert len(catalog.brands) == 2
    brand = catalog.find_official_brand("secondbrand.org")
    assert brand is not None
    assert brand.display_name == "Second Brand"


def test_valid_per_domain_evidence_is_parsed_and_retained():
    data = _minimal_data()
    data["entries"][0]["official_domains"][1]["source_url"] = (
        "https://www.example.com/uk/site"
    )

    catalog = parse_catalog(data)
    brand = catalog.get_brand("examplebrand")

    assert brand is not None
    assert brand.official_domains == ("example.com", "example.co.uk")
    assert brand.provenance_for("example.com").source_url == "https://www.example.com/"
    assert (
        brand.provenance_for("example.co.uk").source_url
        == "https://www.example.com/uk/site"
    )
    assert brand.provenance_for("example.co.uk").verified_on == "2026-12-17"


@pytest.mark.parametrize(
    "mutation",
    [
        lambda data: data["entries"][0].__setitem__("official_domains", ["example.com"]),
        lambda data: data["entries"][0]["official_domains"][0].pop("domain"),
        lambda data: data["entries"][0]["official_domains"][0].pop("source_url"),
        lambda data: data["entries"][0]["official_domains"][0].pop("source_reference"),
        lambda data: data["entries"][0]["official_domains"][0].pop("verified_on"),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "source_url", "http://www.example.com/"
        ),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "source_url", "not a url"
        ),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "source_url", "https://evil.example/"
        ),
        lambda data: data["entries"][0]["official_domains"][1].__setitem__(
            "source_url", "https://www.example.com/"
        ),
        _reuse_source_url,
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "verified_on", "17-12-2026"
        ),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "extra", "unexpected"
        ),
        lambda data: data["entries"][0]["official_domains"][1].__setitem__(
            "domain", "example.com"
        ),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "domain", "www.example.com"
        ),
        lambda data: data["entries"][0]["official_domains"][0].__setitem__(
            "domain", "*.example.com"
        ),
        lambda data: data["entries"][0]["aliases"].clear(),
        lambda data: data["entries"][0].__setitem__("aliases", ["Bad Alias"]),
        lambda data: data["entries"][0].__setitem__("allowed_subdomains", ["evil.other.com"]),
        lambda data: data["entries"][0].__setitem__("allowed_subdomains", ["example.com"]),
        lambda data: data["entries"][0].pop("source_reference"),
        lambda data: data["entries"][0].pop("source_url"),
        lambda data: data["entries"][0].__setitem__("source_url", "http://example.com/"),
        lambda data: data["entries"][0].__setitem__("source_url", "https://other.example/"),
        lambda data: data["entries"][0].__setitem__("catalog_version", "other"),
        lambda data: data.__setitem__("entries", []),
    ],
)
def test_invalid_catalog_entries_are_rejected(mutation):
    data = _minimal_data()
    mutation(data)
    with pytest.raises(BrandCatalogError):
        parse_catalog(data)


def test_duplicate_domains_and_aliases_are_rejected():
    duplicate_domain = _minimal_data()
    second = copy.deepcopy(duplicate_domain["entries"][0])
    second["id"] = "otherbrand"
    second["aliases"] = ["otherbrand"]
    duplicate_domain["entries"].append(second)
    with pytest.raises(BrandCatalogError):
        parse_catalog(duplicate_domain)

    duplicate_alias = _minimal_data()
    second = copy.deepcopy(duplicate_alias["entries"][0])
    second["id"] = "otherbrand"
    second["official_domains"] = [_provenance("other.example")]
    second["source_url"] = "https://other.example/"
    duplicate_alias["entries"].append(second)
    with pytest.raises(BrandCatalogError):
        parse_catalog(duplicate_alias)


def test_unicode_and_non_registrable_official_domains_are_rejected():
    for domain in ("bücher.example", "example"):
        data = _minimal_data()
        data["entries"][0]["official_domains"] = [_provenance(domain)]
        with pytest.raises(BrandCatalogError):
            parse_catalog(data)
