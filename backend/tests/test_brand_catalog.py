"""Brand catalog validation and maintenance tests."""

from __future__ import annotations

import copy

import pytest

from app.detectors.brand_catalog import (
    BrandCatalogError,
    load_catalog,
    parse_catalog,
)


def _minimal_data():
    return {
        "catalog_version": "test.1",
        "updated": "2026-12-17",
        "description": "Test catalog.",
        "entries": [
            {
                "id": "examplebrand",
                "display_name": "Example Brand",
                "official_domains": ["example.com", "example.co.uk"],
                "aliases": ["examplebrand", "exbrand"],
                "allowed_subdomains": ["login.example.com"],
                "source_reference": "Official company site, reviewed for tests.",
                "source_url": "https://example.com/",
                "catalog_version": "test.1",
            }
        ],
    }


def test_bundled_catalog_is_versioned_and_well_formed():
    catalog = load_catalog()

    assert catalog.version == "2026.12.1"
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


def test_official_domains_are_protected_and_lookup_is_exact():
    catalog = load_catalog()
    paypal = catalog.find_official_brand("paypal.com")
    assert paypal is not None and paypal.id == "paypal"
    assert catalog.find_official_brand("paypal.co.uk") is not None
    assert catalog.find_official_brand("paypa1.com") is None
    assert catalog.find_official_brand("paypal.com.evil.example") is None

    assert catalog.is_allowed_subdomain("login.microsoftonline.com", catalog.get_brand("microsoft"))
    assert not catalog.is_allowed_subdomain("evil.microsoft.com", catalog.get_brand("microsoft"))


def test_catalog_can_be_extended_with_a_valid_entry():
    data = _minimal_data()
    data["entries"].append(
        {
            "id": "secondbrand",
            "display_name": "Second Brand",
            "official_domains": ["secondbrand.org"],
            "aliases": ["secondbrand"],
            "allowed_subdomains": [],
            "source_reference": "Official company site, reviewed for tests.",
            "source_url": "https://secondbrand.org/",
            "catalog_version": "test.1",
        }
    )

    catalog = parse_catalog(data)

    assert len(catalog.brands) == 2
    assert catalog.find_official_brand("secondbrand.org").display_name == "Second Brand"


@pytest.mark.parametrize(
    "mutation",
    [
        lambda data: data["entries"][0].__setitem__("official_domains", ["www.example.com"]),
        lambda data: data["entries"][0].__setitem__("official_domains", ["*.example.com"]),
        lambda data: data["entries"][0].__setitem__("aliases", []),
        lambda data: data["entries"][0].__setitem__("aliases", ["Bad Alias"]),
        lambda data: data["entries"][0].__setitem__("allowed_subdomains", ["evil.other.com"]),
        lambda data: data["entries"][0].__setitem__("allowed_subdomains", ["example.com"]),
        lambda data: data["entries"][0].pop("source_reference"),
        lambda data: data["entries"][0].pop("source_url"),
        lambda data: data["entries"][0].__setitem__("source_url", "http://example.com/"),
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
    second["official_domains"] = ["other.example"]
    duplicate_alias["entries"].append(second)
    with pytest.raises(BrandCatalogError):
        parse_catalog(duplicate_alias)


def test_unicode_and_non_registrable_official_domains_are_rejected():
    for domain in ("bücher.example", "example"):
        data = _minimal_data()
        data["entries"][0]["official_domains"] = [domain]
        with pytest.raises(BrandCatalogError):
            parse_catalog(data)
