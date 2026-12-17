"""Curated brand-domain catalog loader and validation.

The catalog is a versioned JSON file next to this module. Loading validates
the structure and checks official domains against the bundled Public Suffix
List so an accidental subdomain or typo cannot silently enter the catalog.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from app.detectors.domain_utils import split_domain

CATALOG_PATH = Path(__file__).with_name("data") / "brand_catalog.json"
_ALIAS_RE = re.compile(r"^[a-z0-9-]{3,63}$")


class BrandCatalogError(ValueError):
    """Raised when the brand catalog is missing or malformed."""


@dataclass(frozen=True)
class Brand:
    """One protected brand entry."""

    id: str
    display_name: str
    official_domains: tuple[str, ...]
    aliases: tuple[str, ...]
    allowed_subdomains: tuple[str, ...]
    source_reference: str
    source_url: str
    catalog_version: str


class BrandCatalog:
    """Validated, indexed view of the protected brand catalog."""

    def __init__(
        self,
        *,
        version: str,
        updated: str,
        description: str,
        brands: Iterable[Brand],
    ) -> None:
        self.version = version
        self.updated = updated
        self.description = description
        self.brands = tuple(brands)
        self._by_id: dict[str, Brand] = {}
        self._by_domain: dict[str, Brand] = {}
        self._by_alias: dict[str, Brand] = {}

        for brand in self.brands:
            if brand.id in self._by_id:
                raise BrandCatalogError(f"Duplicate brand id: {brand.id}")
            self._by_id[brand.id] = brand
            for domain in brand.official_domains:
                if domain in self._by_domain:
                    raise BrandCatalogError(
                        f"Official domain {domain} is listed for more than one brand."
                    )
                self._by_domain[domain] = brand
            for alias in brand.aliases:
                if alias in self._by_alias:
                    raise BrandCatalogError(
                        f"Alias {alias} is listed for more than one brand."
                    )
                self._by_alias[alias] = brand

    def find_official_brand(self, registered_domain: str) -> Brand | None:
        """Return the brand that owns a registered domain, if any."""
        return self._by_domain.get(registered_domain.lower().rstrip("."))

    def get_brand(self, brand_id: str) -> Brand | None:
        return self._by_id.get(brand_id)

    def aliases(self) -> tuple[tuple[str, Brand], ...]:
        """Return deterministic ``(alias, brand)`` pairs sorted by alias."""
        return tuple(sorted(self._by_alias.items(), key=lambda item: item[0]))

    def brands_for_alias(self, alias: str) -> tuple[Brand, ...]:
        brand = self._by_alias.get(alias)
        return (brand,) if brand is not None else ()

    def is_allowed_subdomain(self, hostname: str, brand: Brand) -> bool:
        """Return True when a hostname is an explicitly listed official subdomain."""
        return hostname.lower().rstrip(".") in brand.allowed_subdomains

    def to_summary(self) -> dict[str, Any]:
        return {
            "catalog_version": self.version,
            "updated": self.updated,
            "brand_count": len(self.brands),
        }


def _require_string(entry: dict[str, Any], key: str, *, context: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise BrandCatalogError(f"{context}: '{key}' must be a non-empty string.")
    return value.strip()


def _require_string_list(entry: dict[str, Any], key: str, *, context: str) -> tuple[str, ...]:
    value = entry.get(key)
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise BrandCatalogError(f"{context}: '{key}' must be a list of non-empty strings.")
    return tuple(item.strip().lower() for item in value)


def _validate_official_domain(domain: str, *, context: str) -> str:
    if not domain or domain != domain.lower() or any(character.isspace() for character in domain):
        raise BrandCatalogError(f"{context}: official domain '{domain}' must be lowercase ASCII.")
    try:
        domain.encode("ascii")
    except UnicodeError as exc:
        raise BrandCatalogError(
            f"{context}: official domain '{domain}' must be ASCII/Punycode."
        ) from exc
    if "*" in domain:
        raise BrandCatalogError(f"{context}: wildcard official domains are not allowed.")
    parts = split_domain(domain)
    if parts.is_ip_address or parts.effective_tld == "":
        raise BrandCatalogError(f"{context}: '{domain}' is not a registrable domain.")
    if parts.registered_domain != domain or parts.is_public_suffix_only:
        raise BrandCatalogError(
            f"{context}: '{domain}' must be a registered domain, not a subdomain or public suffix."
        )
    return domain


def parse_catalog(data: dict[str, Any]) -> BrandCatalog:
    """Validate catalog JSON data and return an indexed catalog."""
    if not isinstance(data, dict):
        raise BrandCatalogError("Catalog root must be a JSON object.")
    catalog_version = _require_string(data, "catalog_version", context="catalog")
    updated = _require_string(data, "updated", context="catalog")
    description = str(data.get("description", "")).strip()
    raw_entries = data.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise BrandCatalogError("Catalog must contain a non-empty 'entries' list.")

    brands: list[Brand] = []
    for index, entry in enumerate(raw_entries):
        context = f"entry {index}"
        if not isinstance(entry, dict):
            raise BrandCatalogError(f"{context}: entry must be an object.")
        brand_id = _require_string(entry, "id", context=context).lower()
        if not _ALIAS_RE.fullmatch(brand_id):
            raise BrandCatalogError(f"{context}: invalid brand id '{brand_id}'.")
        context = f"entry '{brand_id}'"
        display_name = _require_string(entry, "display_name", context=context)
        official_domains = tuple(
            _validate_official_domain(domain, context=context)
            for domain in _require_string_list(entry, "official_domains", context=context)
        )
        if not official_domains:
            raise BrandCatalogError(f"{context}: at least one official domain is required.")
        aliases = _require_string_list(entry, "aliases", context=context)
        if not aliases:
            raise BrandCatalogError(f"{context}: at least one alias is required.")
        for alias in aliases:
            if not _ALIAS_RE.fullmatch(alias):
                raise BrandCatalogError(f"{context}: invalid alias '{alias}'.")
        allowed_subdomains = _require_string_list(entry, "allowed_subdomains", context=context)
        for hostname in allowed_subdomains:
            if not any(hostname.endswith(f".{domain}") for domain in official_domains):
                raise BrandCatalogError(
                    f"{context}: allowed subdomain '{hostname}' is not below an official domain."
                )
            parts = split_domain(hostname)
            if parts.registered_domain not in official_domains or not parts.subdomains:
                raise BrandCatalogError(
                    f"{context}: allowed subdomain '{hostname}' must be a real subdomain."
                )
        source_reference = _require_string(entry, "source_reference", context=context)
        source_url = _require_string(entry, "source_url", context=context)
        if not source_url.startswith("https://"):
            raise BrandCatalogError(f"{context}: 'source_url' must use https://.")
        entry_version = _require_string(entry, "catalog_version", context=context)
        if entry_version != catalog_version:
            raise BrandCatalogError(
                f"{context}: catalog_version '{entry_version}' does not match '{catalog_version}'."
            )
        brands.append(
            Brand(
                id=brand_id,
                display_name=display_name,
                official_domains=official_domains,
                aliases=aliases,
                allowed_subdomains=allowed_subdomains,
                source_reference=source_reference,
                source_url=source_url,
                catalog_version=entry_version,
            )
        )

    return BrandCatalog(
        version=catalog_version,
        updated=updated,
        description=description,
        brands=brands,
    )


@lru_cache(maxsize=1)
def load_catalog() -> BrandCatalog:
    """Load and validate the bundled catalog once per process."""
    try:
        raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BrandCatalogError(f"Brand catalog could not be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BrandCatalogError(f"Brand catalog is not valid JSON: {exc}") from exc
    return parse_catalog(raw)
