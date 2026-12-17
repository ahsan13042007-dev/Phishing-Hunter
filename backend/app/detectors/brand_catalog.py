"""Curated brand-domain catalog loader and validation.

The catalog is a versioned JSON file next to this module. Loading validates
the structure, checks official domains against the bundled Public Suffix
List, and requires first-party provenance for every official domain.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import SplitResult, urlsplit

from app.detectors.domain_utils import split_domain

CATALOG_PATH = Path(__file__).with_name("data") / "brand_catalog.json"
_ALIAS_RE = re.compile(r"^[a-z0-9-]{3,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_PROVENANCE_KEYS = frozenset({"domain", "source_url", "source_reference", "verified_on"})


class BrandCatalogError(ValueError):
    """Raised when the brand catalog is missing or malformed."""


@dataclass(frozen=True)
class DomainProvenance:
    """First-party evidence for one official registered domain."""

    domain: str
    source_url: str
    source_reference: str
    verified_on: str


@dataclass(frozen=True)
class Brand:
    """One protected brand entry."""

    id: str
    display_name: str
    official_domains: tuple[str, ...]
    domain_provenance: tuple[DomainProvenance, ...]
    aliases: tuple[str, ...]
    allowed_subdomains: tuple[str, ...]
    source_reference: str
    source_url: str
    catalog_version: str

    def provenance_for(self, domain: str) -> DomainProvenance | None:
        target = domain.lower().rstrip(".")
        for item in self.domain_provenance:
            if item.domain == target:
                return item
        return None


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


def _parse_https_url(url: str, *, context: str, key: str) -> SplitResult:
    if any(character.isspace() or ord(character) < 32 for character in url):
        raise BrandCatalogError(f"{context}: '{key}' must not contain whitespace or control characters.")
    if "\\" in url:
        raise BrandCatalogError(f"{context}: '{key}' must not contain backslashes.")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise BrandCatalogError(f"{context}: '{key}' must be an absolute https:// URL.")
    if parsed.username is not None or parsed.password is not None:
        raise BrandCatalogError(f"{context}: '{key}' must not contain credentials.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise BrandCatalogError(f"{context}: '{key}' has an invalid port.") from exc
    return parsed


def _validate_verified_on(value: str, *, context: str) -> str:
    if not _DATE_RE.fullmatch(value):
        raise BrandCatalogError(f"{context}: 'verified_on' must use YYYY-MM-DD.")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise BrandCatalogError(f"{context}: 'verified_on' is not a valid date.") from exc
    return value


def _parse_official_domains(
    entry: dict[str, Any], *, context: str
) -> tuple[tuple[str, ...], tuple[DomainProvenance, ...]]:
    raw_domains = entry.get("official_domains")
    if not isinstance(raw_domains, list) or not raw_domains:
        raise BrandCatalogError(f"{context}: at least one official domain is required.")

    domains: list[str] = []
    provenance: list[DomainProvenance] = []
    seen_domains: set[str] = set()
    for index, item in enumerate(raw_domains):
        item_context = f"{context} official_domains[{index}]"
        if not isinstance(item, dict):
            raise BrandCatalogError(
                f"{item_context}: each official domain needs a provenance object with "
                "domain, source_url, source_reference, and verified_on."
            )
        unknown_keys = set(item) - _PROVENANCE_KEYS
        if unknown_keys:
            raise BrandCatalogError(
                f"{item_context}: unknown provenance field(s): {', '.join(sorted(unknown_keys))}."
            )
        domain = _validate_official_domain(
            _require_string(item, "domain", context=item_context), context=item_context
        )
        if domain in seen_domains:
            raise BrandCatalogError(f"{context}: duplicate official domain '{domain}'.")
        seen_domains.add(domain)
        source_url = _require_string(item, "source_url", context=item_context)
        _parse_https_url(source_url, context=item_context, key="source_url")
        source_reference = _require_string(item, "source_reference", context=item_context)
        verified_on = _validate_verified_on(
            _require_string(item, "verified_on", context=item_context), context=item_context
        )
        domains.append(domain)
        provenance.append(
            DomainProvenance(
                domain=domain,
                source_url=source_url,
                source_reference=source_reference,
                verified_on=verified_on,
            )
        )

    official_domains = tuple(domains)
    official_set = set(official_domains)
    seen_urls: set[str] = set()
    for item in provenance:
        item_context = f"{context} domain '{item.domain}'"
        parsed = _parse_https_url(item.source_url, context=item_context, key="source_url")
        hostname = (parsed.hostname or "").lower().rstrip(".")
        host_parts = split_domain(hostname)
        if host_parts.is_ip_address or host_parts.registered_domain not in official_set:
            raise BrandCatalogError(
                f"{item_context}: provenance source_url must be hosted on one of the brand's "
                "official domains."
            )
        if host_parts.registered_domain != item.domain and parsed.path in {"", "/"}:
            raise BrandCatalogError(
                f"{item_context}: cross-domain provenance must point to a specific page, "
                "not a brand homepage."
            )
        if item.source_url in seen_urls:
            raise BrandCatalogError(
                f"{item_context}: provenance source_url is reused by another official domain."
            )
        seen_urls.add(item.source_url)

    return official_domains, tuple(provenance)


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
        official_domains, domain_provenance = _parse_official_domains(entry, context=context)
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
        parsed_source = _parse_https_url(source_url, context=context, key="source_url")
        source_host = (parsed_source.hostname or "").lower().rstrip(".")
        source_parts = split_domain(source_host)
        if source_parts.is_ip_address or source_parts.registered_domain not in official_domains:
            raise BrandCatalogError(
                f"{context}: 'source_url' must be hosted on one of the brand's official domains."
            )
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
                domain_provenance=domain_provenance,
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
