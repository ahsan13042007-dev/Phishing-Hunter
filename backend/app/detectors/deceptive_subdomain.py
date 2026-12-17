"""Deceptive-subdomain detection.

A protected brand in a subdomain is suspicious only when the PSL registered
domain belongs to another organization. Brand words in the path or query
string are never treated as domain impersonation.
"""

from __future__ import annotations

import re

from app.detectors.brand_catalog import BrandCatalog
from app.detectors.domain_utils import DomainParts
from app.detectors.finding_factory import build_finding
from app.schemas.scan import ScanFinding

_SUBDOMAIN_TOKEN_RE = re.compile(r"[a-z0-9]+")


def detect_deceptive_subdomain(parts: DomainParts, catalog: BrandCatalog) -> list[ScanFinding]:
    """Find catalog brand tokens inside subdomains of unrelated domains."""
    if parts.is_ip_address or not parts.subdomains:
        return []

    subdomain_text = parts.subdomain.lower()
    tokens = _SUBDOMAIN_TOKEN_RE.findall(subdomain_text)
    findings: list[ScanFinding] = []

    for alias, brand in catalog.aliases():
        if alias not in tokens:
            continue
        expected_domain = brand.official_domains[0]
        findings.append(
            build_finding(
                code="deceptive_subdomain",
                name="Brand name in a subdomain of another domain",
                description=(
                    f"The subdomain '{subdomain_text}' includes the protected brand "
                    f"{brand.display_name} ('{alias}'), but the registered domain is "
                    f"'{parts.registered_domain}', which is not an official "
                    f"{brand.display_name} domain (for example {expected_domain}). "
                    "Brand names in a path or query string are not treated as domain "
                    "impersonation; only the hostname structure is used."
                ),
                severity="high",
                contribution=30,
                category="deceptive_subdomain",
                detection_method="brand_in_subdomain",
                evidence={
                    "subdomain": subdomain_text,
                    "registered_domain": parts.registered_domain,
                    "matched_alias": alias,
                    "subdomain_tokens": tokens,
                    "official_domain_examples": list(brand.official_domains[:3]),
                },
                matched_brand=brand.id,
                matched_brand_name=brand.display_name,
                expected_domain=expected_domain,
                observed_domain=parts.registered_domain,
                similarity=1.0,
                confidence="high",
            )
        )
    return findings
