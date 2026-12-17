"""Orchestrator for offline brand and look-alike domain intelligence.

All domain detectors run offline against the bundled PSL snapshot and the
curated brand catalog. At most one positive-point brand/domain finding is
returned per scan, chosen by contribution and confidence, so overlapping
variations of the same look-alike domain are not double-counted. Informational
findings (official brand domain, benign IDN) add zero points.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.detectors.brand_catalog import BrandCatalog, load_catalog
from app.detectors.combosquatting import detect_combosquatting
from app.detectors.deceptive_subdomain import detect_deceptive_subdomain
from app.detectors.domain_utils import DomainParts, cached_split_domain
from app.detectors.finding_factory import build_finding
from app.detectors.homograph import detect_homograph
from app.detectors.typosquatting import detect_typosquatting
from app.schemas.scan import ScanFinding

_DOMAIN_PRIORITY: dict[str, int] = {
    "homograph_brand_impersonation": 0,
    "typosquatting_domain": 1,
    "combosquatting_domain": 2,
    "brand_on_unofficial_domain": 3,
    "deceptive_subdomain": 4,
    "mixed_script_hostname": 5,
}

# Contributions are fixed, one-tier values. The orchestrator keeps only one
# positive-point domain finding, so these values are never added together for
# the same look-alike domain.
BRAND_DOMAIN_WEIGHTS: dict[str, int] = {
    "homograph_brand_impersonation": 60,
    "typosquatting_domain": 35,
    "combosquatting_domain": 35,
    "brand_on_unofficial_domain": 35,
    "deceptive_subdomain": 30,
    "mixed_script_hostname": 30,
}


@dataclass(frozen=True)
class DomainIntelligenceResult:
    parts: DomainParts
    findings: list[ScanFinding]


def _primary_sort_key(finding: ScanFinding) -> tuple[object, ...]:
    return (
        -(finding.contribution or 0),
        -(finding.similarity if finding.similarity is not None else 0.0),
        _DOMAIN_PRIORITY.get(finding.code, 99),
        finding.matched_brand or "",
        finding.observed_domain or "",
        finding.detection_method or "",
    )


def analyze_domain(
    hostname: str,
    *,
    is_ip_address: bool = False,
    catalog: BrandCatalog | None = None,
) -> DomainIntelligenceResult:
    """Run all offline domain intelligence checks for one normalized hostname."""
    parts = cached_split_domain(hostname, is_ip_address=is_ip_address)
    if parts.is_ip_address:
        return DomainIntelligenceResult(parts=parts, findings=[])

    active_catalog = catalog or load_catalog()
    official_brand = active_catalog.find_official_brand(parts.registered_domain)
    if official_brand is not None:
        allowed = active_catalog.is_allowed_subdomain(parts.hostname, official_brand)
        provenance = official_brand.provenance_for(parts.registered_domain)
        info = build_finding(
            code="protected_brand_domain",
            name="Official protected brand domain",
            description=(
                f"'{parts.registered_domain}' is listed as an official domain for "
                f"{official_brand.display_name}. Brand names on brand-owned domains "
                "are not flagged as impersonation."
            ),
            severity="info",
            contribution=0,
            category="brand",
            detection_method="official_brand_domain",
            evidence={
                "registered_domain": parts.registered_domain,
                "official_domains": list(official_brand.official_domains),
                "allowed_subdomain": allowed,
                "catalog_version": official_brand.catalog_version,
                "source_reference": (
                    provenance.source_reference
                    if provenance is not None
                    else official_brand.source_reference
                ),
                "source_url": (
                    provenance.source_url if provenance is not None else official_brand.source_url
                ),
                "provenance_verified_on": (
                    provenance.verified_on if provenance is not None else None
                ),
            },
            matched_brand=official_brand.id,
            matched_brand_name=official_brand.display_name,
            expected_domain=official_brand.official_domains[0],
            observed_domain=parts.registered_domain,
            confidence="high",
        )
        return DomainIntelligenceResult(parts=parts, findings=[info])

    homograph_findings = detect_homograph(parts, active_catalog)
    candidates: list[ScanFinding] = []
    candidates.extend(homograph_findings)
    candidates.extend(detect_typosquatting(parts, active_catalog))
    candidates.extend(detect_combosquatting(parts, active_catalog))
    candidates.extend(detect_deceptive_subdomain(parts, active_catalog))

    risk_candidates = [finding for finding in candidates if finding.contribution > 0]
    info_candidates = [finding for finding in candidates if finding.contribution == 0]

    findings: list[ScanFinding] = []
    if risk_candidates:
        risk_candidates.sort(key=_primary_sort_key)
        findings.append(risk_candidates[0])
    findings.extend(info_candidates)
    return DomainIntelligenceResult(parts=parts, findings=findings)
