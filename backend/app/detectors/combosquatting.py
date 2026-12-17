"""Combosquatting detection: a brand name plus a misleading lure term."""

from __future__ import annotations

import re

from app.detectors.brand_catalog import BrandCatalog
from app.detectors.domain_utils import DomainParts
from app.detectors.finding_factory import build_finding
from app.schemas.scan import ScanFinding

COMBOSQUAT_LURE_TERMS: frozenset[str] = frozenset(
    {
        "account",
        "admin",
        "administration",
        "alert",
        "app",
        "auth",
        "authenticate",
        "billing",
        "care",
        "center",
        "confirm",
        "customer",
        "help",
        "id",
        "login",
        "official",
        "online",
        "passwd",
        "password",
        "payment",
        "portal",
        "protect",
        "recover",
        "safe",
        "safety",
        "secure",
        "security",
        "service",
        "signin",
        "support",
        "team",
        "unlock",
        "update",
        "verification",
        "verify",
        "wallet",
        "web",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _lure_terms_for_label(label: str, alias: str) -> list[str]:
    tokens = _TOKEN_RE.findall(label)
    if alias in tokens:
        return sorted({token for token in tokens if token != alias and token in COMBOSQUAT_LURE_TERMS})
    for term in COMBOSQUAT_LURE_TERMS:
        if label == f"{alias}{term}" or label == f"{term}{alias}":
            return [term]
    return []


def detect_combosquatting(parts: DomainParts, catalog: BrandCatalog) -> list[ScanFinding]:
    """Detect brand-plus-lure registered labels such as ``brand-login``."""
    if parts.is_ip_address or not parts.domain_label or parts.domain_label.startswith("xn--"):
        return []

    label = parts.domain_label.lower()
    findings: list[ScanFinding] = []
    for alias, brand in catalog.aliases():
        if len(alias) < 3 or len(alias) > len(label):
            continue
        lure_terms = _lure_terms_for_label(label, alias)
        if not lure_terms:
            continue
        expected_domain = brand.official_domains[0]
        findings.append(
            build_finding(
                code="combosquatting_domain",
                name="Combosquatting domain",
                description=(
                    f"The registered domain '{parts.registered_domain}' combines the "
                    f"protected brand {brand.display_name} ('{alias}') with misleading "
                    f"term(s): {', '.join(lure_terms)}. Legitimate {brand.display_name} "
                    f"pages usually stay on official domains such as {expected_domain}. "
                    "Legitimate login or support pages can also use these words, so this "
                    "is a suspicious signal, not a confirmed phishing verdict."
                ),
                severity="high",
                contribution=35,
                category="combosquatting",
                detection_method="brand_plus_lure_term",
                evidence={
                    "observed_label": label,
                    "matched_alias": alias,
                    "lure_terms": lure_terms,
                    "registered_domain": parts.registered_domain,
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
