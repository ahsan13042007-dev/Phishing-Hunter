"""Small helper for constructing extended, explainable findings."""

from __future__ import annotations

from typing import Any, Literal

from app.schemas.scan import ScanFinding, Severity

Confidence = Literal["low", "medium", "high"]


def build_finding(
    *,
    code: str,
    name: str,
    description: str,
    severity: Severity,
    contribution: int,
    category: str | None = None,
    detection_method: str | None = None,
    evidence: dict[str, Any] | None = None,
    matched_brand: str | None = None,
    matched_brand_name: str | None = None,
    expected_domain: str | None = None,
    observed_domain: str | None = None,
    similarity: float | None = None,
    confidence: Confidence | None = None,
) -> ScanFinding:
    if similarity is not None:
        similarity = round(max(0.0, min(1.0, float(similarity))), 3)
    return ScanFinding(
        code=code,
        name=name,
        description=description,
        severity=severity,
        contribution=contribution,
        category=category,
        detection_method=detection_method,
        evidence=evidence,
        matched_brand=matched_brand,
        matched_brand_name=matched_brand_name,
        expected_domain=expected_domain,
        observed_domain=observed_domain,
        similarity=similarity,
        confidence=confidence,
    )
