"""Request and response schemas for the Phishing Hunter API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer

Severity = Literal["info", "low", "medium", "high", "critical"]
RiskLevel = Literal["low", "medium", "high", "critical"]


class ErrorDetail(BaseModel):
    code: str = Field(description="Machine-readable error code.")
    message: str = Field(description="Human-readable error message.")


class ErrorResponse(BaseModel):
    detail: ErrorDetail


class ScanRequest(BaseModel):
    url: str = Field(
        min_length=1,
        max_length=2048,
        description="Public http:// or https:// URL to analyze offline.",
        examples=["https://example.com/login"],
    )

    @field_validator("url")
    @classmethod
    def strip_outer_whitespace(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL must not be empty.")
        return cleaned


class ScanFinding(BaseModel):
    """One explainable indicator from the offline analyzer.

    Phase 1 findings only set ``code``, ``name``, ``description``, ``severity``,
    and ``contribution``. Extended fields are optional and are omitted from
    JSON when they are ``None``, so historical Phase 1 findings keep their
    original shape.
    """

    model_config = ConfigDict(frozen=True)

    code: str = Field(description="Stable identifier used for grouping indicators.")
    name: str = Field(description="Short finding name.")
    description: str = Field(description="Why this indicator matters.")
    severity: Severity = Field(description="Severity of this individual indicator.")
    contribution: int = Field(
        ge=0, le=100, description="Points added to the risk score. Informational findings add 0."
    )
    category: str | None = Field(
        default=None,
        description="Detection family, for example typosquatting or deceptive_subdomain.",
    )
    detection_method: str | None = Field(
        default=None, description="Specific rule or method that produced this finding."
    )
    evidence: dict[str, Any] | None = Field(
        default=None, description="Structured, human-readable evidence for this finding."
    )
    matched_brand: str | None = Field(
        default=None, description="Stable catalog brand identifier, when a brand matched."
    )
    matched_brand_name: str | None = Field(
        default=None, description="Display name of the matched brand, when applicable."
    )
    expected_domain: str | None = Field(
        default=None, description="Legitimate domain the brand expects, when applicable."
    )
    observed_domain: str | None = Field(
        default=None, description="Observed registered domain or hostname, when applicable."
    )
    similarity: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Text similarity from 0 to 1. It is not a probability of phishing.",
    )
    confidence: Literal["low", "medium", "high"] | None = Field(
        default=None, description="Analyst-facing confidence in the indicator, when applicable."
    )

    @model_serializer(mode="wrap")
    def _omit_unset_fields(self, handler: Any) -> dict[str, Any]:
        data = handler(self)
        return {key: value for key, value in data.items() if value is not None}


class ScanFeatures(BaseModel):
    """URL and domain characteristics extracted by the offline analyzer."""

    hostname: str
    submitted_hostname: str = Field(
        default="", description="Hostname as submitted, before IDNA conversion."
    )
    unicode_hostname: str = Field(
        default="",
        description="Safe Unicode display form of the hostname (NFC, controls escaped).",
    )
    registered_domain: str = Field(
        description="Registered domain from the bundled Public Suffix List (private suffixes included)."
    )
    effective_tld: str = Field(default="", description="Effective public suffix, such as co.uk.")
    subdomains: list[str] = Field(
        default_factory=list,
        description="Subdomain labels below the registered domain, split by the PSL.",
    )
    is_private_suffix: bool = Field(
        default=False, description="True when the registered domain uses a PSL private suffix."
    )
    is_idn: bool = Field(
        default=False, description="True when the hostname uses IDNA/Punycode or Unicode labels."
    )
    url_length: int = Field(description="Length of the normalized URL, excluding any fragment.")
    subdomain_count: int = Field(ge=0)
    uses_https: bool
    is_ip_address: bool
    suspicious_characters: list[str] = Field(
        default_factory=list, description="Suspicious characters or patterns found in path/query."
    )
    percent_encoding_count: int = Field(ge=0)
    has_double_encoding: bool
    suspicious_keywords: list[str] = Field(default_factory=list)
    port: int | None = Field(default=None, description="Explicit non-default port, if present.")
    unusual_port: bool
    excessive_subdomain_depth: bool


class ScanResponse(BaseModel):
    """Full result of a preliminary scan."""

    scan_id: int
    submitted_url: str
    normalized_url: str
    hostname: str
    submitted_hostname: str = Field(
        default="", description="Hostname as submitted, before IDNA conversion."
    )
    unicode_hostname: str = Field(
        default="", description="Safe Unicode display hostname."
    )
    effective_tld: str = Field(default="", description="Public suffix, such as co.uk.")
    registered_domain: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_label: str
    scan_status: str
    findings: list[ScanFinding]
    explanation: str
    features: ScanFeatures
    disclaimer: str
    created_at: datetime


class ScanListItem(BaseModel):
    """Scan summary used in history and activity views."""

    scan_id: int
    submitted_url: str
    normalized_url: str
    hostname: str
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    risk_label: str
    scan_status: str
    finding_count: int = Field(ge=0)
    risk_finding_count: int = Field(ge=0, description="Findings with a contribution above zero.")
    findings: list[ScanFinding]
    created_at: datetime


class ScanListResponse(BaseModel):
    items: list[ScanListItem]
    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1)
    total_pages: int = Field(ge=0)
    query: str | None = None


class RiskDistribution(BaseModel):
    low: int = Field(ge=0)
    medium: int = Field(ge=0)
    high: int = Field(ge=0)
    critical: int = Field(ge=0)


class StatsResponse(BaseModel):
    total_scans: int = Field(ge=0)
    safe_urls: int = Field(ge=0, description="Scans classified as low risk.")
    suspicious_urls: int = Field(ge=0, description="Scans classified as medium risk.")
    high_risk_urls: int = Field(ge=0, description="Scans classified as high or critical risk.")
    risk_distribution: RiskDistribution
    average_risk_score: float = Field(ge=0, le=100)
    last_scan_at: datetime | None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str
    version: str
    database: Literal["connected", "disconnected"]
    timestamp: datetime
