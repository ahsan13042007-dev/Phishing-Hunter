"""Request and response schemas for the Phase 1 API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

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
    """One explainable indicator from the preliminary analyzer."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(description="Stable identifier used for grouping indicators.")
    name: str = Field(description="Short finding name.")
    description: str = Field(description="Why this indicator matters.")
    severity: Severity = Field(description="Severity of this individual indicator.")
    contribution: int = Field(
        ge=0, le=100, description="Points added to the risk score. Informational findings add 0."
    )


class ScanFeatures(BaseModel):
    """URL characteristics extracted by the offline analyzer."""

    hostname: str
    registered_domain: str = Field(
        description="Approximate registered domain. This is not a full Public Suffix List lookup."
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
