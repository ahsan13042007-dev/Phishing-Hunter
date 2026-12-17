"""Scan pipeline: analyze, persist, retrieve, and aggregate scan records."""

from __future__ import annotations

import json
import logging
import math
from datetime import datetime, timezone

from pydantic import ValidationError
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.security import URLValidationError
from app.database.models import Scan
from app.detectors.url_analyzer import (
    PRELIMINARY_DISCLAIMER,
    RISK_LABELS,
    AnalysisResult,
    analyze_url,
    build_explanation,
)
from app.schemas.scan import (
    RiskDistribution,
    ScanFeatures,
    ScanFinding,
    ScanListItem,
    ScanListResponse,
    ScanResponse,
    StatsResponse,
)

logger = logging.getLogger(__name__)


def _as_utc(value: datetime) -> datetime:
    """SQLite drops timezone information; treat stored values as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _load_findings(raw_json: str) -> list[ScanFinding]:
    """Parse stored findings defensively so one bad row does not break a list."""
    try:
        data = json.loads(raw_json)
        if not isinstance(data, list):
            return []
        return [ScanFinding.model_validate(item) for item in data]
    except (json.JSONDecodeError, TypeError, ValidationError):
        logger.warning("Stored findings_json could not be parsed for a scan record.")
        return []


def _features_for_record(record: Scan) -> tuple[str, ScanFeatures]:
    """Rebuild display-only features from the stored URL (offline).

    The stored risk score, level, and findings stay authoritative. Features are
    recomputed only to keep the database model unchanged (no migration). The
    submitted URL is preferred so the original hostname spelling is preserved.
    """
    try:
        analysis = analyze_url(record.submitted_url)
    except URLValidationError:
        analysis = analyze_url(record.normalized_url)
    return analysis.registered_domain, analysis.features


def _to_scan_response(record: Scan, analysis: AnalysisResult | None = None) -> ScanResponse:
    findings = _load_findings(record.findings_json)
    if analysis is not None:
        registered_domain = analysis.registered_domain
        features = analysis.features
    else:
        registered_domain, features = _features_for_record(record)

    risk_level = record.risk_level if record.risk_level in RISK_LABELS else "low"
    return ScanResponse(
        scan_id=record.id,
        submitted_url=record.submitted_url,
        normalized_url=record.normalized_url,
        hostname=record.hostname,
        submitted_hostname=features.submitted_hostname,
        unicode_hostname=features.unicode_hostname,
        effective_tld=features.effective_tld,
        registered_domain=registered_domain,
        risk_score=record.risk_score,
        risk_level=risk_level,  # type: ignore[arg-type]
        risk_label=RISK_LABELS.get(record.risk_level, "Low Risk"),
        scan_status=record.scan_status,
        findings=findings,
        explanation=build_explanation(record.risk_score, record.risk_level, findings),
        features=features,
        disclaimer=PRELIMINARY_DISCLAIMER,
        created_at=_as_utc(record.created_at),
    )


def _to_list_item(record: Scan) -> ScanListItem:
    findings = _load_findings(record.findings_json)
    risk_level = record.risk_level if record.risk_level in RISK_LABELS else "low"
    return ScanListItem(
        scan_id=record.id,
        submitted_url=record.submitted_url,
        normalized_url=record.normalized_url,
        hostname=record.hostname,
        risk_score=record.risk_score,
        risk_level=risk_level,  # type: ignore[arg-type]
        risk_label=RISK_LABELS.get(record.risk_level, "Low Risk"),
        scan_status=record.scan_status,
        finding_count=len(findings),
        risk_finding_count=sum(1 for finding in findings if finding.contribution > 0),
        findings=findings,
        created_at=_as_utc(record.created_at),
    )


def create_scan(db: Session, raw_url: str) -> ScanResponse:
    """Run the offline analyzer and persist the result.

    Raises ``URLValidationError`` when the URL is invalid or blocked.
    """
    analysis = analyze_url(raw_url)
    record = Scan(
        submitted_url=analysis.submitted_url,
        normalized_url=analysis.normalized_url,
        hostname=analysis.hostname,
        risk_score=analysis.risk_score,
        risk_level=analysis.risk_level,
        scan_status="completed",
        findings_json=json.dumps(
            [finding.model_dump() for finding in analysis.findings], ensure_ascii=True
        ),
    )
    try:
        db.add(record)
        db.commit()
        db.refresh(record)
    except SQLAlchemyError:
        db.rollback()
        raise
    return _to_scan_response(record, analysis)


def get_scan(db: Session, scan_id: int) -> ScanResponse | None:
    record = db.get(Scan, scan_id)
    if record is None:
        return None
    return _to_scan_response(record)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_scans(
    db: Session, *, page: int, page_size: int, query: str | None = None
) -> ScanListResponse:
    """Return a newest-first page of scans, optionally filtered by a text query."""
    filters = []
    normalized_query = (query or "").strip()
    if normalized_query:
        pattern = f"%{_escape_like(normalized_query)}%"
        filters.append(
            or_(
                Scan.submitted_url.ilike(pattern, escape="\\"),
                Scan.normalized_url.ilike(pattern, escape="\\"),
                Scan.hostname.ilike(pattern, escape="\\"),
            )
        )

    count_statement = select(func.count(Scan.id))
    items_statement = select(Scan)
    if filters:
        count_statement = count_statement.where(*filters)
        items_statement = items_statement.where(*filters)

    total = int(db.scalar(count_statement) or 0)
    records = list(
        db.scalars(
            items_statement.order_by(Scan.created_at.desc(), Scan.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    total_pages = math.ceil(total / page_size) if total else 0

    return ScanListResponse(
        items=[_to_list_item(record) for record in records],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        query=normalized_query or None,
    )


def get_stats(db: Session) -> StatsResponse:
    """Aggregate statistics from stored scans only; no demo values are added."""
    low_expr = func.coalesce(func.sum(case((Scan.risk_level == "low", 1), else_=0)), 0)
    medium_expr = func.coalesce(func.sum(case((Scan.risk_level == "medium", 1), else_=0)), 0)
    high_expr = func.coalesce(func.sum(case((Scan.risk_level == "high", 1), else_=0)), 0)
    critical_expr = func.coalesce(
        func.sum(case((Scan.risk_level == "critical", 1), else_=0)), 0
    )
    total_expr = func.count(Scan.id)
    score_sum_expr = func.coalesce(func.sum(Scan.risk_score), 0)

    row = db.execute(
        select(total_expr, low_expr, medium_expr, high_expr, critical_expr, score_sum_expr)
    ).one()
    total = int(row[0] or 0)
    low, medium, high, critical = (int(row[index] or 0) for index in range(1, 5))
    score_sum = int(row[5] or 0)
    average = round(score_sum / total, 1) if total else 0.0

    last_scan_at = db.scalar(
        select(Scan.created_at).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(1)
    )
    return StatsResponse(
        total_scans=total,
        safe_urls=low,
        suspicious_urls=medium,
        high_risk_urls=high + critical,
        risk_distribution=RiskDistribution(low=low, medium=medium, high=high, critical=critical),
        average_risk_score=average,
        last_scan_at=_as_utc(last_scan_at) if last_scan_at is not None else None,
    )
