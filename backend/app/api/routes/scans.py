"""URL scan submission, history, and detail endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy.orm import Session

from app.core.security import URLValidationError
from app.database.connection import get_db
from app.schemas.scan import (
    ErrorResponse,
    ScanListResponse,
    ScanRequest,
    ScanResponse,
)
from app.services import scan_service

router = APIRouter(tags=["scans"])

_COMMON_ERROR_RESPONSES = {
    413: {"model": ErrorResponse, "description": "Request body is too large"},
    422: {"model": ErrorResponse, "description": "Request validation failed"},
    504: {"model": ErrorResponse, "description": "Request processing timed out"},
}


@router.post(
    "/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze a URL offline with URL heuristics and domain intelligence",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid, unsupported, or non-public URL"},
        **_COMMON_ERROR_RESPONSES,
    },
)
def submit_scan(payload: ScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    """Validate a URL, run the offline analyzer, and save the result in SQLite."""
    try:
        return scan_service.create_scan(db, payload.url)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": exc.code, "message": exc.message},
        ) from exc


@router.get(
    "/scans",
    response_model=ScanListResponse,
    summary="List saved scans with pagination and optional text search",
    responses=_COMMON_ERROR_RESPONSES,
)
def get_scans(
    page: Annotated[int, Query(ge=1, description="One-based page number")] = 1,
    page_size: Annotated[int, Query(ge=1, le=100, description="Items per page (1-100)")] = 10,
    q: Annotated[
        str | None,
        Query(max_length=200, description="Optional case-insensitive filter on URL and hostname"),
    ] = None,
    db: Session = Depends(get_db),
) -> ScanListResponse:
    return scan_service.list_scans(db, page=page, page_size=page_size, query=q)


@router.get(
    "/scans/{scan_id}",
    response_model=ScanResponse,
    summary="Get one saved scan",
    responses={
        404: {"model": ErrorResponse, "description": "Scan not found"},
        **_COMMON_ERROR_RESPONSES,
    },
)
def get_scan_detail(
    scan_id: Annotated[int, Path(ge=1, description="Scan identifier")],
    db: Session = Depends(get_db),
) -> ScanResponse:
    scan = scan_service.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "scan_not_found", "message": f"Scan {scan_id} was not found."},
        )
    return scan
