"""Database-backed scan statistics endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.schemas.scan import ErrorResponse, StatsResponse
from app.services import scan_service

router = APIRouter(tags=["scans"])


@router.get(
    "/stats",
    response_model=StatsResponse,
    summary="Get scan statistics from the database",
    responses={
        504: {"model": ErrorResponse, "description": "Request processing timed out"},
    },
)
def get_stats(db: Session = Depends(get_db)) -> StatsResponse:
    return scan_service.get_stats(db)
