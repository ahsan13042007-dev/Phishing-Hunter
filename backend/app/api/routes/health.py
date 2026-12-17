"""System health endpoint."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.database.connection import check_database
from app.schemas.scan import HealthResponse, ErrorResponse

router = APIRouter(tags=["system"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Application and database health",
    responses={503: {"model": HealthResponse, "description": "Database is unreachable"}},
)
def health() -> HealthResponse | JSONResponse:
    settings = get_settings()
    database_ok = check_database()
    payload = HealthResponse(
        status="ok" if database_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        database="connected" if database_ok else "disconnected",
        timestamp=datetime.now(timezone.utc),
    )
    if not database_ok:
        return JSONResponse(status_code=503, content=payload.model_dump(mode="json"))
    return payload
