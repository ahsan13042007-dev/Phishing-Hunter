"""Aggregate API router mounted under the configured prefix."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.routes import health, scans, stats
from app.core.config import get_settings

settings = get_settings()

api_router = APIRouter(prefix=settings.api_prefix)
api_router.include_router(health.router)
api_router.include_router(scans.router)
api_router.include_router(stats.router)
