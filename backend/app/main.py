"""FastAPI application entry point for Phishing Hunter Phase 1."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.router import api_router
from app.core.config import get_settings
from app.core.security import RequestBodyLimitMiddleware, RequestTimeoutMiddleware
from app.database.connection import init_db

settings = get_settings()

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("phishing_hunter")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Create database tables before accepting requests."""
    init_db()
    logger.info("Phishing Hunter API started (version %s).", settings.app_version)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Phase 1 defensive API for offline, explainable URL feature analysis. "
        "It does not visit submitted URLs and does not return confirmed phishing verdicts."
    ),
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url=None,
)

# Starlette inserts each middleware at the front of its stack. Register the
# body limiter first, then the timeout, so the timeout wraps body reading too.
# Register CORS last so it remains outermost and decorates error responses.
app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_bytes)
app.add_middleware(RequestTimeoutMiddleware, timeout_seconds=settings.request_timeout_seconds)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Normalize HTTP errors to `{"detail": {"code", "message"}}`."""
    detail: Any = exc.detail
    if isinstance(detail, dict) and "code" in detail and "message" in detail:
        payload: Any = detail
    else:
        default_codes = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
        }
        payload = {
            "code": default_codes.get(exc.status_code, "http_error"),
            "message": str(detail) if detail else "Request failed.",
        }
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": payload},
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Return safe validation details without echoing submitted input."""
    errors: list[dict[str, str]] = []
    for error in exc.errors()[:20]:
        location = [str(part) for part in error.get("loc", ()) if part != "body"]
        errors.append(
            {
                "field": ".".join(location),
                "message": str(error.get("msg", "Invalid value.")),
                "type": str(error.get("type", "value_error")),
            }
        )
    first_message = errors[0]["message"] if errors else "Request validation failed."
    return JSONResponse(
        status_code=422,
        content={
            "detail": {
                "code": "validation_error",
                "message": f"Invalid request: {first_message}",
                "errors": errors,
            }
        },
    )


@app.exception_handler(SQLAlchemyError)
async def database_exception_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """Do not leak database internals to API clients."""
    logger.exception("Database operation failed.")
    return JSONResponse(
        status_code=503,
        content={
            "detail": {
                "code": "database_unavailable",
                "message": "The database is temporarily unavailable.",
            }
        },
    )


app.include_router(api_router)
