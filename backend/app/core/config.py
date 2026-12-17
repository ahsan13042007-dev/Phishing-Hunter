"""Environment-based application settings.

All values have safe defaults for local development. Secrets are never stored
in this module; set overrides with environment variables.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

# backend/app/core/config.py -> repository root
REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATABASE_PATH = REPOSITORY_ROOT / "data" / "phishing_hunter.db"
DEFAULT_CORS_ORIGINS = ("http://localhost:8081", "http://127.0.0.1:8081")


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _env_float(name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a number.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}.")
    return value


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse a comma-separated origin list.

    A single wildcard is accepted for local experiments, but the default is an
    explicit allow-list. Entries must be full origins (scheme + host + port).
    """
    if raw is None or raw.strip() == "":
        return DEFAULT_CORS_ORIGINS

    origins: list[str] = []
    for item in raw.split(","):
        origin = item.strip().rstrip("/")
        if not origin:
            continue
        if origin == "*":
            return ("*",)
        if not (origin.startswith("http://") or origin.startswith("https://")):
            raise ValueError("CORS_ORIGINS entries must start with http:// or https://.")
        origins.append(origin)

    if not origins:
        raise ValueError("CORS_ORIGINS must contain at least one origin.")
    return tuple(dict.fromkeys(origins))


@dataclass(frozen=True)
class Settings:
    app_name: str
    app_version: str
    api_prefix: str
    database_url: str
    cors_origins: tuple[str, ...]
    max_request_bytes: int
    request_timeout_seconds: float
    max_url_length: int
    log_level: str


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings once from the environment."""
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        database_url = f"sqlite:///{DEFAULT_DATABASE_PATH}"

    log_level = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"
    if log_level not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
        log_level = "INFO"

    return Settings(
        app_name="Phishing Hunter API",
        app_version="0.2.0",
        api_prefix="/api",
        database_url=database_url,
        cors_origins=_parse_cors_origins(os.getenv("CORS_ORIGINS")),
        max_request_bytes=_env_int("MAX_REQUEST_BYTES", 16_384, minimum=512, maximum=1_048_576),
        request_timeout_seconds=_env_float(
            "REQUEST_TIMEOUT_SECONDS", 10.0, minimum=1.0, maximum=120.0
        ),
        max_url_length=2048,
        log_level=log_level,
    )
