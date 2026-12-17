"""Shared pytest fixtures.

Environment variables are set before importing the app so the test suite uses
its own temporary SQLite database and never touches the development database.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

_TEST_DIR = Path(tempfile.mkdtemp(prefix="phishing_hunter_tests_"))
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DIR / 'test.db'}"
os.environ["CORS_ORIGINS"] = "http://localhost:8081,http://127.0.0.1:8081"
os.environ["MAX_REQUEST_BYTES"] = "16384"
os.environ["REQUEST_TIMEOUT_SECONDS"] = "5"
os.environ["LOG_LEVEL"] = "WARNING"

from fastapi.testclient import TestClient  # noqa: E402

from app.database.connection import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    """Provide a TestClient with a clean database for each test."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def db_session():
    """Direct database session for persistence assertions."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture(scope="session", autouse=True)
def _remove_test_database():
    yield
    engine.dispose()
    shutil.rmtree(_TEST_DIR, ignore_errors=True)


def submit_scan(client: TestClient, url: str):
    """Small helper for tests that need a scan."""
    return client.post("/api/scan", json={"url": url})
