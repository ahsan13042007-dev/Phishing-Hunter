"""Middleware tests for request timeouts and body-size limits."""

from __future__ import annotations

import anyio
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.security import RequestBodyLimitMiddleware, RequestTimeoutMiddleware


def build_test_app(*, timeout_seconds: float = 0.05, max_bytes: int = 64) -> FastAPI:
    test_app = FastAPI()
    test_app.add_middleware(RequestTimeoutMiddleware, timeout_seconds=timeout_seconds)
    test_app.add_middleware(RequestBodyLimitMiddleware, max_bytes=max_bytes)

    @test_app.get("/fast")
    async def fast():
        return {"ok": True}

    @test_app.get("/slow")
    async def slow():
        await anyio.sleep(0.3)
        return {"ok": True}

    @test_app.post("/echo")
    async def echo(payload: dict):
        return {"data": payload.get("data", "")}

    return test_app


def test_request_timeout_returns_504_without_blocking_followup_requests():
    with TestClient(build_test_app()) as client:
        timed_out = client.get("/slow")

        assert timed_out.status_code == 504
        assert timed_out.json()["detail"]["code"] == "request_timeout"

        followup = client.get("/fast")
        assert followup.status_code == 200
        assert followup.json() == {"ok": True}


def test_request_body_limit_allows_small_bodies_and_rejects_large_ones():
    with TestClient(build_test_app(max_bytes=64)) as client:
        accepted = client.post("/echo", json={"data": "small"})
        assert accepted.status_code == 200
        assert accepted.json() == {"data": "small"}

        rejected = client.post("/echo", json={"data": "x" * 200})
        assert rejected.status_code == 413
        assert rejected.json()["detail"]["code"] == "payload_too_large"
