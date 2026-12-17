"""Middleware tests for request timeouts and body-size limits."""

from __future__ import annotations

import anyio
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.security import RequestBodyLimitMiddleware, RequestTimeoutMiddleware


def build_test_app(*, timeout_seconds: float = 0.05, max_bytes: int = 64) -> FastAPI:
    test_app = FastAPI()
    # Register body limiting first and timeout second: timeout must wrap the
    # body reader, not just the endpoint that runs after the body is buffered.
    test_app.add_middleware(RequestBodyLimitMiddleware, max_bytes=max_bytes)
    test_app.add_middleware(RequestTimeoutMiddleware, timeout_seconds=timeout_seconds)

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


def test_timeout_covers_slow_request_body_reads():
    async def exercise():
        app = build_test_app(timeout_seconds=0.05)
        sent = []

        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/echo",
            "raw_path": b"/echo",
            "query_string": b"",
            "root_path": "",
            "headers": [(b"content-type", b"application/json")],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }

        async def receive():
            await anyio.sleep(0.3)
            return {"type": "http.request", "body": b'{"data":"late"}', "more_body": False}

        async def send(message):
            sent.append(message)

        await app(scope, receive, send)
        starts = [message for message in sent if message["type"] == "http.response.start"]
        bodies = [message for message in sent if message["type"] == "http.response.body"]
        assert starts and starts[0]["status"] == 504
        assert bodies and b"request_timeout" in bodies[0]["body"]

    anyio.run(exercise)
