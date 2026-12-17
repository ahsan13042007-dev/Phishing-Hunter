"""Input hardening helpers and ASGI middleware.

This module contains no network probes. URL validation is intentionally strict
so that local, private, and malformed targets never enter the scan pipeline.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import SplitResult, urlsplit, urlunsplit

import anyio
from starlette.types import ASGIApp, Message, Receive, Scope, Send

ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_HOSTNAME_LENGTH = 253

# Hostnames that only make sense on a local network or a local machine.
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
    }
)
BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERIC_IPV4_LABEL_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


class URLValidationError(ValueError):
    """Raised when a submitted URL is not safe or valid for offline analysis."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NormalizedUrl:
    submitted_url: str
    normalized_url: str
    scheme: str
    hostname: str
    submitted_hostname: str
    port: int | None
    is_ip_address: bool
    path: str
    query: str


def _submitted_hostname_from_netloc(netloc: str) -> str:
    """Keep the host text as submitted (case and Unicode) for safe display."""
    if netloc.startswith("["):
        closing = netloc.find("]")
        if closing != -1:
            return netloc[1:closing]
    host_part, separator, port_part = netloc.rpartition(":")
    if separator and port_part.isdigit():
        return host_part
    return netloc


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return an IP address for canonical and legacy IPv4 literal forms.

    Browsers accept shortened, decimal, octal, and hexadecimal IPv4 literals
    (for example ``127.1`` or ``2130706433``). Checking only dotted-quad
    strings would let those forms bypass a private-address block.
    """
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass

    labels = host.split(".")
    if not labels or not all(_NUMERIC_IPV4_LABEL_RE.fullmatch(label) for label in labels):
        return None

    try:
        # inet_aton understands the legacy IPv4 forms used by browsers.
        packed = socket.inet_aton(host)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _normalize_hostname(raw_host: str) -> tuple[str, bool]:
    """Validate a hostname and return ``(normalized_host, is_ip_address)``."""
    if "%" in raw_host:
        raise URLValidationError(
            "invalid_hostname", "Hostnames with zone identifiers or percent escapes are not allowed."
        )

    try:
        host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("invalid_hostname", "The hostname is not a valid domain name.") from exc

    host = host.rstrip(".")
    if not host:
        raise URLValidationError("invalid_hostname", "The URL must include a valid hostname.")
    if len(host) > MAX_HOSTNAME_LENGTH:
        raise URLValidationError("invalid_hostname", "The hostname is too long.")

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        if not ip_literal.is_global:
            raise URLValidationError(
                "private_target_blocked",
                "Local, private, and other non-public IP addresses are not allowed.",
            )
        return ip_literal.compressed, True

    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_HOST_SUFFIXES):
        raise URLValidationError(
            "private_target_blocked", "Local and internal hostnames are not allowed."
        )

    labels = host.split(".")
    if len(labels) < 2:
        raise URLValidationError(
            "invalid_hostname", "The hostname must be a public domain name with at least two labels."
        )
    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise URLValidationError("invalid_hostname", "The hostname contains invalid characters.")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise URLValidationError("invalid_hostname", "The hostname has an invalid top-level domain.")

    return host, False


def validate_and_normalize_url(raw_url: str, *, max_length: int = 2048) -> NormalizedUrl:
    """Validate a submitted URL and return its normalized form.

    Only public ``http`` and ``https`` URLs are accepted. The function does not
    resolve DNS and does not make any network request.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("invalid_url", "URL must be a string.")

    submitted = raw_url.strip()
    if not submitted:
        raise URLValidationError("invalid_url", "URL must not be empty.")
    if len(submitted) > max_length:
        raise URLValidationError("url_too_long", f"URL must be at most {max_length} characters.")
    if any(ord(char) < 32 or ord(char) == 127 for char in submitted):
        raise URLValidationError("invalid_url", "URL must not contain control characters.")
    if any(char.isspace() for char in submitted):
        raise URLValidationError("invalid_url", "URL must not contain whitespace.")
    if "\\" in submitted:
        raise URLValidationError("invalid_url", "Backslashes are not allowed in URLs.")

    try:
        parsed: SplitResult = urlsplit(submitted)
        raw_hostname = parsed.hostname
        port = parsed.port
        username = parsed.username
        password = parsed.password
    except ValueError as exc:
        raise URLValidationError("invalid_url", "The URL is malformed.") from exc

    submitted_hostname = _submitted_hostname_from_netloc(parsed.netloc) if parsed.netloc else ""

    scheme = parsed.scheme.lower()
    if not scheme:
        raise URLValidationError("invalid_url", "URL must start with http:// or https://.")
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(
            "unsupported_scheme", "Only http:// and https:// URLs are supported."
        )
    if not parsed.netloc or not raw_hostname:
        raise URLValidationError("invalid_url", "The URL must include a valid host.")
    if username is not None or password is not None or "@" in parsed.netloc:
        raise URLValidationError(
            "userinfo_not_allowed",
            "URLs with embedded usernames or passwords are not allowed.",
        )
    if port is not None and not 1 <= port <= 65535:
        raise URLValidationError("invalid_url", "The URL has an invalid port number.")

    hostname, is_ip_address = _normalize_hostname(raw_hostname)

    # Drop an explicit port only when it is the default for the scheme.
    if port == DEFAULT_PORTS[scheme]:
        port = None
    host_for_url = f"[{hostname}]" if is_ip_address and ":" in hostname else hostname
    netloc = f"{host_for_url}:{port}" if port is not None else host_for_url
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))

    return NormalizedUrl(
        submitted_url=submitted,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        submitted_hostname=submitted_hostname,
        port=port,
        is_ip_address=is_ip_address,
        path=path,
        query=parsed.query,
    )


class RequestBodyLimitMiddleware:
    """Reject HTTP request bodies larger than ``max_bytes`` with 413."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        body = json.dumps(
            {
                "detail": {
                    "code": "payload_too_large",
                    "message": f"Request body exceeds the {self.max_bytes} byte limit.",
                }
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    await self._reject(scope, receive, send)
                    return
            except ValueError:
                pass

        chunks: list[bytes] = []
        total = 0
        while True:
            message: Message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await self._reject(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        full_body = b"".join(chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)


class RequestTimeoutMiddleware:
    """Stop long-running requests and return 504 when no response has started."""

    def __init__(self, app: ASGIApp, *, timeout_seconds: float) -> None:
        self.app = app
        self.timeout_seconds = timeout_seconds

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Callable[[Message], Awaitable[Any]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        response_started = False

        async def send_wrapper(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            with anyio.fail_after(self.timeout_seconds):
                await self.app(scope, receive, send_wrapper)
        except TimeoutError:
            if not response_started:
                body = json.dumps(
                    {
                        "detail": {
                            "code": "request_timeout",
                            "message": "The request took too long to process.",
                        }
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 504,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
