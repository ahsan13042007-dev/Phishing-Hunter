"""URL validation and target-blocking tests."""

from __future__ import annotations

import pytest

from app.core.security import URLValidationError, validate_and_normalize_url


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("not a url", "invalid_url"),
        ("example.com", "invalid_url"),
        ("http://", "invalid_url"),
        ("://example.com", "invalid_url"),
        ("http://exa mple.com/", "invalid_url"),
        ("http://example.com:99999/", "invalid_url"),
        ("http://example.com:abc/", "invalid_url"),
        ("http://example.com:0/", "invalid_url"),
        ("http://-bad.example.com/", "invalid_hostname"),
        ("http://example..com/", "invalid_hostname"),
        ("http://999.999.999.999/", "invalid_hostname"),
        ("http://intranet/", "invalid_hostname"),
        ("http://example.c/", "invalid_hostname"),
        ("http://user:pass@example.com/", "userinfo_not_allowed"),
        ("http://user@example.com/", "userinfo_not_allowed"),
        ("https://example.com\\@evil.test/", "invalid_url"),
        ("https://example.com/\x00path", "invalid_url"),
    ],
)
def test_malformed_or_unsafe_urls_are_rejected(url, expected_code):
    with pytest.raises(URLValidationError) as exc_info:
        validate_and_normalize_url(url)
    assert exc_info.value.code == expected_code


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>hello</h1>",
        "mailto:analyst@example.com",
        "ws://example.com/socket",
        "gopher://example.com/",
    ],
)
def test_unsupported_schemes_are_rejected(url):
    with pytest.raises(URLValidationError) as exc_info:
        validate_and_normalize_url(url)
    assert exc_info.value.code == "unsupported_scheme"


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost/",
        "http://localhost:8000/admin",
        "http://LOCALHOST./",
        "http://service.localhost/",
        "http://printer.local/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.internal/",
        "http://127.0.0.1/",
        "http://127.10.20.30/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.255/",
        "http://192.168.1.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[::]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://2130706433/",  # decimal 127.0.0.1
        "http://0x7f000001/",  # hexadecimal 127.0.0.1
        "http://0177.0.0.1/",  # octal 127.0.0.1
        "http://127.1/",  # shortened loopback form
        "http://0x7f.1/",
    ],
)
def test_private_and_internal_targets_are_rejected(url):
    with pytest.raises(URLValidationError) as exc_info:
        validate_and_normalize_url(url)
    assert exc_info.value.code == "private_target_blocked"


@pytest.mark.parametrize(
    ("url", "expected_normalized", "expected_host"),
    [
        ("http://example.com", "http://example.com/", "example.com"),
        ("http://example.com:80/a", "http://example.com/a", "example.com"),
        ("https://EXAMPLE.com:443/a", "https://example.com/a", "example.com"),
        ("https://example.com:80/a", "https://example.com:80/a", "example.com"),
        ("http://example.com./a", "http://example.com/a", "example.com"),
        ("https://bücher.example/", "https://xn--bcher-kva.example/", "xn--bcher-kva.example"),
        ("http://8.8.8.8/", "http://8.8.8.8/", "8.8.8.8"),
        ("https://[2606:4700:4700::1111]/", "https://[2606:4700:4700::1111]/", "2606:4700:4700::1111"),
        ("http://2130706433.example.com/", "http://2130706433.example.com/", "2130706433.example.com"),
    ],
)
def test_valid_urls_are_normalized(url, expected_normalized, expected_host):
    normalized = validate_and_normalize_url(url)
    assert normalized.normalized_url == expected_normalized
    assert normalized.hostname == expected_host


def test_url_length_limit_is_enforced():
    with pytest.raises(URLValidationError) as exc_info:
        validate_and_normalize_url("https://example.com/" + "a" * 2030, max_length=2048)
    assert exc_info.value.code == "url_too_long"
