"""Public Suffix List domain parsing and IDNA display tests."""

from __future__ import annotations

import socket
import urllib.request

import pytest

from app.detectors.brand_catalog import load_catalog
from app.detectors.domain_utils import (
    split_domain,
    to_safe_unicode,
)
from app.detectors.url_analyzer import analyze_url


@pytest.mark.parametrize(
    ("hostname", "effective_tld", "registered_domain", "subdomains", "private"),
    [
        ("example.co.uk", "co.uk", "example.co.uk", (), False),
        ("www.example.co.uk", "co.uk", "example.co.uk", ("www",), False),
        ("a.b.example.co.uk", "co.uk", "example.co.uk", ("a", "b"), False),
        ("shop.example.com.au", "com.au", "example.com.au", ("shop",), False),
        ("www.amazon.co.jp", "co.jp", "amazon.co.jp", ("www",), False),
        ("foo.blogspot.com", "blogspot.com", "foo.blogspot.com", (), True),
        ("a.b.foo.blogspot.com", "blogspot.com", "foo.blogspot.com", ("a", "b"), True),
        ("user.github.io", "github.io", "user.github.io", (), True),
        ("example.com", "com", "example.com", (), False),
    ],
)
def test_psl_split_handles_multi_label_and_private_suffixes(
    hostname, effective_tld, registered_domain, subdomains, private
):
    parts = split_domain(hostname)

    assert parts.effective_tld == effective_tld
    assert parts.registered_domain == registered_domain
    assert parts.subdomains == subdomains
    assert parts.subdomain == ".".join(subdomains)
    assert parts.is_private_suffix is private
    assert parts.is_ip_address is False


def test_public_suffix_only_hostname_is_marked_without_crashing():
    parts = split_domain("co.uk")

    assert parts.is_public_suffix_only is True
    assert parts.registered_domain == "co.uk"
    assert parts.effective_tld == "co.uk"
    assert parts.subdomains == ()
    assert parts.domain_label == ""


def test_ip_hostname_keeps_its_own_registered_value():
    parts = split_domain("8.8.8.8", is_ip_address=True)

    assert parts.registered_domain == "8.8.8.8"
    assert parts.effective_tld == ""
    assert parts.subdomains == ()
    assert parts.is_ip_address is True
    assert parts.is_idn is False


def test_idna_punycode_and_safe_unicode_representations_are_preserved():
    parts = split_domain("xn--bcher-kva.example")

    assert parts.hostname == "xn--bcher-kva.example"
    assert parts.ascii_hostname == "xn--bcher-kva.example"
    assert parts.decoded_hostname == "bücher.example"
    assert parts.unicode_hostname == "bücher.example"
    assert parts.is_idn is True
    assert parts.punycode_labels == ("xn--bcher-kva",)
    # Domains stay ASCII/Punycode for matching; display forms carry Unicode.
    # The PSL has no ".example" TLD, so the parser falls back to the last two labels.
    assert parts.registered_domain == "xn--bcher-kva.example"
    assert parts.effective_tld == "example"


def test_safe_unicode_escapes_bidi_and_format_characters():
    assert to_safe_unicode("pay\u200bpal") == "pay\\u200Bpal"
    assert to_safe_unicode("\u202eexample.com") == "\\u202Eexample.com"
    assert to_safe_unicode("bücher.example") == "bücher.example"


def test_psl_parsing_and_analysis_make_no_network_calls(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network access attempted during offline analysis")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(urllib.request, "urlopen", _blocked)

    catalog = load_catalog()
    result = analyze_url("https://xn--l-7sba6dbr.com/")

    assert catalog.find_official_brand("paypal.com") is not None
    assert result.registered_domain == "xn--l-7sba6dbr.com"
    assert any(finding.code == "homograph_brand_impersonation" for finding in result.findings)
