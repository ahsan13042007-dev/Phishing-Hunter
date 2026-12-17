"""Public Suffix List-based domain parsing and IDNA display helpers.

The extractor is configured with no suffix-list URLs and an explicit fallback
to the snapshot bundled inside ``tldextract``. It never downloads a list at
runtime. Private suffixes (for example ``blogspot.com``) are included so that
hosted-platform subdomains are split at the platform boundary.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from functools import lru_cache

import tldextract

# No remote URLs: tldextract must use its bundled snapshot and never write or
# read a cache file. This keeps the analyzer deterministic and fully offline.
_PSL_EXTRACTOR = tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
    include_psl_private_domains=True,
)


@dataclass(frozen=True)
class DomainParts:
    """Domain structure derived from the Public Suffix List."""

    hostname: str
    ascii_hostname: str
    decoded_hostname: str
    unicode_hostname: str
    effective_tld: str
    registered_domain: str
    domain_label: str
    subdomain: str
    subdomains: tuple[str, ...]
    is_private_suffix: bool
    is_ip_address: bool
    is_idn: bool
    punycode_labels: tuple[str, ...]
    is_public_suffix_only: bool = False


def decode_punycode_label(label: str) -> str:
    """Decode one ``xn--`` label for analysis or display, safely on failure."""
    if not label.lower().startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return label


def to_safe_unicode(text: str) -> str:
    """Return an NFC string with bidi, control, and format characters escaped.

    The escaped form is safe to show in a text node and makes invisible
    characters visible to an analyst. It does not alter domain semantics.
    """
    normalized = unicodedata.normalize("NFC", text)
    escaped: list[str] = []
    for character in normalized:
        category = unicodedata.category(character)
        if category in {"Cc", "Cf", "Cs", "Co", "Cn"} or character in {"\u2028", "\u2029"}:
            codepoint = ord(character)
            if codepoint <= 0xFFFF:
                escaped.append(f"\\u{codepoint:04X}")
            else:
                escaped.append(f"\\U{codepoint:08X}")
        else:
            escaped.append(character)
    return "".join(escaped)


def decoded_hostname(hostname: str) -> str:
    """Decode Punycode labels and return the NFC Unicode hostname."""
    labels = hostname.lower().rstrip(".").split(".")
    return unicodedata.normalize("NFC", ".".join(decode_punycode_label(label) for label in labels))


def _fallback_parts(hostname: str) -> tuple[str, str, tuple[str, ...]]:
    """Handle a suffix that is not present in the bundled PSL snapshot."""
    labels = hostname.split(".")
    if len(labels) < 2:
        return hostname, hostname, ()
    effective_tld = labels[-1]
    registered_domain = ".".join(labels[-2:])
    return effective_tld, registered_domain, tuple(labels[:-2])


def split_domain(hostname: str, *, is_ip_address: bool = False) -> DomainParts:
    """Split a normalized hostname into suffix, registered domain, and subdomains."""
    host = hostname.lower().rstrip(".")
    if not host:
        host = hostname.lower()

    if is_ip_address:
        return DomainParts(
            hostname=host,
            ascii_hostname=host,
            decoded_hostname=host,
            unicode_hostname=to_safe_unicode(host),
            effective_tld="",
            registered_domain=host,
            domain_label=host,
            subdomain="",
            subdomains=(),
            is_private_suffix=False,
            is_ip_address=True,
            is_idn=False,
            punycode_labels=(),
        )

    extracted = _PSL_EXTRACTOR(host)
    labels = host.split(".")
    punycode_labels = tuple(label for label in labels if label.startswith("xn--"))
    decoded = decoded_hostname(host)
    safe_unicode = to_safe_unicode(decoded)
    is_idn = bool(punycode_labels) or any(ord(character) > 127 for character in decoded)

    if extracted.suffix and extracted.domain:
        effective_tld = extracted.suffix
        registered_domain = f"{extracted.domain}.{extracted.suffix}"
        domain_label = extracted.domain
        subdomain_text = extracted.subdomain
        subdomains = tuple(subdomain_text.split(".")) if subdomain_text else ()
        is_public_suffix_only = False
    elif extracted.suffix and not extracted.domain:
        # The hostname itself is a public suffix (for example "co.uk").
        effective_tld = extracted.suffix
        registered_domain = host
        domain_label = ""
        subdomains = ()
        is_public_suffix_only = True
    else:
        effective_tld, registered_domain, subdomains = _fallback_parts(host)
        domain_label = registered_domain.split(".")[0] if "." in registered_domain else ""
        is_public_suffix_only = False

    return DomainParts(
        hostname=host,
        ascii_hostname=host,
        decoded_hostname=decoded,
        unicode_hostname=safe_unicode,
        effective_tld=effective_tld,
        registered_domain=registered_domain,
        domain_label=domain_label,
        subdomain=".".join(subdomains),
        subdomains=subdomains,
        is_private_suffix=bool(extracted.is_private),
        is_ip_address=False,
        is_idn=is_idn,
        punycode_labels=punycode_labels,
        is_public_suffix_only=is_public_suffix_only,
    )


def get_registered_domain(hostname: str, *, is_ip_address: bool = False) -> str:
    """Return the PSL-based registered domain for a normalized hostname."""
    return split_domain(hostname, is_ip_address=is_ip_address).registered_domain


@lru_cache(maxsize=256)
def _cached_split(hostname: str, is_ip_address: bool) -> DomainParts:
    return split_domain(hostname, is_ip_address=is_ip_address)


def cached_split_domain(hostname: str, *, is_ip_address: bool = False) -> DomainParts:
    """Cached split for repeated offline lookups (for example history replay)."""
    return _cached_split(hostname, is_ip_address)
