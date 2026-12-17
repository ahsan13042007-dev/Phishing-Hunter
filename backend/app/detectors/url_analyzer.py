"""Deterministic, offline URL feature extraction and preliminary scoring.

Phase 1 URL rules are preserved. Phase 2A adds offline domain intelligence
(PSL-based domain parsing, typosquatting, Unicode homographs, combosquatting,
and deceptive subdomains). Nothing fetches URLs, resolves DNS, inspects page
content, or queries reputation feeds. Every point in the score comes from a
named finding whose contribution is visible to the caller.

Phase 1 scoring rules (each indicator family is counted at most once):

* Unencrypted HTTP scheme ............................ +10 (medium)
* Public IP address used as the hostname ............. +20 (high)
* URL length > 75 / > 120 / > 200 characters ......... +5 / +10 / +20
* Excessive subdomain depth (3 or more subdomains) ... +10 (medium)
* Unusual explicit port .............................. +10 (medium)
* Suspicious path/query characters ................... +5, or +10 for 3+ occurrences
* URL encoding: double encoding ...................... +15 (high)
  or encoded URL delimiters ......................... +10 (medium)
  or 4+ percent escapes ............................. +5 (low)
* Suspicious keywords: 1 / 2 / 3+ distinct terms ..... +5 / +10 / +15

Phase 2A domain intelligence adds at most one positive-point domain finding
per scan (capped at 100 overall):

* Unicode homograph brand label ...................... +60 (critical)
* Typosquatting label ............................... +35 (high)
* Brand name on an unofficial domain ................ +35 (high)
* Combosquatting label .............................. +35 (high)
* Deceptive brand subdomain ......................... +30 (high)
* Mixed-script hostname without a brand match ....... +30 (high)
* Official brand domain / benign IDN ................ +0 (informational)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.security import NormalizedUrl, validate_and_normalize_url
from app.detectors.domain_intelligence import DomainIntelligenceResult, analyze_domain
from app.detectors.domain_utils import DomainParts
from app.schemas.scan import ScanFeatures, ScanFinding

RISK_LABELS: dict[str, str] = {
    "low": "Low Risk",
    "medium": "Medium Risk",
    "high": "High Risk",
    "critical": "Critical Risk",
}

# Inclusive upper bounds for each risk band.
_RISK_BANDS: tuple[tuple[int, str], ...] = (
    (29, "low"),
    (59, "medium"),
    (79, "high"),
    (100, "critical"),
)

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login", "signin", "sign-in", "verify", "verification", "account", "secure",
    "security", "update", "password", "passwd", "credential", "credentials",
    "wallet", "confirm", "recover", "unlock", "suspend", "authenticate",
    "billing", "invoice", "payment", "support", "alert", "webscr", "session",
    "authorize",
)

SUSPICIOUS_CHARACTERS: tuple[str, ...] = ("@", "<", ">", '"', "{", "}", "|", "^", "`")
_PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_DOUBLE_ENCODING_RE = re.compile(r"%25[0-9A-Fa-f]{2}")
_ENCODED_DELIMITER_RE = re.compile(r"%(?:2f|5c|40|3a|3f|23|26|3d|2e)", re.IGNORECASE)

PRELIMINARY_DISCLAIMER = (
    "Offline heuristic score. It is not a confirmed phishing verdict. "
    "The URL was analyzed offline and was not visited. HTTPS alone does not mean "
    "a website is legitimate. A similarity score is not a probability of phishing."
)

OFFLINE_EXPLANATION_TAIL = (
    "This is an offline assessment of URL and domain text only: the URL was not "
    "visited, no page content was downloaded, and no reputation feed was checked. "
    "A similarity score is not a probability of phishing, and a suspicious domain "
    "is not a confirmed phishing website. HTTPS alone does not make a site "
    "legitimate. This is not a confirmed phishing verdict."
)


@dataclass(frozen=True)
class AnalysisResult:
    submitted_url: str
    normalized_url: str
    hostname: str
    registered_domain: str
    risk_score: int
    risk_level: str
    risk_label: str
    findings: list[ScanFinding]
    features: ScanFeatures
    explanation: str


def classify_risk(score: int) -> str:
    """Map an integer score in [0, 100] to its risk level."""
    if isinstance(score, bool) or not isinstance(score, int):
        raise ValueError("Risk score must be an integer.")
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")
    for upper_bound, level in _RISK_BANDS:
        if score <= upper_bound:
            return level
    raise AssertionError("Risk bands must cover the full score range.")  # pragma: no cover


def build_explanation(score: int, risk_level: str, findings: list[ScanFinding]) -> str:
    """Build a plain-language explanation from stored score and findings."""
    label = RISK_LABELS.get(risk_level, risk_level)
    risk_findings = [finding for finding in findings if finding.contribution > 0]
    raw_total = sum(finding.contribution for finding in findings)

    if risk_findings:
        parts = ", ".join(
            f"{finding.name} (+{finding.contribution})" for finding in risk_findings
        )
        explanation = (
            f"Preliminary risk score {score}/100 ({label}). Points came from these offline "
            f"indicators: {parts}. Each indicator family is counted once."
        )
        if raw_total > score:
            explanation += f" The raw total of {raw_total} points is capped at 100."
    else:
        explanation = (
            f"Preliminary risk score {score}/100 ({label}). No risk-scoring URL "
            "indicators were triggered."
        )

    return f"{explanation} {OFFLINE_EXPLANATION_TAIL}"


def _add_finding(
    findings: list[ScanFinding],
    *,
    code: str,
    name: str,
    description: str,
    severity: str,
    contribution: int,
) -> None:
    findings.append(
        ScanFinding(
            code=code,
            name=name,
            description=description,
            severity=severity,  # type: ignore[arg-type]
            contribution=contribution,
        )
    )


def _extract_features(
    normalized: NormalizedUrl, parts: DomainParts
) -> tuple[ScanFeatures, dict[str, object]]:
    """Extract raw URL and PSL domain features without assigning any score."""
    registered_domain = parts.registered_domain
    subdomain_count = 0 if parts.is_ip_address else len(parts.subdomains)

    url_length = len(normalized.normalized_url)
    target = normalized.path + (f"?{normalized.query}" if normalized.query else "")
    path_and_query = normalized.path + (f"?{normalized.query}" if normalized.query else "")

    suspicious_char_patterns: list[str] = []
    suspicious_occurrences = 0
    for char in SUSPICIOUS_CHARACTERS:
        occurrences = path_and_query.count(char)
        if occurrences:
            suspicious_char_patterns.append(char)
            suspicious_occurrences += occurrences
    repeated_slashes = normalized.path.count("//")
    if repeated_slashes:
        suspicious_char_patterns.append("//")
        suspicious_occurrences += repeated_slashes

    percent_encoding_count = len(_PERCENT_ESCAPE_RE.findall(target))
    has_double_encoding = bool(_DOUBLE_ENCODING_RE.search(target))
    encoded_delimiters = sorted({match.lower() for match in _ENCODED_DELIMITER_RE.findall(target)})

    search_text = normalized.hostname + target
    lower_text = search_text.lower()
    matched_keywords = [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in lower_text]

    unusual_port = normalized.port is not None
    excessive_subdomain_depth = subdomain_count >= 3

    features = ScanFeatures(
        hostname=normalized.hostname,
        submitted_hostname=normalized.submitted_hostname,
        unicode_hostname=parts.unicode_hostname,
        registered_domain=registered_domain,
        effective_tld=parts.effective_tld,
        subdomains=list(parts.subdomains),
        is_private_suffix=parts.is_private_suffix,
        is_idn=parts.is_idn,
        url_length=url_length,
        subdomain_count=subdomain_count,
        uses_https=normalized.scheme == "https",
        is_ip_address=normalized.is_ip_address,
        suspicious_characters=suspicious_char_patterns,
        percent_encoding_count=percent_encoding_count,
        has_double_encoding=has_double_encoding,
        suspicious_keywords=matched_keywords,
        port=normalized.port,
        unusual_port=unusual_port,
        excessive_subdomain_depth=excessive_subdomain_depth,
    )
    extras = {
        "suspicious_occurrences": suspicious_occurrences,
        "encoded_delimiters": encoded_delimiters,
    }
    return features, extras


def analyze_url(raw_url: str, *, max_length: int = 2048) -> AnalysisResult:
    """Validate, extract features, and score a URL without network access.

    Raises ``URLValidationError`` for malformed, unsupported, or non-public URLs.
    """
    normalized = validate_and_normalize_url(raw_url, max_length=max_length)
    domain_result: DomainIntelligenceResult = analyze_domain(
        normalized.hostname, is_ip_address=normalized.is_ip_address
    )
    features, extras = _extract_features(normalized, domain_result.parts)
    findings: list[ScanFinding] = []

    # 1. Transport scheme.
    if features.uses_https:
        _add_finding(
            findings,
            code="https_enabled",
            name="HTTPS enabled",
            description=(
                "The URL uses HTTPS. Encryption protects data in transit, but HTTPS alone "
                "does not mean the website is legitimate or safe."
            ),
            severity="info",
            contribution=0,
        )
    else:
        _add_finding(
            findings,
            code="unencrypted_scheme",
            name="Unencrypted HTTP scheme",
            description=(
                "The URL uses HTTP, so data sent to the site is not encrypted in transit. "
                "Sensitive pages should use HTTPS."
            ),
            severity="medium",
            contribution=10,
        )

    # 2. IP-address hostname.
    if features.is_ip_address:
        _add_finding(
            findings,
            code="ip_address_hostname",
            name="IP address used as hostname",
            description=(
                f"The host is the public IP address {normalized.hostname} instead of a domain "
                "name. Some legitimate services use IP addresses, but they are common in "
                "phishing and malware links."
            ),
            severity="high",
            contribution=20,
        )

    # 3. URL length (one tier only, so length is never counted twice).
    length = features.url_length
    if length > 200:
        _add_finding(
            findings,
            code="url_length",
            name="Very long URL",
            description=(
                f"The normalized URL is {length} characters long, above the 200-character "
                "threshold. Long URLs can hide misleading paths or parameters."
            ),
            severity="high",
            contribution=20,
        )
    elif length > 120:
        _add_finding(
            findings,
            code="url_length",
            name="Unusually long URL",
            description=(
                f"The normalized URL is {length} characters long, above the 120-character "
                "threshold. Long URLs can hide misleading paths or parameters."
            ),
            severity="medium",
            contribution=10,
        )
    elif length > 75:
        _add_finding(
            findings,
            code="url_length",
            name="Long URL",
            description=(
                f"The normalized URL is {length} characters long, above the 75-character "
                "threshold. Length is a weak signal by itself."
            ),
            severity="low",
            contribution=5,
        )

    # 4. Subdomain depth.
    if features.excessive_subdomain_depth:
        _add_finding(
            findings,
            code="excessive_subdomain_depth",
            name="Excessive subdomain depth",
            description=(
                f"The hostname has {features.subdomain_count} subdomains below the registered "
                f"domain '{features.registered_domain}'. Deep subdomain chains can "
                "make a URL appear to belong to another service."
            ),
            severity="medium",
            contribution=10,
        )

    # 5. Unusual port.
    if features.unusual_port and normalized.port is not None:
        _add_finding(
            findings,
            code="unusual_port",
            name="Unusual port number",
            description=(
                f"The URL explicitly uses port {normalized.port}. Standard web traffic uses "
                "port 80 for HTTP and port 443 for HTTPS."
            ),
            severity="medium",
            contribution=10,
        )

    # 6. Suspicious characters in path/query (all patterns count as one family).
    occurrences = int(extras["suspicious_occurrences"])  # type: ignore[arg-type]
    if features.suspicious_characters:
        shown = ", ".join(features.suspicious_characters)
        if occurrences >= 3:
            contribution, severity = 10, "medium"
        else:
            contribution, severity = 5, "low"
        _add_finding(
            findings,
            code="suspicious_url_characters",
            name="Suspicious URL characters",
            description=(
                f"Found {occurrences} suspicious character pattern(s) in the path or query "
                f"({shown}). These characters can hide redirects or confuse how a link is read."
            ),
            severity=severity,
            contribution=contribution,
        )

    # 7. Encoding (highest applicable tier only).
    encoded_delimiters: list[str] = extras["encoded_delimiters"]  # type: ignore[assignment]
    encoding_count = features.percent_encoding_count
    if features.has_double_encoding:
        _add_finding(
            findings,
            code="double_url_encoding",
            name="Double URL encoding",
            description=(
                "Nested percent-encoding such as %2520 was found. Double encoding can hide "
                "characters from casual inspection and from simple filters."
            ),
            severity="high",
            contribution=15,
        )
    elif encoded_delimiters:
        _add_finding(
            findings,
            code="encoded_url_delimiters",
            name="Encoded URL delimiters",
            description=(
                "Percent-encoded URL delimiter(s) were found ("
                + ", ".join(encoded_delimiters)
                + "). Encoding can disguise separators or redirect targets."
            ),
            severity="medium",
            contribution=10,
        )
    elif encoding_count >= 4:
        _add_finding(
            findings,
            code="heavy_url_encoding",
            name="Heavy URL encoding",
            description=(
                f"The URL contains {encoding_count} percent-encoded sequences. A small number "
                "is normal, but heavy encoding can obscure the real target."
            ),
            severity="low",
            contribution=5,
        )

    # 8. Suspicious keywords (one tier only).
    keyword_count = len(features.suspicious_keywords)
    if keyword_count:
        if keyword_count >= 3:
            contribution, severity = 15, "high"
        elif keyword_count == 2:
            contribution, severity = 10, "medium"
        else:
            contribution, severity = 5, "low"
        _add_finding(
            findings,
            code="suspicious_url_keywords",
            name="Suspicious URL keywords",
            description=(
                f"The URL contains {keyword_count} common lure term(s): "
                + ", ".join(f"'{keyword}'" for keyword in features.suspicious_keywords)
                + ". These words are common on legitimate sites too, so they are only a weak signal."
            ),
            severity=severity,
            contribution=contribution,
        )

    # 9. Offline domain intelligence (PSL, brand look-alikes, IDN checks).
    # The orchestrator returns at most one positive-point domain finding, so
    # multiple variations of the same look-alike are not double-counted.
    findings.extend(domain_result.findings)

    # Show risk findings first, highest contribution first; informational last.
    findings.sort(key=lambda finding: (finding.contribution == 0, -finding.contribution))
    raw_score = sum(finding.contribution for finding in findings)
    risk_score = max(0, min(100, raw_score))
    risk_level = classify_risk(risk_score)
    explanation = build_explanation(risk_score, risk_level, findings)

    return AnalysisResult(
        submitted_url=normalized.submitted_url,
        normalized_url=normalized.normalized_url,
        hostname=normalized.hostname,
        registered_domain=features.registered_domain,
        risk_score=risk_score,
        risk_level=risk_level,
        risk_label=RISK_LABELS[risk_level],
        findings=findings,
        features=features,
        explanation=explanation,
    )
