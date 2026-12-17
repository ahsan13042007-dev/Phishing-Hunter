"""Offline Unicode/IDN security analysis for look-alike brand labels.

The detector decodes Punycode labels, compares a confusable "skeleton" with
catalog brand aliases, and checks for mixed-script labels. Internationalized
domains that show neither brand confusion nor mixed scripts produce only an
informational finding: an IDN is not malicious by default.
"""

from __future__ import annotations

import re
import unicodedata

from app.detectors.brand_catalog import BrandCatalog
from app.detectors.domain_utils import DomainParts, to_safe_unicode
from app.detectors.finding_factory import build_finding
from app.schemas.scan import ScanFinding

# Characters that visually imitate basic Latin letters. This is a curated set
# for brand-defence checks, not a complete Unicode confusables table.
CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ө": "o", "ү": "y",
    "ӏ": "l", "ь": "b", "п": "n", "г": "r", "и": "u",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ζ": "z", "η": "n", "ι": "i",
    "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "ω": "w", "ϲ": "c", "ϳ": "j", "ϵ": "e", "ϱ": "p", "ς": "s",
    # Latin letters with strokes or unusual shapes
    "ı": "i", "ł": "l", "đ": "d", "ø": "o", "ħ": "h", "ŀ": "l", "Ɩ": "l",
    "ɪ": "i", "ɴ": "n", "ᴍ": "m", "ʀ": "r", "ʏ": "y", "ᴠ": "v", "ᴡ": "w",
}

_SCRIPT_PREFIXES = (
    "LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "ARMENIAN", "GEORGIAN",
    "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL", "TELUGU",
    "KANNADA", "MALAYALAM", "SINHALA", "THAI", "LAO", "TIBETAN", "MYANMAR",
    "KHMER", "MONGOLIAN", "HAN", "HIRAGANA", "KATAKANA", "HANGUL",
)
_CJK_NORMAL = frozenset({"HAN", "HIRAGANA", "KATAKANA"})
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _script_for_character(character: str) -> str | None:
    if not character.isalpha():
        return None
    name = unicodedata.name(character, "")
    for prefix in _SCRIPT_PREFIXES:
        if name.startswith(prefix):
            return prefix
    return "OTHER"


def scripts_in_text(text: str) -> set[str]:
    """Return the set of Unicode scripts used by letters in ``text``."""
    scripts: set[str] = set()
    for character in text:
        script = _script_for_character(character)
        if script is not None:
            scripts.add(script)
    return scripts


def is_mixed_script(scripts: set[str]) -> bool:
    """Return True for unusual script mixing inside one label.

    Normal Japanese/Korean mixtures of Han with Kana/Hangul are not treated as
    suspicious. Mixing Latin with another script, or two unrelated scripts, is.
    """
    if len(scripts) <= 1:
        return False
    if scripts <= _CJK_NORMAL or scripts <= (_CJK_NORMAL | {"HANGUL"}):
        return False
    if "LATIN" in scripts:
        return True
    return len(scripts - _CJK_NORMAL) > 1


def confusable_skeleton(text: str) -> str:
    """Fold a label to a Latin-like skeleton for brand comparison."""
    normalized = unicodedata.normalize("NFKC", text).lower()
    mapped: list[str] = []
    for character in normalized:
        category = unicodedata.category(character)
        if category in {"Mn", "Me", "Cf"}:
            continue
        mapped.append(CONFUSABLES.get(character, character))
    return unicodedata.normalize("NFC", "".join(mapped))


def _confusable_characters(text: str) -> list[dict[str, str]]:
    normalized = unicodedata.normalize("NFKC", text).lower()
    found: list[dict[str, str]] = []
    for character in normalized:
        mapped = CONFUSABLES.get(character)
        if mapped:
            found.append(
                {
                    "character": character,
                    "codepoint": f"U+{ord(character):04X}",
                    "looks_like": mapped,
                }
            )
    return found[:20]


def detect_homograph(parts: DomainParts, catalog: BrandCatalog) -> list[ScanFinding]:
    """Return homograph/mixed-script risk findings or one IDN info finding."""
    if parts.is_ip_address:
        return []

    findings: list[ScanFinding] = []
    for label in parts.decoded_hostname.split("."):
        if not label or label.isascii():
            continue

        normalized_label = unicodedata.normalize("NFKC", label).lower()
        skeleton = confusable_skeleton(label)
        scripts = scripts_in_text(label)
        confusables = _confusable_characters(label)
        safe_label = to_safe_unicode(label)
        skeleton_tokens = _TOKEN_RE.findall(skeleton)

        matched_aliases = [
            (alias, brand)
            for alias, brand in catalog.aliases()
            if alias in skeleton_tokens and alias != label.lower()
        ]
        if matched_aliases:
            for alias, brand in matched_aliases:
                findings.append(
                    build_finding(
                        code="homograph_brand_impersonation",
                        name="Unicode homograph brand impersonation",
                        description=(
                            f"The Unicode label '{safe_label}' has the Latin-like skeleton "
                            f"'{skeleton}', which matches the protected brand "
                            f"{brand.display_name} ('{alias}'). Legitimate "
                            f"{brand.display_name} domains use "
                            f"{', '.join(brand.official_domains[:3])}. Most legitimate "
                            "sites have no need to mix visually confusable characters "
                            "with a brand name."
                        ),
                        severity="critical",
                        contribution=60,
                        category="homograph",
                        detection_method="unicode_confusable_brand",
                        evidence={
                            "unicode_label": safe_label,
                            "skeleton_label": skeleton,
                            "matched_alias": alias,
                            "scripts": sorted(scripts),
                            "punycode_labels": list(parts.punycode_labels),
                            "confusable_characters": confusables,
                            "registered_domain": parts.registered_domain,
                        },
                        matched_brand=brand.id,
                        matched_brand_name=brand.display_name,
                        expected_domain=brand.official_domains[0],
                        observed_domain=parts.registered_domain,
                        similarity=1.0,
                        confidence="high",
                    )
                )
            continue

        if is_mixed_script(scripts):
            findings.append(
                build_finding(
                    code="mixed_script_hostname",
                    name="Mixed-script hostname",
                    severity="high",
                    contribution=30,
                    category="homograph",
                    detection_method="mixed_script_label",
                    description=(
                        f"The hostname label '{safe_label}' mixes scripts "
                        f"({', '.join(sorted(scripts))}). Mixed-script labels are "
                        "often used to imitate Latin text, but some multilingual sites "
                        "also use them, so this is a suspicious signal and not a verdict."
                    ),
                    evidence={
                        "unicode_label": safe_label,
                        "scripts": sorted(scripts),
                        "punycode_labels": list(parts.punycode_labels),
                        "confusable_characters": confusables,
                        "registered_domain": parts.registered_domain,
                    },
                    observed_domain=parts.hostname,
                    confidence="medium",
                )
            )

    if findings:
        return findings

    if parts.is_idn:
        return [
            build_finding(
                code="internationalized_domain",
                name="Internationalized domain name (informational)",
                description=(
                    "The hostname uses internationalized labels "
                    f"('{parts.unicode_hostname}'). Internationalized domains are normal "
                    "for many languages and sites. No brand-confusable or mixed-script "
                    "pattern was detected in this offline check."
                ),
                severity="info",
                contribution=0,
                category="idn",
                detection_method="idn_informational",
                evidence={
                    "punycode_labels": list(parts.punycode_labels),
                    "unicode_hostname": parts.unicode_hostname,
                    "scripts": sorted(scripts_in_text(parts.decoded_hostname)),
                    "informational": True,
                },
                observed_domain=parts.registered_domain,
                confidence="low",
            )
        ]
    return []
