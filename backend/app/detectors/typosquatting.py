"""Offline typosquatting detection on PSL-based registered-domain labels.

Only the registrable label (the part before the public suffix) is compared
with catalog brand aliases. Short aliases, common-word collisions, and
plural forms are skipped for fuzzy matching to reduce false positives.
"""

from __future__ import annotations

from app.detectors.brand_catalog import Brand, BrandCatalog
from app.detectors.domain_utils import DomainParts
from app.detectors.finding_factory import build_finding
from app.schemas.scan import ScanFinding

MIN_TYPOSQUAT_ALIAS_LENGTH = 5
MIN_FUZZY_ALIAS_LENGTH = 6

# Common words or plural forms that sit one edit away from a brand alias.
# They are not phishing indicators by themselves.
BENIGN_COLLISIONS = frozenset(
    {
        "ample",
        "cloud",
        "discard",
        "goggle",
        "googly",
        "papal",
    }
)

_NUMBER_FOLDS: dict[str, tuple[str, ...]] = {
    "0": ("o",),
    "1": ("l", "i"),
    "2": ("z",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "6": ("g",),
    "7": ("t",),
    "8": ("b",),
    "9": ("g",),
}

_METHOD_PHRASES: dict[str, str] = {
    "character_insertion": "character insertion",
    "character_deletion": "character deletion",
    "character_substitution": "character substitution",
    "transposition": "adjacent character transposition",
    "repeated_characters": "repeated characters",
    "hyphen_insertion": "hyphen insertion",
    "number_substitution": "number substitution",
    "ascii_lookalike": "similar-looking ASCII characters",
}


def levenshtein_distance(left: str, right: str) -> int:
    """Compute edit distance with a compact two-row dynamic program."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost,
                )
            )
        previous = current
    return previous[-1]


def _similarity(observed: str, expected: str) -> float:
    longest = max(len(observed), len(expected))
    if longest == 0:
        return 0.0
    return max(0.0, 1.0 - (levenshtein_distance(observed, expected) / longest))


def _number_fold_variants(label: str) -> list[str]:
    variants = [""]
    for character in label:
        options = _NUMBER_FOLDS.get(character, (character,))
        variants = [prefix + option for prefix in variants for option in options]
        if len(variants) > 32:
            return []
    return variants


def _is_number_substitution(label: str, alias: str) -> bool:
    if not any(character.isdigit() for character in label):
        return False
    return alias in _number_fold_variants(label)


def _run_signature(text: str) -> list[tuple[str, int]]:
    signature: list[tuple[str, int]] = []
    for character in text:
        if signature and signature[-1][0] == character:
            signature[-1] = (character, signature[-1][1] + 1)
        else:
            signature.append((character, 1))
    return signature


def _is_repeated_characters(label: str, alias: str) -> bool:
    if label == alias:
        return False
    label_runs = _run_signature(label)
    alias_runs = _run_signature(alias)
    if [char for char, _ in label_runs] != [char for char, _ in alias_runs]:
        return False
    return any(
        label_count > alias_count
        for (_, label_count), (_, alias_count) in zip(label_runs, alias_runs)
    )


def _lookalike_fold(text: str) -> str:
    folded = text.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return folded.replace("i", "l")


def _is_ascii_lookalike(label: str, alias: str) -> bool:
    if label == alias:
        return False
    if not any(character.isalpha() for character in label):
        return False
    return _lookalike_fold(label) == _lookalike_fold(alias)


def _is_hyphen_insertion(label: str, alias: str) -> bool:
    return "-" in label and label.replace("-", "") == alias and label != alias


def _single_edit_details(observed: str, expected: str) -> tuple[str, dict[str, object]] | None:
    """Classify one simple edit in O(n) or O(n^2) for tiny labels."""
    if len(observed) == len(expected):
        for index in range(len(observed) - 1):
            if observed[index] != observed[index + 1]:
                swapped = (
                    observed[:index]
                    + observed[index + 1]
                    + observed[index]
                    + observed[index + 2 :]
                )
                if swapped == expected:
                    return "transposition", {
                        "position": index + 1,
                        "observed": observed[index : index + 2],
                        "expected": expected[index : index + 2],
                    }
        differences = [
            index
            for index, (left, right) in enumerate(zip(observed, expected))
            if left != right
        ]
        if len(differences) == 1:
            index = differences[0]
            return "character_substitution", {
                "position": index + 1,
                "observed": observed[index],
                "expected": expected[index],
            }
        return None

    if len(observed) == len(expected) + 1:
        for index in range(len(observed)):
            if observed[:index] + observed[index + 1 :] == expected:
                return "character_insertion", {
                    "position": index + 1,
                    "inserted": observed[index],
                }
        return None

    if len(observed) == len(expected) - 1:
        for index in range(len(expected)):
            if expected[:index] + expected[index + 1 :] == observed:
                return "character_deletion", {
                    "position": index + 1,
                    "deleted": expected[index],
                }
    return None


def _classify_variant(label: str, alias: str) -> tuple[str, dict[str, object], str] | None:
    """Return ``(method, details, confidence)`` for a look-alike label."""
    if label in BENIGN_COLLISIONS or label == f"{alias}s":
        return None
    if _is_hyphen_insertion(label, alias):
        return "hyphen_insertion", {"observed": label, "expected": alias}, "medium"
    if _is_number_substitution(label, alias):
        return "number_substitution", {"observed": label, "folded": alias}, "high"
    if _is_repeated_characters(label, alias):
        return "repeated_characters", {"observed": label, "expected": alias}, "medium"
    if _is_ascii_lookalike(label, alias):
        return "ascii_lookalike", {"observed": label, "folded": alias}, "high"
    if len(alias) < MIN_FUZZY_ALIAS_LENGTH:
        return None
    edit = _single_edit_details(label, alias)
    if edit is None:
        return None
    method, details = edit
    confidence = "high" if method == "transposition" else "medium"
    return method, details, confidence


def _typosquat_candidate(
    *,
    label: str,
    alias: str,
    brand: Brand,
    parts: DomainParts,
    method: str,
    details: dict[str, object],
    similarity: float,
    confidence: str,
    exact: bool,
) -> ScanFinding:
    expected_domain = brand.official_domains[0]
    if exact:
        return build_finding(
            code="brand_on_unofficial_domain",
            name="Brand name on an unofficial domain",
            description=(
                f"The registered domain '{parts.registered_domain}' uses the protected "
                f"brand name {brand.display_name} ('{alias}'), but it is not listed as an "
                f"official {brand.display_name} domain (for example {expected_domain}). "
                "Brand names also exist as ordinary words, and the catalog may not list "
                "every official regional domain, so verify the domain before acting."
            ),
            severity="high",
            contribution=35,
            category="brand",
            detection_method="exact_brand_unofficial_domain",
            evidence={
                "observed_label": label,
                "matched_alias": alias,
                "registered_domain": parts.registered_domain,
                "official_domain_examples": list(brand.official_domains[:3]),
            },
            matched_brand=brand.id,
            matched_brand_name=brand.display_name,
            expected_domain=expected_domain,
            observed_domain=parts.registered_domain,
            similarity=1.0,
            confidence="medium",
        )

    phrase = _METHOD_PHRASES.get(method, method.replace("_", " "))
    similarity_text = f"{similarity * 100:.0f}%"
    return build_finding(
        code="typosquatting_domain",
        name="Typosquatting look-alike domain",
        description=(
            f"The registered domain '{parts.registered_domain}' has the label '{label}', "
            f"which is close to the protected brand {brand.display_name} ('{alias}', "
            f"official domain {expected_domain}) by {phrase}. The similarity value "
            f"{similarity_text} measures text similarity only; it is not a probability "
            "that the site is phishing."
        ),
        severity="high",
        contribution=35,
        category="typosquatting",
        detection_method=method,
        evidence={
            "observed_label": label,
            "matched_alias": alias,
            "registered_domain": parts.registered_domain,
            "variant_details": details,
            "similarity": similarity,
        },
        matched_brand=brand.id,
        matched_brand_name=brand.display_name,
        expected_domain=expected_domain,
        observed_domain=parts.registered_domain,
        similarity=similarity,
        confidence=confidence,  # type: ignore[arg-type]
    )


def detect_typosquatting(parts: DomainParts, catalog: BrandCatalog) -> list[ScanFinding]:
    """Compare the PSL registrable label against catalog brand aliases."""
    if parts.is_ip_address or not parts.domain_label or parts.domain_label.startswith("xn--"):
        return []

    label = parts.domain_label.lower()
    findings: list[ScanFinding] = []

    for alias, brand in catalog.aliases():
        if len(alias) < 3:
            continue
        if label == alias:
            if len(alias) >= 3:
                findings.append(
                    _typosquat_candidate(
                        label=label,
                        alias=alias,
                        brand=brand,
                        parts=parts,
                        method="exact_brand_unofficial_domain",
                        details={"observed": label, "expected": alias},
                        similarity=1.0,
                        confidence="medium",
                        exact=True,
                    )
                )
            continue
        if len(alias) < MIN_TYPOSQUAT_ALIAS_LENGTH:
            continue
        classified = _classify_variant(label, alias)
        if classified is None:
            continue
        method, details, confidence = classified
        similarity = _similarity(label, alias)
        findings.append(
            _typosquat_candidate(
                label=label,
                alias=alias,
                brand=brand,
                parts=parts,
                method=method,
                details=details,
                similarity=similarity,
                confidence=confidence,
                exact=False,
            )
        )
    return findings
