# Phishing Hunter — Architecture (Phase 2A)

This document explains how Phishing Hunter is built, how the Phase 2A offline
domain-intelligence layer works, where its trust boundaries are, and how later
phases can extend it without weakening the current security model.

## 1. Goals and non-goals

Phase 1 delivered a working defensive foundation: FastAPI backend, offline URL
heuristic analyzer, SQLite history and statistics, static dark navy dashboard,
Docker Compose deployment, and automated tests.

Phase 2A turns the analyzer into an offline domain-intelligence layer:

- Public Suffix List (PSL) domain parsing with a pinned library and bundled
  snapshot.
- Curated, versioned brand-domain catalog.
- Typosquatting detection on registered-domain labels.
- Unicode homograph and IDN security analysis.
- Combosquatting detection.
- Deceptive-subdomain detection.
- Explainable, backward-compatible findings and risk scoring.
- Dashboard detection details with safe escaping.

Phase 2A still does **not**:

- Visit, fetch, screenshot, or render a submitted URL.
- Resolve DNS for a submitted hostname.
- Download a suffix list or brand list at runtime.
- Query threat feeds or reputation providers.
- Execute downloaded scripts or submit website forms.
- Confirm that a site is phishing or safe.

Later phases cover isolated website inspection, asynchronous job status,
reputation adapters, authentication, and deployment hardening.

## 2. System context

```text
                         Browser (localhost:8081)
                         +--------------------------------+
                         |  Static frontend (nginx)       |
                         |  index.html, css, vanilla JS   |
                         +---------------+----------------+
                                         |
                    JSON over HTTP       |  direct to localhost:8000 in local dev
                                         |  or same-origin /api via nginx proxy
                                         v
                         +--------------------------------+
                         |  FastAPI backend (:8000)       |
                         |  CORS -> timeout -> body limit |
                         |  route -> validation ->        |
                         |  URL analyzer + domain intel   |
                         +---------------+----------------+
                                         |
                                         v
                         +--------------------------------+
                         |  SQLAlchemy ORM                |
                         |  SQLite file in Docker volume  |
                         +--------------------------------+

Local read-only assets inside the backend package:
  tldextract bundled PSL snapshot
  app/detectors/data/brand_catalog.json
```

There is no outbound network call anywhere in the request path. PSL data and
brand data are local package files. The analyzer is pure Python and works
offline.

## 3. Repository layout

```text
.
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── routes/
│   │   │   │   ├── health.py          GET /api/health
│   │   │   │   ├── scans.py           POST /api/scan, GET /api/scans, GET /api/scans/{id}
│   │   │   │   └── stats.py           GET /api/stats
│   │   │   └── router.py              mounts route modules under /api
│   │   ├── core/
│   │   │   ├── config.py              environment settings
│   │   │   └── security.py            URL validation, IDNA, middleware
│   │   ├── detectors/
│   │   │   ├── data/
│   │   │   │   └── brand_catalog.json curated brand catalog (versioned)
│   │   │   ├── brand_catalog.py       catalog loader, validation, indexes
│   │   │   ├── combosquatting.py      brand + lure registered labels
│   │   │   ├── deceptive_subdomain.py brand in subdomain of another domain
│   │   │   ├── domain_intelligence.py orchestrator and primary-finding policy
│   │   │   ├── domain_utils.py        bundled-PSL parsing and IDNA display
│   │   │   ├── finding_factory.py     extended ScanFinding builder
│   │   │   ├── homograph.py           IDN, Punycode, confusable skeleton
│   │   │   ├── typosquatting.py       registered-label variant detection
│   │   │   └── url_analyzer.py        Phase 1 analyzer + Phase 2A integration
│   │   ├── database/
│   │   │   ├── connection.py          engine, session factory, health check
│   │   │   └── models.py              Scan ORM model (unchanged)
│   │   ├── schemas/
│   │   │   └── scan.py                Pydantic request/response models
│   │   ├── services/
│   │   │   └── scan_service.py        analyze -> persist -> read -> aggregate
│   │   └── main.py                    app, middleware, error handlers
│   ├── tests/                         pytest suite
│   ├── requirements.txt
│   ├── pytest.ini
│   └── Dockerfile
├── frontend/
│   ├── index.html                     dashboard shell and view markup
│   ├── css/style.css                  dark navy SOC design system
│   ├── js/config.js                   runtime API base override
│   ├── js/api.js                      fetch wrapper, errors, timeouts
│   ├── js/app.js                      views, state, rendering, escaping
│   ├── tests/                         Node test runner + jsdom tests
│   ├── package.json
│   ├── nginx.conf                     static server, security headers, /api proxy
│   └── Dockerfile
├── data/.gitkeep                      local SQLite data directory
├── docs/ARCHITECTURE.md
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## 4. Backend design

### 4.1 Layering

- **Routes** parse HTTP input and map domain errors to status codes. They do
  not contain scoring rules or SQL.
- **Schemas** (`app/schemas/scan.py`) define the API contract with Pydantic.
- **Core security** (`app/core/security.py`) owns URL validation, IDNA
  normalization, original hostname capture, target blocking, request body
  limits, and request timeouts.
- **Domain utilities** (`app/detectors/domain_utils.py`) own PSL parsing and
  safe Unicode display.
- **Brand catalog** (`app/detectors/brand_catalog.py`) owns the versioned JSON
  catalog, validation, and official-domain/alias indexes.
- **Domain detectors** (`typosquatting.py`, `homograph.py`,
  `combosquatting.py`, `deceptive_subdomain.py`) each return `ScanFinding`
  candidates with evidence.
- **Orchestrator** (`domain_intelligence.py`) runs the detectors and applies
  the one-primary-finding policy.
- **URL analyzer** (`url_analyzer.py`) preserves Phase 1 URL rules, extracts
  features, merges domain findings, scores, classifies, and builds explanation
  text.
- **Service** (`scan_service.py`) coordinates analysis and database access,
  builds responses, and aggregates stats.
- **Database** (`app/database/`) owns engine/session lifecycle and the ORM
  model. The `scans` table is unchanged.

### 4.2 Request flow for `POST /api/scan`

```text
HTTP request
  -> CORS middleware
  -> RequestTimeoutMiddleware (default 10 s, returns 504)
  -> RequestBodyLimitMiddleware (default 16 KiB, returns 413)
  -> FastAPI JSON parsing
  -> Pydantic ScanRequest validation (type, length, non-blank)
  -> scan_service.create_scan
       -> analyze_url
            -> validate_and_normalize_url
                 (scheme allow-list, userinfo/backslash/control rejection,
                  IDNA, private target blocks, original hostname capture)
            -> analyze_domain
                 -> cached PSL split
                 -> official brand check (short-circuit to informational)
                 -> homograph + typosquatting + combosquatting +
                    deceptive-subdomain detectors
                 -> choose at most one positive-point domain finding
            -> Phase 1 feature extraction and scoring rules
            -> merge domain findings -> sum -> cap at 100 -> classify
            -> build_explanation
       -> INSERT Scan row (findings serialized as JSON text)
       -> SELECT saved row
  -> ScanResponse (201)
```

If the database write fails, the service rolls back and a SQLAlchemy exception
handler returns a generic `503 database_unavailable`. Database details are
logged server-side and are not sent to the client.

### 4.3 URL validation and SSRF posture

Phase 2A does not fetch anything, so validation is a hard input boundary and a
contract for future phases. `validate_and_normalize_url`:

1. Validates type, strips outer whitespace, enforces the 2,048-character limit.
2. Rejects control characters, inner whitespace, and backslashes. Backslashes
   are rejected rather than normalized to avoid parser-differential tricks such
   as `http://example.com\@evil.example`.
3. Parses with `urllib.parse.urlsplit`. Rejects malformed ports and malformed
   IPv6 brackets.
4. Allows only `http` and `https` schemes (case-insensitive).
5. Rejects missing hosts and any embedded username or password (userinfo).
6. Rejects non-numeric ports outside 1–65,535.
7. Captures `submitted_hostname` from the netloc (original case/Unicode) before
   normalization for display.
8. Converts internationalized hostnames with IDNA and lowercases them for the
   normalized `hostname` (ASCII/Punycode).
9. Detects IP literals, including decimal, hexadecimal, octal, shortened, IPv6,
   and IPv4-mapped IPv6 forms. Any address that `ipaddress.is_global` reports as
   non-public is rejected.
10. Rejects local/internal hostnames (`localhost`, `*.localhost`, `*.local`,
    `*.internal`, `*.localdomain`, `*.home.arpa`, `metadata.google.internal`).
11. Validates remaining domain labels and requires a plausible top-level label.
12. Normalizes: lowercase scheme and host, drop fragment, drop default port,
    add `/` when path is empty, keep query.

Normalization only changes syntactic elements. The analyzer never decodes
percent escapes in paths, so encoded separators remain visible as data.

IDNA preserves the display values separately:

- `hostname` — normalized ASCII/Punycode used for PSL parsing and matching.
- `submitted_hostname` — host text as submitted, for display.
- `unicode_hostname` — NFC decode of Punycode labels with control, format, and
  bidi characters escaped as `\uXXXX`.

### 4.4 Public Suffix List layer

`domain_utils.py` creates one module-level extractor:

```python
tldextract.TLDExtract(
    cache_dir=None,
    suffix_list_urls=(),
    fallback_to_snapshot=True,
    include_psl_private_domains=True,
)
```

- No suffix-list URLs means no HTTP request is possible.
- `fallback_to_snapshot=True` uses the snapshot shipped with the pinned
  `tldextract==5.4.0` package.
- `cache_dir=None` avoids reading or writing cache files.
- Private domains are included, so hosted platforms are split at the platform
  boundary: `foo.blogspot.com` has suffix `blogspot.com` and registered domain
  `foo.blogspot.com`; `a.b.foo.blogspot.com` has subdomains `a.b`; `user.github.io`
  has suffix `github.io` and registered domain `user.github.io`.

`DomainParts` exposes `hostname`, `ascii_hostname`, `decoded_hostname`,
`unicode_hostname`, `effective_tld`, `registered_domain`, `domain_label`,
`subdomain`, `subdomains`, `is_private_suffix`, `is_ip_address`, `is_idn`,
`punycode_labels`, and `is_public_suffix_only`.

Edge cases:

- A hostname that is itself a public suffix (`co.uk`) is marked
  `is_public_suffix_only`; it is not treated as an owned registered domain.
- IP hosts keep their address as `registered_domain`, have no suffix or
  subdomains, and skip domain detectors.
- A suffix absent from the bundled snapshot falls back to the last two labels
  and uses the last label as `effective_tld`. This is documented and tested.
- Registered domains remain ASCII/Punycode for matching. Unicode forms are for
  display and analysis.

### 4.5 Brand catalog

`app/detectors/data/brand_catalog.json` is versioned JSON:

```json
{
  "catalog_version": "2026.12.2",
  "updated": "2026-12-17",
  "description": "...",
  "entries": [
    {
      "id": "paypal",
      "display_name": "PayPal",
      "official_domains": [
        {
          "domain": "paypal.com",
          "source_url": "https://www.paypal.com/us/home",
          "source_reference": "PayPal US home page hosted on paypal.com; reviewed 2026-12-17.",
          "verified_on": "2026-12-17"
        },
        {
          "domain": "paypal.co.uk",
          "source_url": "https://www.paypal.co.uk/",
          "source_reference": "PayPal UK country domain; HTTPS request redirected to paypal.com/uk/home on 2026-12-17.",
          "verified_on": "2026-12-17"
        }
      ],
      "aliases": ["paypal"],
      "allowed_subdomains": ["www.paypal.com", "www.paypal.me"],
      "source_reference": "PayPal official public website ... reviewed 2026-12-17 ...",
      "source_url": "https://www.paypal.com/",
      "catalog_version": "2026.12.2"
    }
  ]
}
```

The catalog starts with 14 major brands chosen for distinctive names and
verifiable official domains. Every official registered domain has its own
provenance object. The brand-level `source_url` and `source_reference` describe
the brand identity only; they are not used as the evidence for a regional or
service domain.

`parse_catalog` validates:

- top-level `catalog_version`, `updated`, non-empty `entries`;
- per-entry `id`, `display_name`, `official_domains`, `aliases`,
  `allowed_subdomains`, `source_reference`, `source_url`, `catalog_version`;
- every `official_domains` item is a provenance object with exactly `domain`,
  `source_url`, `source_reference`, and `verified_on`;
- provenance domains are lowercase ASCII registered domains under the bundled
  PSL, never subdomains, public suffixes, wildcards, or IPs;
- `source_url` is an absolute HTTPS URL with no credentials, whitespace, or
  control characters, and is hosted on one of the brand's official domains;
- a cross-domain provenance URL (hosted on another official domain of the same
  brand) must point to a specific page, not a root homepage;
- every provenance `source_url` is unique within the brand, so one generic URL
  cannot cover several domains;
- `source_reference` is non-empty and `verified_on` is a valid `YYYY-MM-DD` date;
- aliases match `^[a-z0-9-]{3,63}$`;
- allowed subdomains are real subdomains below an official domain;
- the entry-level `source_url` uses HTTPS and is hosted on an official domain;
- entry `catalog_version` equals the top-level version;
- no duplicate brand id, official domain (within or across brands), or alias.

`BrandCatalog` builds indexes for official-domain lookup and alias iteration.
`Brand.provenance_for(domain)` returns the provenance object for a specific
registered domain. `load_catalog()` is cached once per process. The JSON file is
part of the backend package, so the Docker image includes it through
`COPY app ./app`. Official-brand findings include the matching domain's
provenance (`source_url`, `source_reference`, `provenance_verified_on`) in their
evidence.

**Maintenance procedure:**

1. Confirm ownership with a first-party page hosted on the domain, or another
   specific first-party page, and an RDAP/WHOIS check when needed. Never invent
   official domains, URLs, or ownership claims.
2. Add or edit the provenance object for each domain: `domain`, `source_url`,
   `source_reference`, and `verified_on`. If ownership cannot be verified,
   remove the domain from the allowlist.
3. Bump the top-level and entry `catalog_version` values and update `updated`.
4. Keep aliases narrow; avoid generic words that create false positives.
5. Run `pytest` from `backend/`. Invalid catalog data fails at load.
6. Document the source in the commit message.

### 4.6 Offline domain-intelligence pipeline

`analyze_domain(hostname, is_ip_address=...)` returns a `DomainIntelligenceResult`
with `parts` and `findings`.

1. **PSL split** with a small cache for repeated history replay.
2. **IP hosts**: return no findings.
3. **Official brand check**: if `registered_domain` is in the catalog's
   official-domain index, return one informational `protected_brand_domain`
   finding (+0) and stop. Brand-owned domains are never flagged as
   impersonation merely for containing the brand name. Its evidence uses the
   provenance of the matched registered domain.
4. **Run detectors**:
   - `detect_homograph`
   - `detect_typosquatting`
   - `detect_combosquatting`
   - `detect_deceptive_subdomain`
5. **Keep one primary risk finding**: sort positive-point candidates by
   contribution, similarity, fixed code priority, brand, observed domain, and
   detection method. Return the first one plus any informational findings.
   This prevents double-counting overlapping variants of the same look-alike.
6. **Weights**: homograph brand +60; typosquatting / exact unofficial brand /
   combosquatting +35; deceptive subdomain / mixed script +30. Informational
   findings add 0.

### 4.7 Detector details

**Typosquatting (`typosquatting.py`)**

- Input: PSL `domain_label` (the registrable label only), not the full URL.
- Skips IP hosts, empty labels, Punycode labels (handled by homograph).
- Exact alias match on an unofficial domain: `brand_on_unofficial_domain`,
  method `exact_brand_unofficial_domain`, category `brand`, +35, medium
  confidence.
- Variants require alias length ≥ 5:
  - `hyphen_insertion`: removing `-` equals the alias;
  - `number_substitution`: digits fold to letters (`0→o`, `1→l/i`, `2→z`,
    `3→e`, `4→a`, `5→s`, `6/9→g`, `7→t`, `8→b`) and equal the alias;
  - `repeated_characters`: same run-length character sequence with a longer run;
  - `ascii_lookalike`: `rn→m`, `vv→w`, `cl→d`, and `i/l` folding equals alias;
  - single edit (aliases length ≥ 6): `character_insertion`,
    `character_deletion`, `character_substitution`, `transposition`.
- False-positive controls: aliases under 5 characters skip fuzzy matching;
  aliases under 6 characters skip single-edit matching; common-word collisions
  (`ample`, `cloud`, `discard`, `goggle`, `googly`, `papal`) and simple plural
  `<alias>s` are skipped.
- Similarity: `1 − levenshtein(label, alias) / max(len(label), len(alias))`,
  rounded to three decimals, bounded 0–1. Not a probability.

**Homograph / IDN (`homograph.py`)**

- Decodes each Punycode label, applies NFKC and NFC, lowercases, maps a curated
  confusable set (Cyrillic, Greek, uncommon Latin shapes) to Latin, removes
  combining marks/format characters, and builds a skeleton.
- Brand match: skeleton token equals a catalog alias while the original label is
  not the plain ASCII alias → `homograph_brand_impersonation`, +60, critical,
  category `homograph`, method `unicode_confusable_brand`, similarity 1.0,
  high confidence. One candidate per matching alias.
- If no brand match and a label mixes scripts (Latin with another script, or
  unrelated non-CJK scripts) → `mixed_script_hostname`, +30, high, medium
  confidence. Normal Han/Kana/Hangul mixtures are not flagged.
- Otherwise, if the host uses any IDN, one informational
  `internationalized_domain` (+0, category `idn`, method `idn_informational`).
  This explicitly prevents treating every IDN as malicious.
- Evidence includes safe Unicode label, skeleton, scripts, Punycode labels, and
  up to 20 confusable character records.

**Combosquatting (`combosquatting.py`)**

- Input: PSL `domain_label`.
- Tokenizes on non-alphanumerics. A candidate requires a catalog alias token and
  at least one lure token from the fixed `COMBOSQUAT_LURE_TERMS` set. It also
  matches concatenations `alias + lure` or `lure + alias`.
- Returns `combosquatting_domain`, +35, high, category `combosquatting`,
  method `brand_plus_lure_term`, similarity 1.0, high confidence, evidence with
  matched alias, lure terms, label, and domain.
- Official brand domains never reach this detector; brand-owned domains are
  exempt.

**Deceptive subdomain (`deceptive_subdomain.py`)**

- Requires PSL subdomain labels. Splits the subdomain text on `.`, `-`, `_`.
- Exact alias token in subdomain tokens and a registered domain that is not the
  brand's official domain → `deceptive_subdomain`, +30, high, category
  `deceptive_subdomain`, method `brand_in_subdomain`, similarity 1.0, high
  confidence.
- Path and query are never passed in, so brand text there cannot trigger this
  detector. Official domains short-circuit before this detector runs.

### 4.8 Risk scoring model

Phase 1 rules are preserved exactly:

| Indicator family | Finding code | Tier and points | Severity |
| --- | --- | --- | --- |
| Transport scheme | `https_enabled` | HTTPS, +0 (informational) | info |
| Transport scheme | `unencrypted_scheme` | HTTP, +10 | medium |
| IP-address host | `ip_address_hostname` | Public IP literal, +20 | high |
| URL length (normalized) | `url_length` | >75: +5, >120: +10, >200: +20 | low / medium / high |
| Subdomain depth | `excessive_subdomain_depth` | 3 or more PSL subdomains, +10 | medium |
| Unusual port | `unusual_port` | Explicit non-default port, +10 | medium |
| Suspicious characters | `suspicious_url_characters` | 1–2 occurrences +5; 3+ +10 | low / medium |
| Encoding | `double_url_encoding` | Nested `%25xx`, +15 | high |
| Encoding | `encoded_url_delimiters` | `%2f`, `%5c`, `%40`, `%3a`, `%3f`, `%23`, `%26`, `%3d`, `%2e`, +10 | medium |
| Encoding | `heavy_url_encoding` | 4+ percent escapes, +5 | low |
| Keywords | `suspicious_url_keywords` | 1 keyword +5; 2 +10; 3+ +15 | low / medium / high |

Phase 2A adds at most one positive-point domain family:

| Indicator | Finding code | Points | Severity |
| --- | --- | --- | --- |
| Unicode homograph brand | `homograph_brand_impersonation` | +60 | critical |
| Typosquatting label | `typosquatting_domain` | +35 | high |
| Exact brand on unofficial domain | `brand_on_unofficial_domain` | +35 | high |
| Combosquatting label | `combosquatting_domain` | +35 | high |
| Deceptive brand subdomain | `deceptive_subdomain` | +30 | high |
| Mixed-script hostname | `mixed_script_hostname` | +30 | high |
| Official brand domain | `protected_brand_domain` | +0 | info |
| Benign internationalized domain | `internationalized_domain` | +0 | info |

Notes:

- `risk_score = min(100, sum(contribution))`.
- Risk bands are unchanged: 0–29 low, 30–59 medium, 60–79 high, 80–100
  critical. `classify_risk` rejects booleans, non-integers, and out-of-range
  values.
- **Finding severity is not the overall risk band.** Finding severity describes
  one individual indicator. The overall risk band describes the aggregate scan
  score. For example, the Unicode homograph finding for `раураl.com` has
  severity `critical` and contributes 60 points; the total score is 60, which
  falls in the High risk band (60–79). The dashboard labels the per-finding
  value **Indicator severity** to keep the two concepts distinct.
- Phase 1 keyword matching still scans `hostname + path + query` for generic
  lure words. A brand-owned domain can still get +5 for a path keyword such as
  `login`, but it does not get a brand-impersonation finding.
- A similarity value is text similarity only, never presented as a probability
  of phishing. The explanation and disclaimer state this explicitly.

### 4.9 Schema compatibility and data model

The `scans` table is unchanged (no migration):

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER | Primary key, autoincrement |
| `submitted_url` | VARCHAR(2048) | Trimmed input, case/fragment preserved |
| `normalized_url` | VARCHAR(2048) | Lowercase scheme/host, no fragment, no default port |
| `hostname` | VARCHAR(253) | Normalized ASCII host; indexed |
| `risk_score` | INTEGER | 0–100; indexed |
| `risk_level` | VARCHAR(16) | `low`, `medium`, `high`, `critical`; indexed |
| `scan_status` | VARCHAR(32) | `completed` |
| `findings_json` | TEXT | JSON array of finding objects |
| `created_at` | DATETIME | UTC timestamp; indexed |

`findings_json` still stores only the findings list. On detail retrieval,
display-only features are recomputed offline from the stored URL (preferring
`submitted_url` so original hostname spelling is preserved, with fallback to
`normalized_url`). Stored score, level, and findings remain authoritative, so
old scans are not retroactively re-scored.

Schema changes:

- `ScanFinding` gains optional `category`, `detection_method`, `evidence`,
  `matched_brand`, `matched_brand_name`, `expected_domain`, `observed_domain`,
  `similarity` (0–1), and `confidence` (`low`/`medium`/`high`).
- A Pydantic wrap serializer omits fields whose value is `None`. Old Phase 1
  findings therefore keep their original five-key JSON shape. New findings
  include only populated extended fields. Evidence is a JSON object.
- `ScanFeatures` gains defaulted fields: `submitted_hostname`,
  `unicode_hostname`, `effective_tld`, `subdomains`, `is_private_suffix`,
  `is_idn`. Old stored payloads deserialize with safe defaults.
- `ScanResponse` gains top-level `submitted_hostname`, `unicode_hostname`, and
  `effective_tld`.
- All existing routes, status codes, and error shapes are unchanged.
- The app version is `0.2.0`.

### 4.10 Pagination, search, statistics, errors, configuration

Unchanged from Phase 1:

- `GET /api/scans` orders by `created_at DESC, id DESC`, supports `page >= 1`
  and `1 <= page_size <= 100`, and escapes `%`, `_`, and `\` in `q`.
- `GET /api/stats` uses conditional aggregation; empty database returns zeros
  and `last_scan_at: null`. `safe_urls` = low, `suspicious_urls` = medium,
  `high_risk_urls` = high + critical.
- Errors use `{"detail": {"code", "message"}}`; validation errors add `errors`
  without echoing submitted values.
- Statuses: 201 create, 400 invalid/blocked URL, 404 missing, 405 wrong method,
  413 body too large, 422 validation, 503 database error, 504 timeout.
- Configuration variables and defaults are unchanged. Uvicorn access logging
  is disabled in Docker.

## 5. Frontend design

### 5.1 Structure

The frontend remains static HTML, CSS, and ES modules with no build step and no
runtime framework.

- `index.html` contains the sidebar, top bar, all six views, and the scanner
  card template.
- `js/api.js` wraps `fetch` with JSON handling, a 12-second timeout, and
  `ApiError` objects.
- `js/app.js` exports pure render helpers (`escapeHtml`, `formatSimilarity`,
  `renderScanResult`, etc.) and `initApp`. `initApp` accepts `document`,
  `window`, an API client, and storage for jsdom tests.
- `js/config.js` holds the optional API base override.
- `nginx.conf` serves static files, sets security headers including CSP,
  exposes `/healthz`, and proxies `/api/`.

### 5.2 Domain intelligence in results

`renderScanResult` finds domain-related findings by category (`typosquatting`,
`homograph`, `combosquatting`, `deceptive_subdomain`, `brand`, `idn`) or by the
presence of brand/domain/similarity fields. It renders a **Domain intelligence**
section with one card per finding showing:

- protected brand detected (`matched_brand_name` or `matched_brand`);
- official domain (`expected_domain`);
- observed domain (`observed_domain` or the registered domain);
- similarity percentage from the 0–1 value, or `—` when not applicable;
- detection category and detection method (underscores shown as spaces);
- indicator severity badge (distinct from the overall risk band);
- point contribution;
- description and explanation;
- evidence key/value list, including nested objects and arrays converted to
  readable strings.

When no domain finding exists, the section shows an honest empty state. Old
Phase 1 result payloads without the new fields render safely. The meta rows
show submitted hostname, safe Unicode hostname, and registered domain (PSL).
The section states that indicator severity describes one finding, while the
overall risk band describes the summed scan score.

Every dynamic value (names, descriptions, brand fields, domains, category,
method, evidence keys, evidence values, nested JSON strings) passes through
`escapeHtml` before insertion. The only markup built by the template is static
badge markup. No dynamic string enters an attribute unescaped. Domains and URLs
are never rendered as links.

### 5.3 Other views and accessibility

- Overview, URL Scanner, Scan History, Findings, and Settings keep their Phase 1
  behavior. Findings aggregation includes new positive-point domain findings
  automatically because it groups by finding code.
- Threat Intelligence remains an honest placeholder with no fake feeds or
  statistics. Brand and look-alike checks are marked as available in the URL
  Scanner; external reputation feeds remain a later phase.
- Accessibility and responsive rules are preserved: skip link, landmarks,
  `aria-current`, live regions, `aria-invalid`, icon button labels, reduced
  motion, mobile sidebar, and horizontal table scrolling. Domain cards and
  evidence lists collapse to two columns at 860 px and one column at 520 px.

## 6. Deployment

`docker-compose.yml` remains two services on a private Compose network:

- `backend`: Python 3.12 slim, non-root `app` user, Uvicorn on container port
  8000, published to host loopback only by default, healthcheck against
  `/api/health`, named volume `phishing_hunter_data` at `/app/data`. The image
  installs `tldextract==5.4.0` and includes
  `app/detectors/data/brand_catalog.json`.
- `frontend`: nginx Alpine on container port 8080, published as host port 8081,
  waits for a healthy backend.

Both images use multi-architecture base images that support Apple Silicon and
AMD64.

## 7. Security controls and residual risks

Implemented controls:

- Scheme allow-list, malformed URL rejection, userinfo rejection, backslash and
  control-character rejection.
- Blocking of localhost, internal hostnames, and non-public IP classification for
  IPv4, IPv6, and legacy IPv4 literals.
- No URL fetching, DNS resolution, page rendering, form submission, script
  execution, or external feed access.
- PSL library configured with no suffix-list URLs and no cache directory; brand
  catalog bundled as a local JSON file.
- Request size limit and request timeout at middleware level, including slow
  body reads; frontend fetch timeout.
- Environment-based CORS allow-list with credentials disabled.
- Generic database errors; no secrets or stack traces in responses.
- HTML escaping of all dynamic data, including evidence and nested values; no
  clickable submitted URLs.
- Restrictive Content Security Policy on the nginx-served frontend.
- Non-root backend container and Compose `no-new-privileges`.

Residual risks and false-positive considerations:

- **Text heuristics can be wrong.** Similarity is not probability. Typosquatting
  patterns can match unrelated words; common-word controls and minimum lengths
  reduce but do not remove this risk. Short aliases are not fuzzy-matched.
- **Catalog coverage is finite.** A real official domain missing from the
  catalog can be flagged as unofficial; an unlisted brand is not protected.
  Exact unofficial brand names use medium confidence.
- **IDN is normal.** Only mixed-script/confusable patterns and brand-confusable
  labels score points. The confusables map is a curated subset, not a complete
  UTS #39 table, so rare characters may be missed or unusual multilingual labels
  may be flagged.
- **Private suffixes change boundaries.** Hosted-platform names such as
  `user.github.io` are registered domains under private PSL rules. The platform
  itself is not in the brand catalog, so not every hosted impersonation case is
  covered.
- **Unknown suffixes use last-two-label fallback.** Update `tldextract` to
  refresh the bundled snapshot.
- **Validation does not resolve DNS.** A public-looking domain can later resolve
  to a private address (DNS rebinding). This is accepted only because nothing
  fetches URLs. A future inspection worker must resolve and pin addresses in an
  isolated network at connection time.
- **Submitted URLs are stored**, including query strings. Do not submit live
  tokens or passwords; embedded userinfo is rejected, but arbitrary secrets in
  query parameters cannot be detected.
- **No authentication or per-user separation.** Anyone who can reach the API can
  read and create scans. Put it behind an authenticated proxy before exposing it
  beyond localhost.
- **SQLite is single-writer.** Sufficient for local single-node use, not for
  concurrent multi-instance production.

## 8. Testing strategy

- **Backend (pytest, 274 tests executed and passing):**
  - Phase 1 health, analyzer rules, validation/target blocking, middleware,
    persistence, pagination/search, stats, CORS, and error shape.
  - PSL edge cases: `co.uk`, `com.au`, `co.jp`, private suffixes
    (`blogspot.com`, `github.io`), public-suffix-only hosts, IP hosts,
    unknown-suffix fallback, and offline PSL access with socket/urlopen blocked.
  - Catalog version and per-domain provenance validation, missing/malformed
    provenance rejection, reused or cross-domain source URLs, duplicate domain
    rejection, extension, and valid per-domain evidence.
  - Every typosquatting method, exact unofficial brand, official regional
    domains, similarity bounds, and false-positive controls.
  - Raw Unicode and Punycode homographs, mixed-script labels, benign IDN `.рф`
    and `bücher.example`, safe Unicode escaping, and preserved submitted
    hostname.
  - Combosquatting patterns, brand-owned exemptions, deceptive subdomain PSL
    boundaries, path/query exclusions, single primary finding, and scoring band
    boundaries.
  - Old stored Phase 1 records, old/new finding serialization, safe feature
    defaults, extended API fields, and offline API scans.
- **Frontend (Node test runner + jsdom, 38 tests executed and passing):**
  API client behavior; navigation; scanner states; domain intelligence cards;
  similarity formatting; indicator severity versus overall risk band; honest
  empty states; escaping of hostile brand, domain, method, and nested evidence
  values; old payload compatibility; history and findings; settings.
- Tests use a temporary SQLite database set through `DATABASE_URL` before app
  import and never touch the development database.

## 9. Later-phase readiness

1. **Detector interface:** each domain detector is a pure function returning
   `ScanFinding`. New detectors can be added to `domain_intelligence.py` without
   changing database or route code. The one-primary-finding policy centralizes
   double-counting control.
2. **Catalog growth:** add verified domains or brands in one JSON file. Each
   official domain already carries per-domain provenance; the validation layer
   protects catalog integrity and rejects missing or malformed evidence.
3. **Isolated inspection worker:** a queue plus worker containers with no access
   to the backend network, database, or host services; restricted egress through
   a proxy; DNS resolution and private/link-local/metadata blocking at connect
   time; disposable headless browser sandbox with CPU, memory, and time limits;
   no credential entry, form submission, or persistent profile.
4. **Asynchronous status:** `scan_status` and `findings_json` already allow
   queued/running/failed states without immediate table changes. A job model can
   add timestamps and error codes later.
5. **Threat intelligence:** replace the honest placeholder view with provider
   adapters, caching, rate limits, source attribution, and age labels. Provider
   results must remain separate from the offline score.
6. **Authentication and storage scale:** add users/sessions before exposing the
   API beyond a trusted network. PostgreSQL can replace SQLite via
   `DATABASE_URL` when concurrent writers are needed.
