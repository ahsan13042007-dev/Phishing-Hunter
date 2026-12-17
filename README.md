# Phishing Hunter

**Phase 2A — Offline domain intelligence and look-alike brand detection**

Phishing Hunter is a defensive cybersecurity web application for offline analysis
of phishing-style URLs. Phase 1 delivered the FastAPI backend, dark navy SOC
dashboard, SQLite history, statistics, and Docker Compose deployment. Phase 2A
adds Public Suffix List domain parsing, a curated brand-domain catalog, and
explainable detectors for typosquatting, Unicode homographs, combosquatting,
and deceptive subdomains.

> **Scope note:** Phishing Hunter is an offline triage aid. It does **not**
> visit URLs, resolve DNS, download page content, run site scripts, submit
> forms, or query reputation feeds. A low score is not a safety guarantee, and
> a high score is not a confirmed phishing verdict. A similarity score measures
> text similarity only; it is not a probability of phishing. A suspicious domain
> is not a confirmed phishing website.

## Features

- **SOC-style dashboard** with a compact sidebar, system status, search,
  profile placeholder, and responsive layout.
- **URL Scanner** with input validation, loading state, error handling, and an
  explainable result panel plus a Domain intelligence section.
- **Public Suffix List domain parsing** with a pinned `tldextract` dependency
  and its bundled snapshot. Effective TLD, registered domain, and subdomains
  are extracted correctly for multi-label suffixes such as `co.uk` and `com.au`,
  and for private suffixes such as `blogspot.com` and `github.io`. No suffix list
  is downloaded at runtime.
- **Typosquatting detector** comparing PSL registered-domain labels with
  protected brand aliases: character insertion, deletion, substitution,
  adjacent transposition, repeated characters, hyphen insertion, number
  substitution, and similar-looking ASCII characters.
- **Unicode/IDN homograph detector**: Punycode (`xn--`) decoding, mixed-script
  labels, Unicode characters visually confusable with Latin letters, and
  brand-confusable Unicode labels. Legitimate internationalized domains get an
  informational note instead of a malicious verdict.
- **Combosquatting detector** for brand-plus-lure labels such as `brand-login`,
  `brand-verify`, `brand-account`, `brand-security`, and `brand-support`.
- **Deceptive-subdomain detector** for patterns such as
  `brand.example-attacker.com`. Brand tokens in a path or query string are not
  treated as domain impersonation.
- **Curated brand catalog** (`backend/app/detectors/data/brand_catalog.json`)
  with brand ids, display names, official registered domains, aliases, optional
  allowed subdomains, per-domain first-party provenance, source references,
  source URLs, and a catalog version.
- **Explainable risk score 0–100** with four bands: Low (0–29), Medium (30–59),
  High (60–79), Critical (80–100). Each finding carries a stable code, name,
  description, severity, contribution, and, where applicable, category,
  detection method, evidence, brand, expected/observed domains, similarity, and
  confidence.
- **No double counting**: at most one positive-point domain-impersonation finding
  is scored per scan. Overlapping variants of the same look-alike are folded into
  one finding.
- **Backward-compatible API and storage**: no database migration. Historical
  scans stay readable with their stored score, level, and findings unchanged.
  Phase 1 finding JSON keeps its compact shape.
- **SQLite persistence** for every completed scan, with pagination and optional
  search on history.
- **Real statistics** for total, safe, suspicious, and high-risk scans, plus a
  risk distribution chart. No demo or fake live figures are used.
- **Findings view** that aggregates positive-point findings across recent scans.
- **Defensive controls**: scheme allow-list, malformed URL rejection, blocking
  of localhost/private/internal targets (including obfuscated IPv4 literals),
  request size limits, request timeouts, environment-based CORS, HTML escaping,
  and a Content Security Policy on the nginx-served frontend.
- **Docker Compose** with a persistent named volume and health checks.

## Technology stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12+, FastAPI 0.115, Uvicorn 0.34, SQLAlchemy 2.0, Pydantic 2 |
| Domain parsing | `tldextract==5.4.0` with bundled PSL snapshot, private suffixes enabled, no runtime downloads |
| Database | SQLite |
| Analyzer | Pure Python, deterministic, offline |
| Frontend | HTML5, CSS3, vanilla JavaScript (ES modules); no runtime framework or bundler |
| Visualization | Labeled CSS bars for risk distribution; Chart.js is not needed |
| Tests | pytest + httpx/TestClient (backend); Node test runner + jsdom (frontend) |
| Infrastructure | Docker, Docker Compose, nginx Alpine, Git, GitHub |

## Architecture

```text
Browser (:8081, nginx static frontend)
   |  JSON over HTTP
   v
FastAPI backend (:8000)
   |  CORS -> timeout (including body read) -> body limit
   |  route -> Pydantic schema -> URL validation (IDNA, private target blocks)
   |  Phase 1 URL feature analyzer
   |  Phase 2A offline domain intelligence
   |     PSL split -> brand catalog -> typosquatting / homograph /
   |     combosquatting / deceptive-subdomain detectors -> one primary finding
   |  service -> SQLAlchemy -> SQLite
   v
SQLite file in named Docker volume (phishing_hunter_data)
```

The analyzer never makes an outbound network call or DNS lookup. The backend is
stateless apart from SQLite, and the frontend has no build step.

Key modules:

- `backend/app/core/security.py` — URL validation, IDNA normalization, original
  hostname preservation, target blocking, request size limit, request timeout.
- `backend/app/detectors/domain_utils.py` — bundled-PSL domain parsing, IDNA
  decoding, safe Unicode display, Punycode decoding.
- `backend/app/detectors/brand_catalog.py` and
  `backend/app/detectors/data/brand_catalog.json` — versioned protected-brand
  catalog, validation, and lookup indexes.
- `backend/app/detectors/typosquatting.py` — registered-label variant detection.
- `backend/app/detectors/homograph.py` — IDN, Punycode, confusable-skeleton, and
  mixed-script checks.
- `backend/app/detectors/combosquatting.py` — brand-plus-lure registered labels.
- `backend/app/detectors/deceptive_subdomain.py` — brand in subdomain of a
  different registered domain.
- `backend/app/detectors/domain_intelligence.py` — offline orchestrator and
  single-primary-finding policy.
- `backend/app/detectors/url_analyzer.py` — Phase 1 feature extraction and
  scoring, integrated with Phase 2A findings.
- `backend/app/services/scan_service.py` — analyze, persist, retrieve, search,
  aggregate.
- `backend/app/api/routes/` — health, scans, and stats endpoints.
- `frontend/js/api.js` — API client with JSON handling, timeouts, and readable
  errors.
- `frontend/js/app.js` — view navigation, scanner state, tables, domain
  intelligence cards, rendering, and escaping.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the detailed design,
scoring rules, trust boundaries, catalog maintenance, and later-phase extension
points.

## Project structure

```text
.
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── routes/
│   │   │   │   ├── health.py
│   │   │   │   ├── scans.py
│   │   │   │   └── stats.py
│   │   │   └── router.py
│   │   ├── core/
│   │   │   ├── config.py
│   │   │   └── security.py
│   │   ├── detectors/
│   │   │   ├── data/
│   │   │   │   └── brand_catalog.json
│   │   │   ├── brand_catalog.py
│   │   │   ├── combosquatting.py
│   │   │   ├── deceptive_subdomain.py
│   │   │   ├── domain_intelligence.py
│   │   │   ├── domain_utils.py
│   │   │   ├── finding_factory.py
│   │   │   ├── homograph.py
│   │   │   ├── typosquatting.py
│   │   │   └── url_analyzer.py
│   │   ├── database/
│   │   │   ├── connection.py
│   │   │   └── models.py
│   │   ├── schemas/
│   │   │   └── scan.py
│   │   ├── services/
│   │   │   └── scan_service.py
│   │   └── main.py
│   ├── tests/
│   │   ├── conftest.py
│   │   ├── test_analyzer.py
│   │   ├── test_brand_catalog.py
│   │   ├── test_combosquatting_and_subdomain.py
│   │   ├── test_domain_intelligence.py
│   │   ├── test_domain_utils.py
│   │   ├── test_health.py
│   │   ├── test_homograph.py
│   │   ├── test_middleware.py
│   │   ├── test_scans_api.py
│   │   ├── test_typosquatting.py
│   │   └── test_validation.py
│   ├── .dockerignore
│   ├── pytest.ini
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── index.html
│   ├── favicon.svg
│   ├── css/style.css
│   ├── js/
│   │   ├── api.js
│   │   ├── app.js
│   │   └── config.js
│   ├── tests/
│   │   ├── api.test.js
│   │   ├── dashboard.test.js
│   │   ├── helpers.js
│   │   └── rendering.test.js
│   ├── .dockerignore
│   ├── nginx.conf
│   ├── package.json
│   ├── package-lock.json
│   └── Dockerfile
├── data/.gitkeep
├── docs/ARCHITECTURE.md
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

## Installation and quick start (Docker)

Requirements: Docker Desktop with Docker Compose v2. On Apple Silicon, use the
arm64 build of Docker Desktop; the `python:3.12-slim` and `nginx:1.27-alpine`
base images are multi-architecture.

```bash
# Optional: copy the environment template and change ports or CORS origins.
cp .env.example .env

# Build images and start both services.
docker compose up --build
```

Open:

- Dashboard: <http://localhost:8081>
- API health: <http://localhost:8000/api/health>
- Interactive API docs: <http://localhost:8000/docs>

Useful commands:

```bash
docker compose ps                 # show service and health status
docker compose logs -f backend    # follow backend logs
docker compose down               # stop and remove containers (data stays)
docker compose down -v            # also remove the SQLite volume (deletes scans)
docker compose up -d --build      # rebuild and run in the background
```

The backend image installs `tldextract==5.4.0` from `requirements.txt` during the
Docker build. At runtime the analyzer uses the snapshot bundled in that package
and makes no suffix-list download.

Port and database notes:

- The backend listens on container port 8000 and is published on host loopback
  only (`127.0.0.1`, default host port `BACKEND_PORT=8000`). It is not exposed
  directly to other devices on your LAN.
- The frontend nginx server listens on container port 8080 and is published as
  host port `FRONTEND_PORT` (default **8081**) to avoid conflicts with common
  local services.
- The database lives at `/app/data/phishing_hunter.db` inside the backend
  container, backed by the named volume `phishing_hunter_data`. It survives
  container restarts and `docker compose down`.
- If you change `FRONTEND_PORT`, also update `CORS_ORIGINS` in `.env`.
- If you change `BACKEND_PORT`, set `apiBaseUrl` to `"/api"` in
  `frontend/js/config.js` so the browser uses the nginx proxy instead of
  `localhost:8000`, then rebuild the frontend.
- When the dashboard is opened on `localhost` or `127.0.0.1`, the browser calls
  `http://<host>:8000/api` directly (the published backend port) and sends the
  frontend origin for CORS. On any other host name, it calls `/api` through
  nginx.

### Port already in use?

Set different ports in `.env`, for example:

```dotenv
FRONTEND_PORT=8091
BACKEND_PORT=8010
CORS_ORIGINS=http://localhost:8091,http://127.0.0.1:8091
```

Then set `apiBaseUrl: "/api"` in `frontend/js/config.js` so API calls go
through nginx. Restart with `docker compose up -d --build`.

## Local development (without Docker)

Requirements: Python 3.12+ and Node.js 20+ (Node is only needed for frontend
tests).

### 1. Backend

```bash
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install -r backend/requirements.txt

cd backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- API: <http://127.0.0.1:8000/api/health>
- Docs: <http://127.0.0.1:8000/docs>
- Default database: `data/phishing_hunter.db` at the repository root. The
  directory and file are created on first start.
- To use another database file, set `DATABASE_URL` in your shell before
  starting, for example `DATABASE_URL=sqlite:///../data/dev.db`.

### 2. Frontend

Open a second terminal:

```bash
cd frontend
python3 -m http.server 8081 --bind 127.0.0.1
```

Open <http://localhost:8081>. The page resolves the API base to
`http://localhost:8000/api`, and the default `CORS_ORIGINS` allows
`http://localhost:8081` and `http://127.0.0.1:8081`.

To point the frontend at a different API address, edit `apiBaseUrl` in
`frontend/js/config.js` and add the frontend origin to `CORS_ORIGINS`.

## Configuration

Backend settings are read from environment variables. No secrets are
hardcoded, and no endpoint returns environment values.

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///<repo>/data/phishing_hunter.db` | SQLAlchemy database URL. Compose sets `sqlite:////app/data/phishing_hunter.db`. |
| `CORS_ORIGINS` | `http://localhost:8081,http://127.0.0.1:8081` | Comma-separated allowed origins. `*` is accepted for local experiments only. |
| `MAX_REQUEST_BYTES` | `16384` | Maximum HTTP request body size (512–1,048,576). |
| `REQUEST_TIMEOUT_SECONDS` | `10` | Request timeout before HTTP 504 (1–120). |
| `LOG_LEVEL` | `INFO` | `CRITICAL`, `ERROR`, `WARNING`, `INFO`, or `DEBUG`. |
| `BACKEND_PORT` | `8000` | Docker Compose host port only. |
| `FRONTEND_PORT` | `8081` | Docker Compose host port only. |

Frontend configuration is in `frontend/js/config.js`:

```js
window.PHISHING_HUNTER_CONFIG = Object.freeze({
  apiBaseUrl: "", // empty = automatic; use "/api" to force the nginx proxy
});
```

`.env.example` documents the Compose variables. Do not commit `.env`.

## API documentation

Base URL: `http://localhost:8000/api`

Errors use one shape:

```json
{
  "detail": {
    "code": "private_target_blocked",
    "message": "Local, private, and other non-public IP addresses are not allowed."
  }
}
```

Validation errors also include an `errors` array with `field`, `message`, and
`type`. Submitted values are not echoed back.

| Method | Path | Purpose | Success |
| --- | --- | --- | --- |
| `GET` | `/health` | Application and database status | `200`; `503` when the database check fails |
| `POST` | `/scan` | Validate, analyze, store, and return a URL scan | `201` |
| `GET` | `/scans` | Paginated scan history with optional search | `200` |
| `GET` | `/scans/{scan_id}` | Detailed scan result | `200`; `404` if missing |
| `GET` | `/stats` | Statistics from stored scans | `200` |

All Phase 1 routes and status codes are unchanged. Phase 2A adds optional fields
to existing responses; it does not remove or rename fields.

Common error statuses: `400` invalid/unsupported/blocked URL, `404` unknown
scan or route, `405` method not allowed, `413` request body too large, `422`
schema validation failure (including bad pagination or malformed JSON), `503`
database unavailable, `504` request timeout.

### `GET /api/health`

```json
{
  "status": "ok",
  "service": "Phishing Hunter API",
  "version": "0.2.0",
  "database": "connected",
  "timestamp": "2026-12-17T14:32:10.501711Z"
}
```

If the database check fails, the response is `503` with `"status": "degraded"`
and `"database": "disconnected"`.

### `POST /api/scan`

Request:

```json
{ "url": "https://paypa1.com/" }
```

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://paypa1.com/"}'
```

Response (`201 Created`, abbreviated features for readability):

```json
{
  "scan_id": 1,
  "submitted_url": "https://paypa1.com/",
  "normalized_url": "https://paypa1.com/",
  "hostname": "paypa1.com",
  "submitted_hostname": "paypa1.com",
  "unicode_hostname": "paypa1.com",
  "effective_tld": "com",
  "registered_domain": "paypa1.com",
  "risk_score": 35,
  "risk_level": "medium",
  "risk_label": "Medium Risk",
  "scan_status": "completed",
  "findings": [
    {
      "code": "typosquatting_domain",
      "name": "Typosquatting look-alike domain",
      "description": "The registered domain 'paypa1.com' has the label 'paypa1', which is close to the protected brand PayPal ('paypal', official domain paypal.com) by number substitution. The similarity value 83% measures text similarity only; it is not a probability that the site is phishing.",
      "severity": "high",
      "contribution": 35,
      "category": "typosquatting",
      "detection_method": "number_substitution",
      "evidence": {
        "observed_label": "paypa1",
        "matched_alias": "paypal",
        "registered_domain": "paypa1.com",
        "variant_details": { "observed": "paypa1", "folded": "paypal" },
        "similarity": 0.833
      },
      "matched_brand": "paypal",
      "matched_brand_name": "PayPal",
      "expected_domain": "paypal.com",
      "observed_domain": "paypa1.com",
      "similarity": 0.833,
      "confidence": "high"
    },
    {
      "code": "https_enabled",
      "name": "HTTPS enabled",
      "description": "The URL uses HTTPS. Encryption protects data in transit, but HTTPS alone does not mean the website is legitimate or safe.",
      "severity": "info",
      "contribution": 0
    }
  ],
  "explanation": "Preliminary risk score 35/100 (Medium Risk). Points came from these offline indicators: Typosquatting look-alike domain (+35). Each indicator family is counted once. This is an offline assessment of URL and domain text only: the URL was not visited, no page content was downloaded, and no reputation feed was checked. A similarity score is not a probability of phishing, and a suspicious domain is not a confirmed phishing website. HTTPS alone does not make a site legitimate. This is not a confirmed phishing verdict.",
  "features": {
    "hostname": "paypa1.com",
    "submitted_hostname": "paypa1.com",
    "unicode_hostname": "paypa1.com",
    "registered_domain": "paypa1.com",
    "effective_tld": "com",
    "subdomains": [],
    "is_private_suffix": false,
    "is_idn": false,
    "url_length": 21,
    "subdomain_count": 0,
    "uses_https": true,
    "is_ip_address": false,
    "suspicious_characters": [],
    "percent_encoding_count": 0,
    "has_double_encoding": false,
    "suspicious_keywords": [],
    "port": null,
    "unusual_port": false,
    "excessive_subdomain_depth": false
  },
  "disclaimer": "Offline heuristic score. It is not a confirmed phishing verdict. The URL was analyzed offline and was not visited. HTTPS alone does not mean a website is legitimate. A similarity score is not a probability of phishing.",
  "created_at": "2026-12-17T14:32:10.593260Z"
}
```

Phase 1 findings remain compact: fields that are `None` are omitted from JSON,
so older findings keep exactly `code`, `name`, `description`, `severity`, and
`contribution`.

URL rules:

- Only `http` and `https` are accepted (case-insensitive).
- Outer whitespace is trimmed; blanks, inner whitespace, control characters,
  and backslashes are rejected.
- URLs with embedded usernames or passwords are rejected.
- Localhost, internal hostnames, and non-public IP addresses are rejected,
  including decimal, hexadecimal, octal, shortened, IPv6, and IPv4-mapped
  forms.
- Internationalized hostnames are converted to ASCII/Punycode for analysis. The
  submitted hostname spelling is kept in `submitted_hostname`, and a safe Unicode
  display form is kept in `unicode_hostname`.
- Normalization lowercases the scheme and host, removes the fragment and
  default port, and adds `/` when the path is empty.
- The URL field allows up to 2,048 characters; the request body is limited by
  `MAX_REQUEST_BYTES`.

### `GET /api/scans`

Query parameters:

| Name | Type | Default | Rules |
| --- | --- | --- | --- |
| `page` | integer | `1` | `>= 1` |
| `page_size` | integer | `10` | `1–100` |
| `q` | string | none | Up to 200 characters; case-insensitive filter on submitted URL, normalized URL, and hostname. `%` and `_` are literal characters. |

Results are ordered newest first (`created_at DESC, id DESC`). Each item keeps
the Phase 1 shape, including `finding_count`, `risk_finding_count`, and
`findings`. Extended finding fields appear inside `findings` when present.

### `GET /api/scans/{scan_id}`

Returns the same full shape as `POST /api/scan`. Display-only `features` and
identity fields are recomputed offline from the stored URL, preferring the
submitted URL so the original hostname spelling is preserved. Stored score,
level, and findings remain authoritative. Historical Phase 1 records are read
without migration; they are not retroactively re-scored.

Missing IDs return `404` with code `scan_not_found`.

### `GET /api/stats`

Unchanged from Phase 1. `safe_urls` = low risk, `suspicious_urls` = medium risk,
`high_risk_urls` = high + critical. With no records, counts are zero,
`average_risk_score` is `0.0`, and `last_scan_at` is `null`.

## Detection methodology

All detection is deterministic and offline. The analyzer reads URL and hostname
text only.

### 1. Public Suffix List parsing

`app.detectors.domain_utils` uses `tldextract.TLDExtract` with:

- `suffix_list_urls=()` — no remote suffix list is fetched;
- `fallback_to_snapshot=True` — the snapshot bundled with the pinned package is
  used;
- `cache_dir=None` — no cache file is read or written;
- `include_psl_private_domains=True` — hosted platforms are split at their
  platform boundary (for example `foo.blogspot.com` is the registered domain,
  with suffix `blogspot.com`, and `user.github.io` has suffix `github.io`).

For a host such as `a.b.example.co.uk`, the parser returns effective TLD
`co.uk`, registered domain `example.co.uk`, and subdomains `["a", "b"]`.
Domains stay ASCII/Punycode for matching. If a suffix is not in the bundled
snapshot, the parser falls back to the last two labels and records the last
label as the effective TLD; this fallback is a documented limitation.

`subdomain_count` is the number of PSL subdomain labels and is zero for IP
hosts. The Phase 1 subdomain-depth rule uses this count.

### 2. Brand catalog

`backend/app/detectors/data/brand_catalog.json` is the single source of
protected brands. It starts with a small, curated set: PayPal, Apple, Google,
Microsoft, Amazon, Meta (Facebook, Instagram, WhatsApp), Netflix, GitHub,
Dropbox, LinkedIn, Discord, Spotify, Telegram, and DHL.

Each entry contains:

- `id` and `display_name`;
- `official_domains` — one provenance object per official registered domain,
  with `domain`, `source_url`, `source_reference`, and `verified_on`;
- `aliases` — recognized brand tokens used for matching;
- `allowed_subdomains` — optional known official subdomains;
- brand-level `source_reference` and `source_url` — brand identity only;
- `catalog_version` — matching the top-level catalog version.

The loader validates entries at startup. Official domains must be registrable
domains according to the bundled PSL (not subdomains, public suffixes, or
wildcards). Every domain needs its own first-party provenance. Provenance URLs
must be absolute HTTPS URLs, hosted on one of the brand's official domains, not
reused for another domain, and supplied with a reference and a `verified_on`
date. Allowed subdomains must sit below an official domain. Duplicate ids,
domains, and aliases are rejected. Invalid catalog data raises a clear
`BrandCatalogError`. The official-brand finding includes the matching domain's
provenance in its evidence.

If the PSL registered domain is in a brand's `official_domains`, the scan gets
the informational `protected_brand_domain` finding with **0 points** and the
brand-impersonation detectors do not run. This prevents flagging a brand-owned
domain merely because it contains the brand name.

### 3. Typosquatting

`detect_typosquatting` compares the PSL registered-domain label (not the full
URL, path, or query) with catalog aliases of length at least 5. It detects:

| Method | Example |
| --- | --- |
| `character_insertion` | `paypael.com` → `paypal` |
| `character_deletion` | `paypa.com` → `paypal` |
| `character_substitution` | `paypar.com` → `paypal` |
| `transposition` | `paypla.com` → `paypal` |
| `repeated_characters` | `payypal.com` → `paypal` |
| `hyphen_insertion` | `pay-pal.com` → `paypal` |
| `number_substitution` | `paypa1.com` → `paypal`, `g00gle.com` → `google` |
| `ascii_lookalike` | `rnicrosoft.com` → `microsoft`, `paypaI.com` → `paypal` |

False-positive controls:

- Short aliases (fewer than 5 characters) are not fuzzy-matched.
- Single-edit fuzzy matching requires an alias of at least 6 characters.
- Common-word collisions (`ample`, `cloud`, `discard`, `goggle`, `googly`,
  `papal`) and simple plural forms (`<alias>s`) are skipped.
- Only one edit is accepted for insertion/deletion/substitution/transposition.
- An exact brand label on a domain not listed as official gets the separate
  `brand_on_unofficial_domain` finding, with medium confidence, because the
  catalog may not list every official regional domain.

Similarity is `1 − Levenshtein distance / max(label length, alias length)`,
bounded to 0–1. It is displayed as a percentage but is **not** a probability of
phishing.

### 4. Unicode homographs and IDN

`detect_homograph` decodes Punycode labels, folds NFKC and a curated map of
Cyrillic, Greek, and uncommon Latin look-alike characters into a Latin-like
skeleton, and compares skeleton tokens with brand aliases. It reports:

- `homograph_brand_impersonation` (+60, critical) when a Unicode label's
  skeleton matches a protected brand. Evidence includes the safe Unicode label,
  skeleton, scripts, Punycode labels, and confusable characters.
- `mixed_script_hostname` (+30, high) when a label mixes Latin with another
  script, or mixes unrelated non-CJK scripts, without a brand match.
- `internationalized_domain` (+0, informational) for Punycode or Unicode
  hostnames that show neither brand confusion nor mixed scripts. Legitimate
  internationalized domains such as `пример.рф` or `bücher.example` are normal
  and are not called malicious.

The original submitted hostname, the ASCII/Punycode hostname, and a safe Unicode
display form (NFC; control, format, and bidi characters escaped as `\uXXXX`) are
returned separately. HTML escaping is applied again in the frontend.

### 5. Combosquatting

`detect_combosquatting` checks the PSL registered-domain label for a brand alias
combined with a misleading lure term, with or without separators. Examples:
`paypal-login.com`, `paypal-security.com`, `paypal-verify.com`,
`paypal-account.com`, `paypal-support.com`, `paypalverify.com`,
`secure-paypal.com`.

Lure terms are a fixed list including `login`, `signin`, `verify`,
`verification`, `account`, `support`, `secure`, `security`, `update`, `billing`,
`payment`, `wallet`, `recover`, `unlock`, `confirm`, `authenticate`, `password`,
`alert`, `official`, `help`, `portal`, `customer`, `care`, and `service`.
Brand-owned domains are never flagged as combosquatting.

### 6. Deceptive subdomains

`detect_deceptive_subdomain` splits subdomain labels on `.`, `-`, and `_` and
looks for exact catalog brand aliases when the PSL registered domain belongs to
another organization. Example: `paypal.example-attacker.com` has registered
domain `example-attacker.com`, so it is flagged; `login.paypal.com` is not
because `paypal.com` is an official brand domain. Brand words in a path or query
string are never treated as domain impersonation.

### 7. One primary domain finding

The orchestrator runs all domain detectors and keeps at most **one**
positive-point domain finding per scan. It chooses by contribution, then
similarity, then fixed priority, then brand/domain for determinism. For example,
`раураl-login.com` triggers both a homograph candidate and a combosquatting
candidate; only the +60 homograph finding is scored. Informational findings
(official brand domain, benign IDN) add zero points and do not prevent the
primary finding.

## Risk scoring

Phase 1 URL rules are preserved:

| Feature / rule | Finding code | Points | Severity |
| --- | --- | --- | --- |
| HTTPS used | `https_enabled` | +0 (informational) | info |
| HTTP used | `unencrypted_scheme` | +10 | medium |
| Public IP address as host | `ip_address_hostname` | +20 | high |
| URL length > 75 / > 120 / > 200 | `url_length` | +5 / +10 / +20 | low / medium / high |
| 3 or more PSL subdomains | `excessive_subdomain_depth` | +10 | medium |
| Explicit non-default port | `unusual_port` | +10 | medium |
| Suspicious characters (1–2 / 3+) | `suspicious_url_characters` | +5 / +10 | low / medium |
| Double URL encoding (`%25xx`) | `double_url_encoding` | +15 | high |
| Encoded URL delimiters (`%2f`, `%40`, ...) | `encoded_url_delimiters` | +10 | medium |
| 4+ percent escapes | `heavy_url_encoding` | +5 | low |
| Lure keywords (1 / 2 / 3+) | `suspicious_url_keywords` | +5 / +10 / +15 | low / medium / high |

Phase 2A domain intelligence adds one positive-point family at most:

| Domain finding | Finding code | Points | Severity |
| --- | --- | --- | --- |
| Unicode homograph brand label | `homograph_brand_impersonation` | +60 | critical |
| Typosquatting label | `typosquatting_domain` | +35 | high |
| Brand name on an unofficial domain | `brand_on_unofficial_domain` | +35 | high |
| Combosquatting label | `combosquatting_domain` | +35 | high |
| Deceptive brand subdomain | `deceptive_subdomain` | +30 | high |
| Mixed-script hostname without a brand | `mixed_script_hostname` | +30 | high |
| Official brand domain | `protected_brand_domain` | +0 (informational) | info |
| Benign internationalized domain | `internationalized_domain` | +0 (informational) | info |

Only the highest applicable tier is used for each Phase 1 family. All points
are summed and capped at 100. The bands are unchanged:

| Score | Level | Label |
| --- | --- | --- |
| 0–29 | `low` | Low Risk |
| 30–59 | `medium` | Medium Risk |
| 60–79 | `high` | High Risk |
| 80–100 | `critical` | Critical Risk |

Interpretation notes:

- **HTTPS is not a verdict.** HTTPS adds no risk points and the response says it
  does not prove legitimacy.
- **Keywords are weak signals.** Generic words such as "login" and "verify"
  appear on legitimate sites.
- **Similarity is not probability.** A similarity value of 83% means the text
  is close to a brand alias; it says nothing about the chance that the site is
  phishing.
- **A suspicious domain is not confirmed phishing.** Scores are triage signals.
- **Indicator severity is not the overall risk band.** Finding severity describes
  one indicator. The risk band describes the summed scan score. For example,
  the homograph finding for `раураl.com` is `critical` and adds 60 points; the
  score of 60 is in the High risk band (60–79). The dashboard calls the
  per-finding label **Indicator severity**.
- **Stored scores stay stable.** Historical scans keep their stored findings and
  score even after new detectors are added.

## Brand catalog maintenance

File: `backend/app/detectors/data/brand_catalog.json`

To add or change a brand:

1. Confirm the brand owns each domain through a first-party page hosted on that
   domain, or another specific first-party page, and a registrar/RDAP ownership
   check when needed. Do not guess or invent official domains, URLs, or
   ownership claims. If ownership cannot be verified, remove the domain from
   the allowlist.
2. Add or edit an entry with `id`, `display_name`, `official_domains` (a list of
   provenance objects: registered domain only, ASCII/Punycode, `source_url`,
   `source_reference`, `verified_on`), `aliases` (lowercase, 3–63 characters,
   `a-z`, `0-9`, `-`), optional `allowed_subdomains` (full hostnames below an
   official domain), brand-level `source_reference`, `source_url` (HTTPS), and
   `catalog_version`. Each domain's `source_url` must be an absolute HTTPS URL
   hosted on one of that brand's official domains and must not be reused for
   another domain.
3. Increment `catalog_version` (for example `2026.12.3`) and update `updated`.
   Every entry's `catalog_version` must match the top-level value.
4. Keep aliases distinctive. Avoid generic words that are likely to create false
   positives; short aliases are excluded from fuzzy matching automatically.
5. Keep the catalog small and accurate. Prefer adding an official regional
   domain to an existing entry over adding a broad alias.
6. Run the backend tests. The loader rejects missing or malformed provenance,
   reused provenance URLs, duplicate ids, aliases, or domains, non-HTTPS
   sources, Unicode/Punycode-mismatched official domains, and allowed subdomains
   that are not below an official domain.

Do not remove a brand entry just to silence a false positive without reviewing
whether the domain is actually brand-owned. Record the reason in the commit
message.

## Frontend integration

The dark navy SOC dashboard design is preserved. Scan results add a **Domain
intelligence** section with a card per domain-related finding showing:

- protected brand detected;
- official domain;
- observed domain;
- similarity percentage (or `—` when not applicable);
- detection category;
- detection method;
- indicator severity (one finding, distinct from the overall risk band);
- evidence key/value list;
- explanation text and point contribution.

The result meta also shows the submitted hostname, safe Unicode hostname, and
PSL-based registered domain. All dynamic values, including evidence keys,
values, nested objects, and matching brand fields, pass through `escapeHtml`
before insertion. Domains and URLs are rendered as text, never as clickable
links. Missing or older Phase 1 fields render as dashes or an honest empty
state. The Threat Intelligence view still contains no fake feeds or statistics;
the brand and look-alike checks are marked as available offline in the URL
Scanner.

## Security and limitations

Phishing Hunter remains defensive and offline:

- It never visits or downloads the submitted URL, never resolves DNS, never
  runs website scripts, never submits forms, and never sends credentials.
- It contacts no external domain or feed. The PSL snapshot and brand catalog are
  bundled local files. `tldextract` is configured with no suffix-list URLs and
  no cache directory.
- Target validation blocks localhost, internal names, and non-public IP targets
  before analysis. DNS is not resolved, so DNS rebinding is not evaluated; this
  is safe only because nothing is fetched.
- Submitted URLs are stored in history, including query strings. Do not submit
  URLs that contain live tokens or passwords. Embedded URL credentials are
  rejected, but general secrets inside query parameters cannot be detected.
- There is no authentication, authorization, or multi-user separation. Anyone
  who can reach the API can create and read scans. Put it behind an
  authenticated proxy before exposing it beyond localhost.
- SQLite is single-node and single-writer. It is suitable for this local MVP,
  not for horizontally scaled production use.

False-positive and false-negative considerations:

- **Typosquatting is probabilistic text matching.** A one-edit label can be an
  unrelated legitimate word or brand. Common-word collision controls reduce this
  risk but cannot remove it. Short domains are deliberately skipped for fuzzy
  matching.
- **The catalog is not exhaustive.** A real official regional domain missing
  from the catalog can appear as an unofficial brand domain or a look-alike.
  Update the catalog with verified domains. Conversely, an unlisted brand is not
  protected by name matching.
- **Exact brand strings can be legitimate.** A company or product may share a
  word with a protected brand; `brand_on_unofficial_domain` uses medium
  confidence and is not a verdict.
- **IDN is not malicious by default.** Legitimate internationalized domains
  produce only an informational finding. Mixed-script and confusable labels are
  suspicious signals, not proof.
- **Combosquatting words are common on real sites.** A non-brand domain with
  "login" or "support" is not flagged unless it also contains a protected brand
  alias; brand-owned domains are exempt.
- **Private PSL suffixes change the boundary.** On hosted platforms the
  registered domain is the platform subdomain (for example `user.github.io`),
  so DNS parentage and PSL registration differ by design. The catalog does not
  list every hosting platform.
- **Unknown TLDs fall back to the last two labels.** A suffix missing from the
  bundled snapshot is handled approximately; update `tldextract` to refresh the
  snapshot.
- **No page content or reputation is inspected.** There is no DOM, screenshot,
  form, JavaScript, certificate, WHOIS, DNS, or reputation analysis. A low score
  and no findings do not prove a site is safe.

## Testing

Backend tests use pytest and a temporary SQLite database configured before app
import; they never touch the development database.

```bash
cd backend
../.venv/bin/python -m pytest
```

**Latest executed result: 274 passed.**

Coverage includes: health and degraded health; valid scan submission; invalid
URL, unsupported scheme, private IP, internal target, and obfuscated IPv4
literal rejection; request body limit; request timeout including slow body
reads; CORS; unified error shape; Phase 1 URL feature rules and risk boundaries;
PSL parsing for `co.uk`, `com.au`, `co.jp`, private suffixes (`blogspot.com`,
`github.io`), public-suffix-only hosts, IP hosts, and unknown-suffix fallback;
IDNA/Punycode decoding and safe Unicode escaping; catalog version and
per-domain provenance validation, missing/malformed provenance, reused or
cross-domain source URLs, duplicate domains, and invalid-entry rejection; typosquatting insertion, deletion,
substitution, transposition, repeated characters, hyphen insertion, number
substitution, and ASCII look-alikes; legitimate official brand domains; similar
unrelated domains and short-domain controls; Unicode homographs, raw Unicode
and Punycode submissions, mixed-script hostnames, legitimate IDN domains, and
Punycode evidence; combosquatting patterns and brand-owned exemptions; deceptive
subdomains with PSL boundaries and path/query false-positive controls; single
primary domain finding and no double counting; score integration and band
boundaries; old Phase 1 record readability and stored-score preservation; old
and new finding serialization; safe defaults; and offline execution with socket
and URL-open calls blocked.

Frontend tests use the Node test runner with jsdom and run the real
`frontend/index.html` and `frontend/js/app.js` controller against a fake API
client.

```bash
cd frontend
npm install
npm test
```

**Latest executed result: 38 passed.**

Coverage includes: dashboard rendering with zero and real data; URL submission;
empty-input validation; loading state; API error handling and recovery; result
rendering; domain intelligence cards with brand, domains, similarity, category,
method, indicator severity versus overall risk band, and evidence; honest
empty state for old payloads; HTML
escaping of hostile domain-intelligence values and nested evidence; every
sidebar navigation item; scanner card movement; history pagination; search and
clearing; inspect flow; health failure state; settings persistence; findings
aggregation; and API client requests, errors, and timeouts.

Docker Compose configuration is unchanged in Phase 2A except that the backend
image installs the pinned `tldextract` dependency. Compose and nginx
configuration were validated statically in Phase 1. Building and starting the
images requires Docker Desktop, which is not available in every development
environment.

## Known limitations

- No live website inspection, DNS checks, WHOIS, TLS, screenshot, or page
  content analysis.
- No threat intelligence feeds; the Threat Intelligence view is a clearly
  labeled roadmap with no fake data.
- Brand coverage is a small curated catalog, not a complete trademark database.
- The confusables map is a curated subset for brand-defence checks, not a full
  Unicode UTS #39 table. Mixed-script/confusable detection can miss rare
  characters and can flag unusual multilingual labels.
- Typosquatting only checks single-edit and specific variant patterns for
  aliases of sufficient length. It does not use phonetic or keyboard-distance
  scoring.
- `tldextract` uses its bundled snapshot; newly delegated suffixes are not known
  until the pinned package is updated.
- No authentication or per-user history.
- SQLite only.
- The dashboard has no build-time bundling or offline service worker.
- The backend Docker command disables Uvicorn access logs; use application logs
  for errors.

## Roadmap

**Phase 2A — Offline domain intelligence (complete on this branch)**

- Bundled Public Suffix List parsing with private suffix support.
- Curated brand-domain catalog with provenance and validation.
- Typosquatting, Unicode homograph/IDN, combosquatting, and deceptive-subdomain
  detectors with explainable findings.
- Backward-compatible API, storage, and dashboard integration.

**Later phases**

- Isolated website inspection worker with no access to internal networks,
  resource limits, and controlled egress.
- Asynchronous scan status and richer scan records.
- Optional reputation provider adapters with source attribution and caching.
- Authentication, API keys, rate limiting, and PostgreSQL support.
- Alerting, case management, exports, and team workflows.

## License

MIT. See [LICENSE](LICENSE).
