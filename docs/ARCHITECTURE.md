# Phishing Hunter — Architecture (Phase 1)

This document explains how Phase 1 is built, where its trust boundaries are,
and how later phases can extend it without weakening the current security
model.

## 1. Goals and non-goals

Phase 1 is a working defensive foundation:

- A FastAPI backend that validates URLs, runs an offline heuristic analyzer,
  stores results in SQLite, and serves history and statistics.
- A static dashboard that shows only database-backed values.
- Docker Compose deployment with a persistent database volume.
- Automated backend and frontend tests.

Phase 1 does **not** do any of the following:

- Visit, fetch, screenshot, or render a submitted URL.
- Resolve DNS for a submitted hostname.
- Detect brand impersonation or look-alike domains.
- Query threat feeds or reputation providers.
- Execute downloaded scripts or submit website forms.
- Confirm that a site is phishing or safe.

Those capabilities are planned for later phases and are described in section
9.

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
                         |                                |
  Request size limit --->|  CORS -> timeout (wraps body read) |
  Request timeout   ---> |  -> body limit -> route        |
  CORS allow-list   ---> |  -> validation -> analyzer     |
                         +---------------+----------------+
                                         |
                                         v
                         +--------------------------------+
                         |  SQLAlchemy ORM                |
                         |  SQLite file in Docker volume  |
                         +--------------------------------+
```

There is no outbound network call anywhere in the request path. The analyzer
is pure Python and works offline.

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
│   │   │   └── security.py            URL validation + ASGI middleware
│   │   ├── detectors/
│   │   │   └── url_analyzer.py        deterministic offline analyzer
│   │   ├── database/
│   │   │   ├── connection.py          engine, session factory, health check
│   │   │   └── models.py              Scan ORM model
│   │   ├── schemas/
│   │   │   └── scan.py                Pydantic request/response models
│   │   ├── services/
│   │   │   └── scan_service.py        analyze -> persist -> read -> aggregate
│   │   └── main.py                    app factory objects, middleware, error handlers
│   ├── tests/                         pytest suite
│   ├── requirements.txt
│   ├── pytest.ini
│   └── Dockerfile
├── frontend/
│   ├── index.html                     dashboard shell and view markup
│   ├── css/style.css                  dark navy SOC design system
│   ├── js/config.js                   runtime API base override
│   ├── js/api.js                      fetch wrapper, errors, timeouts
│   ├── js/app.js                      views, state, rendering, event wiring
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
- **Core security** (`app/core/security.py`) owns URL validation, target
  blocking, request body limits, and request timeouts.
- **Detector** (`app/detectors/url_analyzer.py`) owns feature extraction,
  scoring, risk bands, domain approximation, and explanation text.
- **Service** (`app/services/scan_service.py`) coordinates the analyzer and
  database, builds responses, and aggregates stats.
- **Database** (`app/database/`) owns engine/session lifecycle and the ORM
  model.

### 4.2 Request flow for `POST /api/scan`

```text
HTTP request
  -> CORS middleware
  -> RequestTimeoutMiddleware (default 10 s, returns 504)
  -> RequestBodyLimitMiddleware (default 16 KiB, returns 413)
  -> FastAPI JSON parsing
  -> Pydantic ScanRequest validation (type, length, non-blank)
  -> URLValidationError mapping (400 with code + message)
  -> scan_service.create_scan
       -> analyze_url
            -> validate_and_normalize_url
            -> _extract_features
            -> finding rules -> sum -> cap at 100 -> classify
            -> build_explanation
       -> INSERT Scan row (findings serialized as JSON text)
       -> SELECT saved row
  -> ScanResponse (201)
```

If the database write fails, the service rolls back and a SQLAlchemy exception
handler returns a generic `503 database_unavailable`. Database details are
logged server-side and are not sent to the client.

### 4.3 URL validation and SSRF posture

Phase 1 never connects to the submitted URL, so validation is not the only
control protecting internal networks. It is still strict, because stored URLs
will later feed an inspection worker and because bad input should fail early.

`validate_and_normalize_url` performs these steps:

1. Validate type, strip outer whitespace, enforce 2,048-character limit.
2. Reject control characters, inner whitespace, and backslashes. Backslashes
   are rejected instead of normalized to avoid parser-differential tricks such
   as `http://example.com\@evil.example`.
3. Parse with `urllib.parse.urlsplit`. Reject malformed ports and malformed
   IPv6 brackets.
4. Allow only `http` and `https` schemes (case-insensitive).
5. Reject missing hosts and any embedded username or password (userinfo), so
   credentials are never stored.
6. Reject non-numeric ports outside 1–65,535.
7. Convert internationalized hostnames with IDNA and lowercase them.
8. Detect IP literals, including legacy IPv4 forms that browsers accept:
   decimal (`2130706433`), hexadecimal (`0x7f000001`), octal (`0177.0.0.1`),
   shortened (`127.1`), IPv6 (`[::1]`), and IPv4-mapped IPv6
   (`[::ffff:127.0.0.1]`). Any address that `ipaddress.is_global` reports as
   non-public is rejected.
9. Reject local/internal hostnames (`localhost`, `*.localhost`, `*.local`,
   `*.internal`, `*.localdomain`, `*.home.arpa`, `metadata.google.internal`).
10. Validate remaining domain labels and require a plausible top-level label.
11. Normalize: lowercase scheme and host, drop the fragment, drop the default
    port, add `/` when the path is empty, and keep the query.

Normalization only changes syntactic elements. The analyzer never decodes
percent escapes, so encoded separators remain visible as data.

### 4.4 Analyzer scoring model

The analyzer returns one finding per indicator family. A family can have
multiple tiers, but only the highest applicable tier is added. This prevents
double counting.

| Indicator family | Finding code | Tier and points | Severity |
| --- | --- | --- | --- |
| Transport scheme | `https_enabled` | HTTPS, +0 (informational) | info |
| Transport scheme | `unencrypted_scheme` | HTTP, +10 | medium |
| IP-address host | `ip_address_hostname` | Public IP literal, +20 | high |
| URL length (normalized) | `url_length` | >75: +5, >120: +10, >200: +20 | low / medium / high |
| Subdomain depth | `excessive_subdomain_depth` | 3 or more subdomains, +10 | medium |
| Unusual port | `unusual_port` | Explicit non-default port, +10 | medium |
| Suspicious characters | `suspicious_url_characters` | 1–2 occurrences +5; 3+ +10 | low / medium |
| Encoding | `double_url_encoding` | Nested `%25xx`, +15 | high |
| Encoding | `encoded_url_delimiters` | `%2f`, `%5c`, `%40`, `%3a`, `%3f`, `%23`, `%26`, `%3d`, `%2e`, +10 | medium |
| Encoding | `heavy_url_encoding` | 4+ percent escapes, +5 | low |
| Keywords | `suspicious_url_keywords` | 1 keyword +5; 2 +10; 3+ +15 | low / medium / high |

Notes:

- Only one encoding tier is reported: double encoding beats delimiters, and
  delimiters beat heavy encoding.
- Suspicious characters are checked in path and query only: `@ < > " { } | ^ \``
  and repeated slashes in the path. Because userinfo is rejected, an `@` in
  the path/query cannot be mistaken for a host separator.
- Keywords are matched case-insensitively as substrings in `hostname + path +
  query`. The list contains generic lure words only (`login`, `verify`,
  `account`, `secure`, `update`, `password`, `wallet`, `billing`, and similar).
  It contains no brand names and makes no impersonation claim.
- `risk_score = min(100, sum(contribution))`. Under the current weights the sum
  of all reachable families is at most 100; the cap is still enforced.
- Registered domains use the last two labels plus a small bundled list of
  common multi-label public suffixes (for example `co.uk`, `com.au`, `co.jp`).
  This is an approximation, not a Public Suffix List lookup. Private suffixes
  such as `blogspot.com` and unlisted public suffixes can be misclassified.
- Subdomain count is `labels(hostname) - labels(registered_domain)` for domain
  hosts, and zero for IP hosts.

Risk bands are inclusive and defined once in `url_analyzer.py`:

| Score | Level | Label |
| --- | --- | --- |
| 0–29 | `low` | Low Risk |
| 30–59 | `medium` | Medium Risk |
| 60–79 | `high` | High Risk |
| 80–100 | `critical` | Critical Risk |

`classify_risk` rejects booleans, non-integers, and values outside 0–100.

### 4.5 Database model

`scans` table:

| Column | Type | Notes |
| --- | --- | --- |
| `id` | INTEGER | Primary key, autoincrement |
| `submitted_url` | VARCHAR(2048) | Trimmed input, as submitted (case and fragment preserved) |
| `normalized_url` | VARCHAR(2048) | Lowercase scheme/host, no fragment, no default port |
| `hostname` | VARCHAR(253) | Normalized host; indexed |
| `risk_score` | INTEGER | 0–100; indexed |
| `risk_level` | VARCHAR(16) | `low`, `medium`, `high`, or `critical`; indexed |
| `scan_status` | VARCHAR(32) | `completed` in Phase 1 |
| `findings_json` | TEXT | JSON array of finding objects |
| `created_at` | DATETIME | UTC timestamp; indexed |

`findings_json` stores only the finding list. On detail retrieval the service
recomputes the display-only feature object from `normalized_url` with the same
offline analyzer and rebuilds the explanation from the stored findings and
score. Stored score, level, and findings remain authoritative.

SQLite runs with `check_same_thread=False`, a 5-second busy timeout, and
foreign keys enabled. FastAPI dependencies open and always close a session per
request. In Docker, `/app/data` is a named volume, so the database survives
container recreation and restarts. `docker compose down -v` removes it.

### 4.6 Pagination, search, and statistics

- `GET /api/scans` orders by `created_at DESC, id DESC`, accepts `page >= 1`
  and `1 <= page_size <= 100`, and returns `total` and `total_pages`.
- Optional `q` filters submitted URL, normalized URL, and hostname with a
  case-insensitive `LIKE`. `%`, `_`, and `\` in user input are escaped, so they
  match literally.
- `GET /api/stats` uses one conditional-aggregation query plus one query for
  `last_scan_at`. No demo values are added: an empty database returns zeros and
  `last_scan_at: null`.
- `safe_urls` equals low-risk scans, `suspicious_urls` equals medium-risk scans,
  and `high_risk_urls` equals high plus critical scans. These definitions are
  shown in the dashboard notes.

### 4.7 Error model

Errors use one JSON shape:

```json
{"detail": {"code": "machine_readable_code", "message": "Readable message."}}
```

Validation errors add an `errors` array with `field`, `message`, and `type`.
Submitted values are never echoed back in validation errors.

| Status | When |
| --- | --- |
| 201 | Scan created |
| 400 | Invalid URL, unsupported scheme, blocked target, or embedded credentials |
| 404 | Unknown scan ID or route |
| 405 | Method not allowed |
| 413 | Request body over `MAX_REQUEST_BYTES` |
| 422 | Schema validation failure (missing/oversized field, bad pagination, bad JSON) |
| 503 | Database connectivity failure or database error |
| 504 | Request exceeded `REQUEST_TIMEOUT_SECONDS` |

### 4.8 Configuration

`app/core/config.py` reads environment variables once and validates ranges.
No secrets are hardcoded and no endpoint exposes environment values.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///<repo>/data/phishing_hunter.db` | SQLAlchemy URL; Compose sets `sqlite:////app/data/phishing_hunter.db` |
| `CORS_ORIGINS` | `http://localhost:8081,http://127.0.0.1:8081` | Comma-separated allowed browser origins; `*` is accepted for local experiments only |
| `MAX_REQUEST_BYTES` | `16384` | Maximum request body size (512–1,048,576) |
| `REQUEST_TIMEOUT_SECONDS` | `10` | Request timeout (1–120) |
| `LOG_LEVEL` | `INFO` | Application log level |
| `BACKEND_PORT` | `8000` | Compose host port only |
| `FRONTEND_PORT` | `8081` | Compose host port only |

Uvicorn access logging is disabled in the Docker command so search terms and
paths are not written to logs.

## 5. Frontend design

### 5.1 Structure

The frontend is static HTML, CSS, and ES modules. There is no build step and no
runtime framework. Chart.js is not used: the risk distribution is a set of
accessible labeled bars built from DOM elements, which keeps the dashboard
fully offline.

- `index.html` contains the sidebar, top bar, all six views, and a `<template>`
  for the scanner card.
- `js/api.js` wraps `fetch` with JSON handling, a 12-second timeout via
  `AbortController`, and `ApiError` objects carrying `status`, `code`, and a
  readable message.
- `js/app.js` exports pure render helpers and `initApp`. `initApp` accepts
  `document`, `window`, an API client, and storage, which lets tests run the
  real controller in jsdom.
- `js/config.js` holds an optional `apiBaseUrl` override. When it is empty,
  `localhost`/`127.0.0.1` pages call `http://<host>:8000/api`; other hosts use
  `/api` through the nginx proxy.
- `nginx.conf` serves static files, sets security headers including a Content
  Security Policy, exposes `/healthz`, and proxies `/api/` to `backend:8000`.

The scanner card is a single DOM node. Navigation moves it between an Overview
host and a URL Scanner host, so scan state and event listeners stay consistent
across both entry points.

### 5.2 Views and honest data

| View | Content |
| --- | --- |
| Overview | Four database-backed stat cards, scanner, risk distribution, recent scans, recent risk findings |
| URL Scanner | The same scanner card plus an explanation of checks and limits |
| Threat Intelligence | Explicit "not active in Phase 1" state and a Phase 2/3 roadmap; no fake feeds or results |
| Scan History | Paginated history, optional search filter, inspect action |
| Findings | Aggregation of positive-point findings across the latest 100 matching scans |
| Settings | Local-only display preferences, API base, backend status and version |

Empty states say that no records exist. The only values shown are API
responses or a dash when the API is unavailable. The Threat Intelligence view
contains no numbers that could be mistaken for detections.

Search in the top bar filters scan history and the findings aggregation. The
search text is visible in a filter chip on the history view and can be cleared.

All dynamic strings are escaped before insertion with `innerHTML`. Scanned
URLs are displayed as text, not anchors, so a user cannot accidentally click
through to a suspect site. Missing optional fields render as dashes instead of
throwing.

### 5.3 Accessibility and responsiveness

- Skip link, landmarks (`aside`, `nav`, `header`, `main`), section labels, and
  `aria-current` on the active navigation item.
- Form error and loading regions use `role="alert"` and `role="status"` with
  live regions. Inputs expose `aria-invalid`.
- Icon-only buttons have accessible names; table action columns have hidden
  headers.
- A mobile menu button, overlay, and Escape-to-close control the sidebar below
  1100 px. Tables scroll horizontally; grids collapse at 1240, 1100, 860, and
  620 px breakpoints.
- The "Reduce motion" setting adds `.reduce-motion`, and
  `prefers-reduced-motion` is respected independently.

## 6. Deployment

`docker-compose.yml` defines two services on a private Compose network:

- `backend`: Python 3.12 slim, non-root `app` user, Uvicorn on container port 8000,
  published to host loopback only (`127.0.0.1:8000`) by default,
  container healthcheck against `/api/health`, named volume
  `phishing_hunter_data` at `/app/data`.
- `frontend`: nginx Alpine on container port 8080, published as host port 8081
  to avoid conflicts with common local services. It waits for a healthy
  backend.

Both images use multi-architecture base images that support Apple Silicon and
AMD64. The backend reads all settings from environment variables.

## 7. Security controls and residual risks

Implemented in Phase 1:

- Scheme allow-list, malformed URL rejection, userinfo rejection.
- Blocking of localhost, internal hostnames, and public/non-public IP
  classification for IPv4, IPv6, and legacy IPv4 literals.
- No URL fetching, DNS resolution, page rendering, form submission, or script
  execution.
- Request size limit and request timeout at middleware level. The timeout wraps
  body buffering as well as endpoint processing; the frontend also has a fetch timeout.
- Environment-based CORS allow-list with credentials disabled.
- Generic database errors; no secrets or stack traces in responses.
- HTML escaping of all dynamic data and a restrictive Content Security Policy
  on the nginx-served frontend.
- Non-root backend container, dropped privilege escalation via Compose
  `no-new-privileges`.

Residual risks and limits:

- Validation does not resolve DNS. A public-looking domain can later resolve
  to a private address (DNS rebinding), or use a public suffix not in the
  bundled approximation. This is acceptable only because nothing fetches URLs
  in Phase 1. Phase 2 inspection must resolve and pin addresses in an isolated
  network regardless of Phase 1 validation.
- Submitted URLs (including query strings) are stored because the product is a
  scan history. Do not submit URLs that contain live credentials or tokens.
  Embedded userinfo is rejected, but secrets in query parameters are not
  detectable in general.
- The risk score is heuristic. It can produce false positives and false
  negatives. A low score is not a safety guarantee.
- SQLite is single-writer. This is sufficient for local single-node use, not
  for concurrent multi-instance production deployment.
- There is no authentication or per-user separation; anyone who can reach the
  API can read and create scans. Deploy behind an authenticated proxy before
  exposing it beyond localhost.
- Phase 1 does not implement advanced look-alike or brand detection.

## 8. Testing strategy

- **Backend (pytest)**: health (ok and degraded), analyzer rules and boundary
  values, registration approximations, validation and target blocking
  (including obfuscated IP literals), scan creation and persistence, API error
  codes, request body limit, pagination/search, scan detail and 404, stats,
  CORS, and error shape. Tests use a temporary SQLite database set through
  `DATABASE_URL` before app import.
- **Frontend (Node test runner + jsdom)**: API client URL building, errors,
  timeouts; dashboard rendering with zero and non-zero data; empty input
  validation; loading state during a pending scan; success result rendering;
  API error display and recovery; navigation for every sidebar item; search,
  pagination, inspect, health failure, settings persistence; render escaping
  against HTML injection; findings aggregation.

## 9. Phase 2 readiness

The current boundaries map cleanly to later work:

1. **Detector interface**: `url_analyzer.analyze_url` is pure and has no
   database or network dependency. Phase 2 can add detectors that return the
   same `ScanFinding` shape and merge them in the service, keeping one scoring
   policy and one explanation builder.
2. **Isolated inspection worker (new service)**: a queue (for example Redis or
   a database-backed job table) plus worker containers with:
   - no access to the backend network, database, or host services;
   - egress restricted to the public internet through a proxy, with DNS
     resolution and private/link-local/metadata IP blocking enforced at connect
     time, not only at URL validation;
   - a disposable headless browser sandbox per job with CPU, memory, and time
     limits, and no persistent profile;
   - strict download limits, no credential entry, no form submission, and no
     execution of untrusted content on the host.
3. **Asynchronous scan status**: `scan_status` and `findings_json` already
   allow a scan to move from `queued` to `running` to `completed` or `failed`
   without changing the table shape immediately. A real job model would add
   fields such as `inspection_started_at` and an error code.
4. **Brand and look-alike detection**: a brand catalog (domains, protected
   names, allowed subdomains) and detectors for homoglyphs, typosquatting,
   combosquatting, deceptive subdomain use, and IDNA tricks. These should be
   separate finding codes with their own contributions and confidence.
5. **Threat intelligence**: replace the Phase 2 preview page with provider
   adapters, caching, rate limiting, and source attribution. Provider results
   should be labeled with source and age, and should never be presented as a
   Phase 1 offline score.
6. **Authentication and multi-user storage**: add a user/session layer before
   exposing the API beyond a trusted network. PostgreSQL can replace SQLite via
   `DATABASE_URL` once concurrent writers are needed.

The frontend already isolates API access in `api.js`, renders results through
one function, and reserves a Threat Intelligence view, so Phase 2 can add
fields and views without changing the Phase 1 contract.
