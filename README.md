# Phishing Hunter

**Phase 1 — Project foundation and working MVP infrastructure**

Phishing Hunter is a defensive cybersecurity web application for preliminary
analysis of phishing-style URLs. Phase 1 delivers a functional dark navy SOC
dashboard, a FastAPI backend, an explainable offline URL analyzer, SQLite
persistence, scan history, real database-backed statistics, Docker Compose
deployment, and automated tests.

> **Scope note:** Phase 1 is a preliminary heuristic foundation. It does **not**
> visit URLs, check reputation feeds, detect brand impersonation, or implement
> advanced look-alike domain detection. Those capabilities belong to later
> phases. A low score is not a safety guarantee, and a high score is not a
> confirmed phishing verdict.

## Features

- **SOC-style dashboard** with a compact sidebar, system status, search,
  profile placeholder, and responsive layout.
- **URL Scanner** with input validation, loading state, error handling, and an
  explainable result panel.
- **Preliminary offline analyzer** extracting hostname, approximate registered
  domain, URL length, subdomain count, HTTPS usage, IP-address hosts,
  suspicious characters, URL encoding, lure keywords, unusual ports, and
  excessive subdomain depth.
- **Risk score 0–100** with four bands: Low Risk (0–29), Medium Risk (30–59),
  High Risk (60–79), and Critical Risk (80–100).
- **Individual findings** with name, description, severity, and point
  contribution. Each indicator family is counted once.
- **SQLite persistence** for every completed scan, with pagination and optional
  search on history.
- **Real statistics** for total, safe, suspicious, and high-risk scans, plus a
  risk distribution chart. No demo or fake live figures are used.
- **Findings view** that aggregates positive-point findings across recent
  scans; an empty database shows zeros and empty states.
- **Threat Intelligence view** that clearly marks Phase 2 features as
  inactive. It contains no simulated feeds or results.
- **Functional navigation** for Overview, URL Scanner, Threat Intelligence,
  Scan History, Findings, and Settings. Settings stores local-only display
  preferences and shows API status.
- **Defensive controls**: scheme allow-list, malformed URL rejection, blocking
  of localhost/private/internal targets (including obfuscated IPv4 literals),
  request size limits, request timeouts, environment-based CORS, HTML escaping,
  and a Content Security Policy on the nginx-served frontend.
- **Docker Compose** with a persistent named volume and health checks.

## Technology stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.12+, FastAPI 0.115, Uvicorn 0.34, SQLAlchemy 2.0, Pydantic 2 |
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
   |  route -> Pydantic schema -> URL validation
   |  offline analyzer -> service -> SQLAlchemy
   v
SQLite file in named Docker volume (phishing_hunter_data)
```

The analyzer never makes an outbound network call. The backend is stateless
apart from SQLite, and the frontend has no build step.

Key modules:

- `backend/app/core/security.py` — URL validation, target blocking, request
  size limit, request timeout.
- `backend/app/detectors/url_analyzer.py` — feature extraction, scoring rules,
  risk classification, explanation builder.
- `backend/app/services/scan_service.py` — analyze, persist, retrieve, search,
  aggregate.
- `backend/app/api/routes/` — health, scans, and stats endpoints.
- `frontend/js/api.js` — API client with JSON handling, timeouts, and readable
  errors.
- `frontend/js/app.js` — view navigation, scanner state, tables, rendering, and
  escaping.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the detailed design,
scoring rules, trust boundaries, and Phase 2 extension points.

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
│   │   ├── test_health.py
│   │   ├── test_middleware.py
│   │   ├── test_scans_api.py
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

Common error statuses: `400` invalid/unsupported/blocked URL, `404` unknown
scan or route, `405` method not allowed, `413` request body too large, `422`
schema validation failure (including bad pagination or malformed JSON), `503`
database unavailable, `504` request timeout.

### `GET /api/health`

```bash
curl http://localhost:8000/api/health
```

```json
{
  "status": "ok",
  "service": "Phishing Hunter API",
  "version": "0.1.0",
  "database": "connected",
  "timestamp": "2026-12-17T14:32:10.501711Z"
}
```

If the database check fails, the response is `503` with `"status": "degraded"`
and `"database": "disconnected"`.

### `POST /api/scan`

Request:

```json
{ "url": "http://8.8.8.8/login" }
```

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"http://8.8.8.8/login"}'
```

Response (`201 Created`, abbreviated findings/features for readability):

```json
{
  "scan_id": 1,
  "submitted_url": "http://8.8.8.8/login",
  "normalized_url": "http://8.8.8.8/login",
  "hostname": "8.8.8.8",
  "registered_domain": "8.8.8.8",
  "risk_score": 35,
  "risk_level": "medium",
  "risk_label": "Medium Risk",
  "scan_status": "completed",
  "findings": [
    {
      "code": "ip_address_hostname",
      "name": "IP address used as hostname",
      "description": "The host is the public IP address 8.8.8.8 instead of a domain name. ...",
      "severity": "high",
      "contribution": 20
    },
    {
      "code": "unencrypted_scheme",
      "name": "Unencrypted HTTP scheme",
      "description": "The URL uses HTTP, so data sent to the site is not encrypted in transit. ...",
      "severity": "medium",
      "contribution": 10
    },
    {
      "code": "suspicious_url_keywords",
      "name": "Suspicious URL keywords",
      "description": "The URL contains 1 common lure term(s): 'login'. ...",
      "severity": "low",
      "contribution": 5
    }
  ],
  "explanation": "Preliminary risk score 35/100 (Medium Risk). Points came from these URL indicators: IP address used as hostname (+20), Unencrypted HTTP scheme (+10), Suspicious URL keywords (+5). Each indicator family is counted once. ... This is not a confirmed phishing verdict.",
  "features": {
    "hostname": "8.8.8.8",
    "registered_domain": "8.8.8.8",
    "url_length": 20,
    "subdomain_count": 0,
    "uses_https": false,
    "is_ip_address": true,
    "suspicious_characters": [],
    "percent_encoding_count": 0,
    "has_double_encoding": false,
    "suspicious_keywords": ["login"],
    "port": null,
    "unusual_port": false,
    "excessive_subdomain_depth": false
  },
  "disclaimer": "Phase 1 preliminary heuristic score. It is not a confirmed phishing verdict. The URL was analyzed offline and was not visited. HTTPS alone does not mean a website is legitimate.",
  "created_at": "2026-12-17T14:32:10.593260Z"
}
```

URL rules:

- Only `http` and `https` are accepted (case-insensitive).
- Outer whitespace is trimmed; blanks, inner whitespace, control characters,
  and backslashes are rejected.
- URLs with embedded usernames or passwords are rejected.
- Localhost, internal hostnames, and non-public IP addresses are rejected,
  including decimal, hexadecimal, octal, shortened, IPv6, and IPv4-mapped
  forms.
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

Results are ordered newest first (`created_at DESC, id DESC`).

```bash
curl "http://localhost:8000/api/scans?page=1&page_size=10&q=example"
```

```json
{
  "items": [
    {
      "scan_id": 1,
      "submitted_url": "http://8.8.8.8/login",
      "normalized_url": "http://8.8.8.8/login",
      "hostname": "8.8.8.8",
      "risk_score": 35,
      "risk_level": "medium",
      "risk_label": "Medium Risk",
      "scan_status": "completed",
      "finding_count": 3,
      "risk_finding_count": 3,
      "findings": [],
      "created_at": "2026-12-17T14:32:10.593260Z"
    }
  ],
  "total": 1,
  "page": 1,
  "page_size": 10,
  "total_pages": 1,
  "query": "example"
}
```

`findings` in each item contains the same finding objects returned by
`POST /api/scan`.

### `GET /api/scans/{scan_id}`

Returns the same full shape as `POST /api/scan`. Display-only `features` are
recomputed offline from the stored normalized URL; stored score, level, and
findings remain authoritative.

```bash
curl http://localhost:8000/api/scans/1
```

Missing IDs return `404` with code `scan_not_found`.

### `GET /api/stats`

```bash
curl http://localhost:8000/api/stats
```

```json
{
  "total_scans": 4,
  "safe_urls": 1,
  "suspicious_urls": 1,
  "high_risk_urls": 2,
  "risk_distribution": { "low": 1, "medium": 1, "high": 1, "critical": 1 },
  "average_risk_score": 50.0,
  "last_scan_at": "2026-12-17T14:32:10.593260Z"
}
```

Definitions: `safe_urls` = low risk, `suspicious_urls` = medium risk,
`high_risk_urls` = high + critical. With no records, counts are zero,
`average_risk_score` is `0.0`, and `last_scan_at` is `null`.

## Analysis engine

The Phase 1 analyzer is deterministic and offline. It inspects URL text only.

| Feature / rule | Finding code | Points | Severity |
| --- | --- | --- | --- |
| HTTPS used | `https_enabled` | +0 (informational) | info |
| HTTP used | `unencrypted_scheme` | +10 | medium |
| Public IP address as host | `ip_address_hostname` | +20 | high |
| URL length > 75 / > 120 / > 200 | `url_length` | +5 / +10 / +20 | low / medium / high |
| 3 or more subdomains | `excessive_subdomain_depth` | +10 | medium |
| Explicit non-default port | `unusual_port` | +10 | medium |
| Suspicious characters (1–2 / 3+) | `suspicious_url_characters` | +5 / +10 | low / medium |
| Double URL encoding (`%25xx`) | `double_url_encoding` | +15 | high |
| Encoded URL delimiters (`%2f`, `%40`, ...) | `encoded_url_delimiters` | +10 | medium |
| 4+ percent escapes | `heavy_url_encoding` | +5 | low |
| Lure keywords (1 / 2 / 3+) | `suspicious_url_keywords` | +5 / +10 / +15 | low / medium / high |

Only the highest applicable tier is used for each family. For example, a
140-character URL adds +10 once, not +10 and +5. All points are summed and
capped at 100.

| Score | Level | Label |
| --- | --- | --- |
| 0–29 | `low` | Low Risk |
| 30–59 | `medium` | Medium Risk |
| 60–79 | `high` | High Risk |
| 80–100 | `critical` | Critical Risk |

Important interpretation notes:

- **HTTPS is not a verdict.** The analyzer adds no risk points for HTTPS and
  explicitly states that a site can use HTTPS and still be malicious.
- **Keywords are weak signals.** Generic words such as "login" and "verify"
  appear on legitimate sites.
- **Registered domain is approximate.** The analyzer uses the last two labels
  plus a bundled list of common multi-label public suffixes such as `co.uk`
  and `com.au`. It does not use the full Public Suffix List. Private suffixes
  such as `blogspot.com` and unlisted public suffixes can be misclassified.
- **Brand names are not checked.** Phase 1 does not detect brand
  impersonation or advanced look-alike domains. The keyword list has no brand
  names.
- **No page content is inspected.** There is no DOM, screenshot, form,
  JavaScript, certificate, WHOIS, DNS, or reputation analysis.

## Security limitations

Phase 1 is defensive and offline by design:

- It never visits or downloads the submitted URL, never runs website scripts,
  never submits forms, and never sends credentials.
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
- The heuristic can produce false positives and false negatives. It is a
  triage aid, not proof.
- Phase 2 inspection requires a real sandbox: an isolated worker network, no
  access to internal services or metadata endpoints, time and memory limits,
  and address checks at connection time.

## Testing

Backend tests use pytest and a temporary SQLite database configured before app
import; they never touch the development database.

```bash
cd backend
../.venv/bin/python -m pytest
```

Latest locally reported result before the hardening update: **115 passed**. The added slow-body timeout regression test must pass in CI before this branch is considered validated.

Coverage includes: health and degraded health, valid scan submission, invalid
URL rejection, unsupported scheme rejection, private IP and internal target
rejection (including obfuscated IPv4 literals), risk scoring boundaries,
length/encoding/keyword tiering, registered-domain approximation, persistence,
scan history pagination and search, scan detail and missing IDs, statistics,
CORS, request body limit, request timeout, and the unified error shape.

Frontend tests use the Node test runner with jsdom and run the real
`frontend/index.html` and `frontend/js/app.js` controller against a fake API
client.

```bash
cd frontend
npm install
npm test
```

Latest locally reported result before the hardening update: **30 passed**.

Coverage includes: dashboard rendering with zero and real data, URL submission,
empty-input validation, loading state during a pending request, API error
handling and recovery, result rendering, HTML-escaping against injection,
every sidebar navigation item, scanner card movement, history pagination,
search and clearing, inspect flow, health failure state, settings persistence,
findings aggregation, and API client requests, errors, and timeouts.

The Docker Compose file has been parsed and validated against the official
Compose Specification JSON schema. The backend port is bound to host loopback
by default; the frontend remains reachable at `http://localhost:8081`. Both services define health checks, and
SQLite is backed by a named volume. Building and starting the images requires
Docker Desktop, which is not available in every development environment.

## Known limitations

- No advanced look-alike domain detection (homoglyphs, typosquatting,
  combosquatting) in Phase 1.
- No brand impersonation detection.
- No live website inspection, DNS checks, WHOIS, TLS, screenshot, or page
  content analysis.
- No threat intelligence feeds; the Threat Intelligence view is a clearly
  labeled roadmap.
- Registered-domain approximation is not a Public Suffix List implementation.
- No authentication or per-user history.
- SQLite only.
- The dashboard has no build-time bundling or offline service worker.
- The backend Docker command disables Uvicorn access logs; use application
  logs for errors.

## Roadmap

**Phase 2 — Brand and look-alike intelligence**

- Brand catalog and protected-domain matching.
- Look-alike domain detection: homoglyphs, punycode/IDNA abuse, typosquatting,
  combosquatting, deceptive subdomains.
- Isolated website inspection worker with no access to internal networks,
  resource limits, and controlled egress.
- Asynchronous scan status and richer scan records.
- Optional reputation provider adapters with source attribution and caching.
- Authentication, API keys, rate limiting, and PostgreSQL support.

**Phase 3 — Operations and collaboration**

- Alerting, case management, exports, and team workflows.
- Feed ingestion and scheduled re-scoring.
- Metrics, audit logs, and deployment hardening for multi-instance hosting.

## License

MIT. See [LICENSE](LICENSE).
