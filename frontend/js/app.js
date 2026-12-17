/**
 * Phishing Hunter dashboard controller.
 *
 * The DOM code is written as a testable controller: `initApp` accepts a
 * document, window, API client, and storage, so the same code runs in a browser
 * and under the Node test runner with jsdom.
 */

import { api as defaultApi, resolveApiBase } from "./api.js";

export const VIEW_META = Object.freeze({
  overview: { title: "Overview", eyebrow: "Security workspace" },
  scanner: { title: "URL Scanner", eyebrow: "Offline heuristic analysis" },
  "threat-intel": { title: "Threat Intelligence", eyebrow: "Phase 2 preview" },
  history: { title: "Scan History", eyebrow: "Recorded analyses" },
  findings: { title: "Findings", eyebrow: "Indicator breakdown" },
  settings: { title: "Settings", eyebrow: "Workspace preferences" },
});

export const VALID_VIEWS = Object.freeze(Object.keys(VIEW_META));

export const RISK_LABELS = Object.freeze({
  low: "Low Risk",
  medium: "Medium Risk",
  high: "High Risk",
  critical: "Critical Risk",
});

const RISK_KEYS = Object.freeze(["low", "medium", "high", "critical"]);
const SEVERITY_KEYS = Object.freeze(["info", "low", "medium", "high", "critical"]);
const SEVERITY_RANK = Object.freeze({ info: 0, low: 1, medium: 2, high: 3, critical: 4 });
const DOMAIN_CATEGORIES = new Set([
  "typosquatting",
  "homograph",
  "combosquatting",
  "deceptive_subdomain",
  "brand",
  "idn",
]);

const PAGE_SIZE_OPTIONS = Object.freeze([10, 25, 50]);
const STORAGE_KEYS = Object.freeze({
  pageSize: "phishing-hunter.history-page-size",
  reduceMotion: "phishing-hunter.reduce-motion",
});

const HISTORY_MAX_PAGE_SIZE = 100;
const RECENT_SCAN_LIMIT = 5;
const RECENT_FINDING_LIMIT = 6;

/* -------------------------------------------------------------------------- */
/* Pure helpers (exported for tests)                                          */
/* -------------------------------------------------------------------------- */

/**
 * Escape a value for safe insertion into HTML text or a quoted attribute.
 * All API-provided strings pass through this before entering innerHTML.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => {
    switch (character) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      case "'":
        return "&#39;";
      default:
        return character;
    }
  });
}

export function formatNumber(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return "0";
  return number.toLocaleString("en-US");
}

export function formatDateTime(value) {
  if (!value) return "Unknown time";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unknown time";
  try {
    return new Intl.DateTimeFormat("en-US", {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function getErrorMessage(error, fallback = "Something went wrong. Please try again.") {
  if (error && typeof error.message === "string" && error.message.trim() !== "") {
    return error.message;
  }
  return fallback;
}

function normalizeRiskLevel(level) {
  return RISK_KEYS.includes(level) ? level : "low";
}

function normalizeSeverity(severity) {
  return SEVERITY_KEYS.includes(severity) ? severity : "info";
}

export function riskBadge(level, label = "") {
  const safeLevel = normalizeRiskLevel(level);
  const text = typeof label === "string" && label.trim() !== "" ? label : RISK_LABELS[safeLevel];
  return `<span class="risk-badge risk-${safeLevel}">${escapeHtml(text)}</span>`;
}

export function severityBadge(severity) {
  const safeSeverity = normalizeSeverity(severity);
  return `<span class="sev-tag sev-${safeSeverity}">${escapeHtml(safeSeverity)}</span>`;
}

/**
 * Format a 0..1 similarity value as a percentage. It is a text-similarity
 * value, not a probability of phishing. Missing values render as a dash.
 * @param {unknown} value
 * @returns {string}
 */
export function formatSimilarity(value) {
  if (value === null || value === undefined || value === "") return "—";
  const number = Number(value);
  if (!Number.isFinite(number)) return "—";
  return `${Math.round(Math.max(0, Math.min(1, number)) * 100)}%`;
}

function formatToken(value) {
  const text = String(value ?? "").replace(/_/g, " ").trim();
  return text || "—";
}

function formatEvidenceValue(value) {
  if (Array.isArray(value)) {
    if (value.length === 0) return "—";
    return value.map((item) => formatEvidenceValue(item)).join(", ");
  }
  if (value && typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  if (typeof value === "boolean") return value ? "Yes" : "No";
  return String(value ?? "—");
}

function renderEvidence(evidence) {
  if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) return "";
  const entries = Object.entries(evidence).filter(([, value]) => {
    if (value === null || value === undefined || value === "") return false;
    if (Array.isArray(value) && value.length === 0) return false;
    return true;
  });
  if (entries.length === 0) return "";
  const rows = entries
    .map(
      ([key, value]) => `<div>
        <dt>${escapeHtml(formatToken(key))}</dt>
        <dd>${escapeHtml(formatEvidenceValue(value))}</dd>
      </div>`,
    )
    .join("");
  return `<dl class="evidence-list">${rows}</dl>`;
}

function isDomainFinding(finding) {
  if (!finding || typeof finding !== "object") return false;
  return (
    DOMAIN_CATEGORIES.has(String(finding.category || ""))
    || Boolean(finding.matched_brand)
    || Boolean(finding.expected_domain)
    || Boolean(finding.observed_domain)
    || (finding.similarity !== null && finding.similarity !== undefined)
  );
}

function renderDomainCard(finding, registeredDomain) {
  const points = Math.max(0, Number(finding.contribution) || 0);
  const brand = finding.matched_brand_name || finding.matched_brand || "—";
  const expected = finding.expected_domain || "—";
  const observed = finding.observed_domain || registeredDomain || "—";
  const items = [
    ["Protected brand detected", escapeHtml(brand)],
    ["Official domain", `<span class="mono">${escapeHtml(expected)}</span>`],
    ["Observed domain", `<span class="mono">${escapeHtml(observed)}</span>`],
    ["Similarity", escapeHtml(formatSimilarity(finding.similarity))],
    ["Detection category", escapeHtml(formatToken(finding.category))],
    ["Detection method", escapeHtml(formatToken(finding.detection_method))],
    ["Indicator severity", severityBadge(finding.severity)],
  ];
  const gridHtml = items
    .map(
      ([label, valueHtml]) => `<div class="intel-item">
        <span class="meta-label">${escapeHtml(label)}</span>
        <span class="intel-value">${valueHtml}</span>
      </div>`,
    )
    .join("");
  return `<article class="domain-card">
    <div class="domain-card-head">
      <div class="finding-title-row">
        <span class="finding-name">${escapeHtml(finding.name || "Domain intelligence finding")}</span>
      </div>
      <span class="finding-points" title="Contribution to the risk score">+${points} pts</span>
    </div>
    <div class="domain-intel-grid">${gridHtml}</div>
    <p class="finding-desc">${escapeHtml(finding.description || "")}</p>
    ${renderEvidence(finding.evidence)}
  </article>`;
}

function emptyRow(colspan, title, detail = "") {
  return `<tr><td colspan="${Number(colspan)}" class="empty-cell"><div class="empty-state"><strong>${escapeHtml(title)}</strong>${
    detail ? `<span>${escapeHtml(detail)}</span>` : ""
  }</div></td></tr>`;
}

function loadingRow(colspan, text) {
  return `<tr><td colspan="${Number(colspan)}" class="empty-cell"><span class="inline-loader" aria-hidden="true"></span>${escapeHtml(text)}</td></tr>`;
}

function safeScanId(value) {
  return escapeHtml(String(value ?? ""));
}

/**
 * Render rows for the "Recent scan activity" table.
 * @param {Array<object>} items
 * @returns {string}
 */
export function renderRecentScans(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return emptyRow(5, "No scans recorded yet", "Submit a URL above to create the first scan record.");
  }
  return items
    .map((item) => {
      const score = Math.max(0, Math.min(100, Number(item.risk_score) || 0));
      const id = safeScanId(item.scan_id);
      const url = item.normalized_url || item.submitted_url || "";
      return `<tr>
        <td class="time-cell" title="${escapeHtml(item.created_at || "")}">${escapeHtml(formatDateTime(item.created_at))}</td>
        <td>
          <span class="cell-primary mono">${escapeHtml(item.hostname || "")}</span>
          <span class="cell-secondary" title="${escapeHtml(url)}">${escapeHtml(url)}</span>
        </td>
        <td>${riskBadge(item.risk_level, item.risk_label)}</td>
        <td class="num"><span class="score-number">${score}<small>/100</small></span></td>
        <td class="action-cell"><button type="button" class="btn btn-ghost btn-xs" data-inspect-scan="${id}" aria-label="Inspect scan ${id}">Inspect</button></td>
      </tr>`;
    })
    .join("");
}

/**
 * Render rows for the "Recent findings" table. Informational findings
 * (zero points) are left out so the table shows only risk indicators.
 * @param {Array<object>} items
 * @param {number} limit
 * @returns {string}
 */
export function renderRecentFindings(items, limit = RECENT_FINDING_LIMIT) {
  const rows = [];
  if (Array.isArray(items)) {
    for (const scan of items) {
      const findings = Array.isArray(scan.findings) ? scan.findings : [];
      for (const finding of findings) {
        const points = Number(finding.contribution) || 0;
        if (points <= 0) continue;
        rows.push(`<tr>
          <td>
            <span class="cell-primary">${escapeHtml(finding.name || "Finding")}</span>
            <span class="cell-secondary mono">${escapeHtml(finding.code || "")}</span>
          </td>
          <td><span class="cell-primary mono">${escapeHtml(scan.hostname || "")}</span></td>
          <td>${severityBadge(finding.severity)}</td>
          <td class="num"><span class="score-number">+${points}</span></td>
        </tr>`);
        if (rows.length >= limit) return rows.join("");
      }
    }
  }
  return rows.length > 0
    ? rows.join("")
    : emptyRow(4, "No risk findings yet", "Only findings with points above zero appear here.");
}

/**
 * Render rows for the paginated scan history table.
 * @param {Array<object>} items
 * @param {string} query
 * @returns {string}
 */
export function renderHistoryRows(items, query = "") {
  if (!Array.isArray(items) || items.length === 0) {
    const detail = query
      ? `No saved scan matches “${query}”. Try a different URL or domain.`
      : "Submit a URL in the URL Scanner to create the first scan record.";
    return emptyRow(6, "No scans found", detail);
  }
  return items
    .map((item) => {
      const score = Math.max(0, Math.min(100, Number(item.risk_score) || 0));
      const id = safeScanId(item.scan_id);
      const url = item.normalized_url || item.submitted_url || "";
      return `<tr>
        <td class="time-cell" title="${escapeHtml(item.created_at || "")}">${escapeHtml(formatDateTime(item.created_at))}</td>
        <td>
          <span class="cell-primary mono" title="${escapeHtml(url)}">${escapeHtml(url)}</span>
          <span class="cell-secondary mono">${escapeHtml(item.hostname || "")}</span>
        </td>
        <td>${riskBadge(item.risk_level, item.risk_label)}</td>
        <td class="num"><span class="score-number">${score}<small>/100</small></span></td>
        <td class="num"><span class="score-number">${Number(item.risk_finding_count) || 0}</span><span class="text-muted"> / ${Number(item.finding_count) || 0}</span></td>
        <td class="action-cell"><button type="button" class="btn btn-ghost btn-xs" data-inspect-scan="${id}" aria-label="Inspect scan ${id}">Inspect</button></td>
      </tr>`;
    })
    .join("");
}

function renderFindingItem(finding) {
  const severity = normalizeSeverity(finding.severity);
  const points = Math.max(0, Number(finding.contribution) || 0);
  return `<li class="finding-item${points === 0 ? " is-info" : ""}">
    <div class="finding-main">
      <div class="finding-title-row">
        ${severityBadge(severity)}
        <span class="finding-name">${escapeHtml(finding.name || "Finding")}</span>
      </div>
      <p class="finding-desc">${escapeHtml(finding.description || "")}</p>
    </div>
    <span class="finding-points" title="Contribution to the risk score">+${points} pts</span>
  </li>`;
}

function displayCharacter(character) {
  return String(character ?? "");
}

/**
 * Render the full scan result panel (submitted URL, score, risk level,
 * extracted domain, characteristics, findings, explanation, disclaimer).
 * The submitted URL is shown as plain text, never as a clickable link.
 * @param {object} result
 * @returns {string}
 */
export function renderScanResult(result) {
  const score = Math.max(0, Math.min(100, Number(result?.risk_score) || 0));
  const level = normalizeRiskLevel(result?.risk_level);
  const label = typeof result?.risk_label === "string" && result.risk_label.trim() !== ""
    ? result.risk_label
    : RISK_LABELS[level];
  const findings = Array.isArray(result?.findings) ? result.findings : [];
  const domainFindings = findings.filter(isDomainFinding);
  const features = result?.features && typeof result.features === "object" ? result.features : {};

  const submittedUrl = result?.submitted_url || "";
  const normalizedUrl = result?.normalized_url || submittedUrl;
  const hostname = result?.hostname || features.hostname || "";
  const registeredDomain = result?.registered_domain || features.registered_domain || "—";
  const scanId = result?.scan_id ?? "—";
  const status = result?.scan_status || "completed";
  const createdAt = result?.created_at || "";

  const keywords = Array.isArray(features.suspicious_keywords) ? features.suspicious_keywords : [];
  const characters = Array.isArray(features.suspicious_characters)
    ? features.suspicious_characters.map(displayCharacter)
    : [];
  const percentCount = Math.max(0, Number(features.percent_encoding_count) || 0);
  const encodingText = `${percentCount} percent escape${percentCount === 1 ? "" : "s"}${
    features.has_double_encoding ? " · double encoding" : ""
  }`;
  const portText = features.unusual_port ? String(features.port ?? "Unusual") : "No";
  const subdomains = Math.max(0, Number(features.subdomain_count) || 0);
  const urlLength = Math.max(0, Number(features.url_length) || 0);

  const featureItems = [
    ["URL length", `${urlLength} characters`, ""],
    ["Effective TLD", features.effective_tld || "—", ""],
    ["Subdomains", String(subdomains), features.excessive_subdomain_depth ? "state-no" : ""],
    ["HTTPS", features.uses_https ? "Yes" : "No", features.uses_https ? "state-yes" : "state-no"],
    ["IP-address host", features.is_ip_address ? "Yes" : "No", features.is_ip_address ? "state-no" : "state-yes"],
    ["Unusual port", portText, features.unusual_port ? "state-no" : ""],
    ["URL encoding", encodingText, features.has_double_encoding ? "state-no" : ""],
    ["Lure keywords", keywords.length > 0 ? keywords.join(", ") : "None", ""],
    ["Suspicious characters", characters.length > 0 ? characters.join(", ") : "None", ""],
  ];

  const featuresHtml = featureItems
    .map(
      ([name, value, stateClass]) => `<div class="feature-item">
        <span class="meta-label">${escapeHtml(name)}</span>
        <span class="feature-value${stateClass ? ` ${stateClass}` : ""}">${escapeHtml(value)}</span>
      </div>`,
    )
    .join("");

  const findingsHtml = findings.length > 0
    ? findings.map(renderFindingItem).join("")
    : '<li class="finding-empty">No characteristics were returned for this scan.</li>';

  const explanation = result?.explanation || "No explanation was returned for this scan.";
  const disclaimer = result?.disclaimer
    || "Offline heuristic score. It is not a confirmed phishing verdict. The URL was analyzed offline and was not visited. HTTPS alone does not mean a website is legitimate. A similarity score is not a probability of phishing.";
  const domainIntelHtml = domainFindings.length > 0
    ? domainFindings.map((finding) => renderDomainCard(finding, registeredDomain)).join("")
    : '<p class="domain-empty">No protected-brand or look-alike domain indicators were detected in this offline scan.</p>';

  return `<div class="result-header">
      <div class="result-url-block">
        <span class="meta-label">Submitted URL</span>
        <code class="result-url">${escapeHtml(submittedUrl)}</code>
      </div>
      <div class="result-score risk-${level}" aria-label="Risk score ${score} out of 100, ${escapeHtml(label)}">
        <div class="score-line"><span class="score-value">${score}</span><span class="score-max">/100</span></div>
        ${riskBadge(level, label)}
      </div>
    </div>

    <div class="risk-meter" role="img" aria-label="Risk score ${score} on a scale from 0 to 100. Bands: Low 0 to 29, Medium 30 to 59, High 60 to 79, Critical 80 to 100.">
      <span class="risk-meter-segment risk-meter-low"></span>
      <span class="risk-meter-segment risk-meter-medium"></span>
      <span class="risk-meter-segment risk-meter-high"></span>
      <span class="risk-meter-segment risk-meter-critical"></span>
      <span class="risk-meter-marker" style="left: ${score}%"></span>
    </div>
    <div class="risk-meter-labels" aria-hidden="true"><span>Low</span><span>Medium</span><span>High</span><span>Critical</span></div>

    <div class="result-meta">
      <div class="meta-item">
        <span class="meta-label">Extracted domain</span>
        <span class="meta-value mono">${escapeHtml(hostname)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Submitted hostname</span>
        <span class="meta-value mono">${escapeHtml(features.submitted_hostname || hostname)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Safe Unicode hostname</span>
        <span class="meta-value mono">${escapeHtml(features.unicode_hostname || hostname)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Registered domain (PSL)</span>
        <span class="meta-value mono">${escapeHtml(registeredDomain)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Normalized URL</span>
        <span class="meta-value mono">${escapeHtml(normalizedUrl)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Scan ID</span>
        <span class="meta-value">#${escapeHtml(scanId)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Scanned at</span>
        <span class="meta-value" title="${escapeHtml(createdAt)}">${escapeHtml(formatDateTime(createdAt))}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Scan status</span>
        <span class="meta-value">${escapeHtml(status)}</span>
      </div>
    </div>

    <div class="result-section">
      <h3>Analysis explanation</h3>
      <p class="explanation-text">${escapeHtml(explanation)}</p>
    </div>

    <div class="result-section">
      <h3>Domain intelligence <span class="count-pill">${domainFindings.length}</span></h3>
      <p class="card-subtitle">Indicator severity describes one finding. The overall risk band describes the summed scan score.</p>
      <div class="domain-intel-list">${domainIntelHtml}</div>
    </div>

    <div class="result-section">
      <h3>Extracted URL characteristics</h3>
      <div class="feature-grid">${featuresHtml}</div>
    </div>

    <div class="result-section">
      <h3>Detected characteristics <span class="count-pill">${findings.length}</span></h3>
      <ul class="finding-list">${findingsHtml}</ul>
    </div>

    <div class="disclaimer-box">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4.5 21 19H3L12 4.5Z"/><path d="M12 10v4.2M12 16.7v.1"/></svg>
      <span>${escapeHtml(disclaimer)}</span>
    </div>`;
}

/**
 * Group risk findings across scans by indicator code.
 * @param {Array<object>} items Scan list items, newest first.
 * @returns {Array<{code:string,name:string,description:string,severity:string,count:number,highCount:number,totalPoints:number}>}
 */
export function aggregateFindings(items) {
  const groups = new Map();
  if (!Array.isArray(items)) return [];

  for (const scan of items) {
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    for (const finding of findings) {
      const points = Math.max(0, Number(finding.contribution) || 0);
      if (points <= 0) continue;
      const code = String(finding.code || "unknown");
      const severity = normalizeSeverity(finding.severity);
      const isHigh = SEVERITY_RANK[severity] >= SEVERITY_RANK.high;
      const current = groups.get(code) || {
        code,
        name: finding.name || code,
        description: finding.description || "",
        severity,
        count: 0,
        highCount: 0,
        totalPoints: 0,
      };
      current.count += 1;
      current.totalPoints += points;
      if (isHigh) current.highCount += 1;
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[current.severity]) {
        current.severity = severity;
        current.name = finding.name || current.name;
        current.description = finding.description || current.description;
      }
      groups.set(code, current);
    }
  }

  return Array.from(groups.values()).sort(
    (left, right) =>
      right.totalPoints - left.totalPoints
      || right.count - left.count
      || left.name.localeCompare(right.name),
  );
}

/* -------------------------------------------------------------------------- */
/* App controller                                                             */
/* -------------------------------------------------------------------------- */

function viewFromHash(hash) {
  const candidate = String(hash || "")
    .replace(/^#\/?/, "")
    .split(/[/?]/)[0];
  return VALID_VIEWS.includes(candidate) ? candidate : "overview";
}

function getStorage(win) {
  try {
    return win.localStorage;
  } catch {
    return null;
  }
}

function storageGet(storage, key) {
  try {
    return storage && typeof storage.getItem === "function" ? storage.getItem(key) : null;
  } catch {
    return null;
  }
}

function storageSet(storage, key, value) {
  try {
    if (storage && typeof storage.setItem === "function") storage.setItem(key, value);
  } catch {
    /* Storage can be blocked; preferences then last for this page view only. */
  }
}

function storageRemove(storage, key) {
  try {
    if (storage && typeof storage.removeItem === "function") storage.removeItem(key);
  } catch {
    /* Ignore blocked storage. */
  }
}

function normalizePageSize(value) {
  const number = Number(value);
  return PAGE_SIZE_OPTIONS.includes(number) ? number : 10;
}

/**
 * Start the dashboard.
 * @param {{
 *   document?: Document,
 *   window?: Window,
 *   apiClient?: object,
 *   storage?: Storage|null,
 *   toastDurationMs?: number
 * }} options
 */
export function initApp(options = {}) {
  const doc = options.document ?? (typeof document !== "undefined" ? document : null);
  const win = options.window ?? (typeof window !== "undefined" ? window : null);
  if (!doc || !win) throw new Error("initApp needs a document and a window.");

  const client = options.apiClient ?? defaultApi;
  const storage = options.storage !== undefined ? options.storage : getStorage(win);
  const toastDurationMs = Number.isFinite(options.toastDurationMs) ? options.toastDurationMs : 4500;

  const byId = (id) => doc.getElementById(id);
  const setText = (id, value) => {
    const element = byId(id);
    if (element) element.textContent = value;
  };

  const state = {
    currentView: null,
    health: null,
    healthChecked: false,
    stats: null,
    recent: [],
    query: "",
    latestResult: null,
    history: {
      page: 1,
      pageSize: normalizePageSize(storageGet(storage, STORAGE_KEYS.pageSize)),
      total: 0,
      totalPages: 0,
      loaded: false,
    },
    preferences: {
      pageSize: normalizePageSize(storageGet(storage, STORAGE_KEYS.pageSize)),
      reduceMotion: storageGet(storage, STORAGE_KEYS.reduceMotion) === "true",
    },
  };

  // Build the single scanner card and place it in the first host. Navigation
  // moves this node between the Overview and URL Scanner views.
  const template = byId("scannerCardTemplate");
  if (!template) throw new Error("Scanner card template is missing from the page.");
  const scannerCard = template.content.firstElementChild.cloneNode(true);
  const initialHost = doc.querySelector('[data-scanner-host="overview"]');
  if (initialHost) initialHost.appendChild(scannerCard);

  const refs = {
    views: Array.from(doc.querySelectorAll(".content > .view")),
    navItems: Array.from(doc.querySelectorAll(".sidebar-nav .nav-item[data-view]")),
    mainContent: byId("mainContent"),
    pageTitle: byId("pageTitle"),
    pageEyebrow: byId("pageEyebrow"),
    sidebar: byId("sidebar"),
    sidebarOverlay: byId("sidebarOverlay"),
    menuToggle: byId("menuToggle"),
    systemStatus: byId("systemStatus"),
    systemStatusText: byId("systemStatusText"),
    globalSearchForm: byId("globalSearchForm"),
    globalSearchInput: byId("globalSearchInput"),
    searchClear: byId("searchClear"),
    profileButton: byId("profileButton"),
    toastRegion: byId("toastRegion"),

    scannerCard,
    scanForm: byId("scanForm"),
    urlField: byId("urlField"),
    urlInput: byId("urlInput"),
    scanButton: byId("scanButton"),
    scanButtonLabel: byId("scanButtonLabel"),
    urlError: byId("urlError"),
    scanLoading: byId("scanLoading"),
    scanError: byId("scanError"),
    scanEmpty: byId("scanEmpty"),
    scanResult: byId("scanResult"),

    recentScansBody: byId("recentScansBody"),
    recentFindingsBody: byId("recentFindingsBody"),

    historySummary: byId("historySummary"),
    historyRefresh: byId("historyRefresh"),
    historyFilterBar: byId("historyFilterBar"),
    historyFilterText: byId("historyFilterText"),
    clearHistoryFilter: byId("clearHistoryFilter"),
    historyBody: byId("historyBody"),
    historyPrev: byId("historyPrev"),
    historyNext: byId("historyNext"),
    historyPageInfo: byId("historyPageInfo"),

    findingsTotal: byId("findingsTotal"),
    findingsTypes: byId("findingsTypes"),
    findingsHigh: byId("findingsHigh"),
    findingsBasis: byId("findingsBasis"),
    findingsBody: byId("findingsBody"),
    findingsRefresh: byId("findingsRefresh"),

    historyPageSize: byId("historyPageSize"),
    reduceMotion: byId("reduceMotion"),
    clearPreferences: byId("clearPreferences"),
    settingsApiBase: byId("settingsApiBase"),
    settingsHealth: byId("settingsHealth"),
    settingsVersion: byId("settingsVersion"),
    settingsRetry: byId("settingsRetry"),
  };

  let historyRequestId = 0;
  let findingsRequestId = 0;

  /* ----------------------------- Toasts ----------------------------- */

  function showToast(message, type = "info") {
    if (!refs.toastRegion) return;
    const toast = doc.createElement("div");
    toast.className = `toast toast-${type === "success" ? "success" : type === "error" ? "error" : "info"}`;
    toast.textContent = String(message);
    refs.toastRegion.appendChild(toast);
    while (refs.toastRegion.children.length > 3) {
      refs.toastRegion.firstElementChild.remove();
    }
    if (toastDurationMs > 0) {
      const timer = win.setTimeout(() => toast.remove(), toastDurationMs);
      if (timer && typeof timer.unref === "function") timer.unref();
    }
  }

  /* ----------------------------- Sidebar ----------------------------- */

  function openSidebar() {
    if (!refs.sidebar) return;
    refs.sidebar.classList.add("is-open");
    if (refs.sidebarOverlay) refs.sidebarOverlay.hidden = false;
    if (refs.menuToggle) refs.menuToggle.setAttribute("aria-expanded", "true");
  }

  function closeSidebar() {
    if (!refs.sidebar) return;
    refs.sidebar.classList.remove("is-open");
    if (refs.sidebarOverlay) refs.sidebarOverlay.hidden = true;
    if (refs.menuToggle) refs.menuToggle.setAttribute("aria-expanded", "false");
  }

  /* ----------------------------- Navigation ----------------------------- */

  function mountScanner(view) {
    const hostName = view === "scanner" ? "scanner" : "overview";
    const host = doc.querySelector(`[data-scanner-host="${hostName}"]`);
    if (host && scannerCard.parentElement !== host) host.appendChild(scannerCard);
  }

  function onViewEnter(view) {
    if (view === "history") {
      loadHistory();
    } else if (view === "findings") {
      loadFindings();
    } else if (view === "settings") {
      renderSettings();
      loadHealth();
    }
  }

  function navigate(view, { updateHash = true, focus = true, load = true } = {}) {
    const target = VALID_VIEWS.includes(view) ? view : "overview";
    const changed = state.currentView !== target;
    state.currentView = target;

    for (const section of refs.views) {
      const active = section.dataset.view === target;
      section.classList.toggle("is-active", active);
      section.hidden = !active;
    }
    for (const item of refs.navItems) {
      const active = item.dataset.view === target;
      item.classList.toggle("is-active", active);
      if (active) item.setAttribute("aria-current", "page");
      else item.removeAttribute("aria-current");
    }

    const meta = VIEW_META[target];
    if (refs.pageTitle) refs.pageTitle.textContent = meta.title;
    if (refs.pageEyebrow) refs.pageEyebrow.textContent = meta.eyebrow;
    doc.title = `${meta.title} · Phishing Hunter`;

    mountScanner(target);
    closeSidebar();

    if (updateHash) {
      const newHash = `#/${target}`;
      if (win.location.hash !== newHash) {
        try {
          win.history.pushState({ view: target }, "", newHash);
        } catch {
          win.location.hash = newHash;
        }
      }
    }

    if (load) onViewEnter(target);
    if (focus && changed && refs.mainContent && typeof refs.mainContent.focus === "function") {
      try {
        refs.mainContent.focus({ preventScroll: true });
      } catch {
        refs.mainContent.focus();
      }
    }
    return changed;
  }

  /* ----------------------------- Scanner ----------------------------- */

  function clearFieldError() {
    if (!refs.urlError) return;
    refs.urlError.hidden = true;
    refs.urlError.textContent = "";
    if (refs.urlField) refs.urlField.classList.remove("is-invalid");
    if (refs.urlInput) refs.urlInput.setAttribute("aria-invalid", "false");
  }

  function showFieldError(message) {
    if (!refs.urlError) return;
    refs.urlError.textContent = message;
    refs.urlError.hidden = false;
    if (refs.urlField) refs.urlField.classList.add("is-invalid");
    if (refs.urlInput) {
      refs.urlInput.setAttribute("aria-invalid", "true");
      try {
        refs.urlInput.focus({ preventScroll: true });
      } catch {
        refs.urlInput.focus();
      }
    }
  }

  function clearScanFeedback() {
    clearFieldError();
    if (refs.scanError && !refs.scanError.hidden) {
      refs.scanError.hidden = true;
      refs.scanError.textContent = "";
      if (refs.scanResult && refs.scanResult.hidden && refs.scanEmpty) refs.scanEmpty.hidden = false;
    }
  }

  function setScanning(isScanning) {
    if (refs.scanButton) refs.scanButton.disabled = isScanning;
    if (refs.urlInput) refs.urlInput.disabled = isScanning;
    if (refs.scanForm) refs.scanForm.setAttribute("aria-busy", isScanning ? "true" : "false");
    if (refs.scanButton) refs.scanButton.classList.toggle("is-loading", isScanning);
    if (refs.scanButtonLabel) refs.scanButtonLabel.textContent = isScanning ? "Scanning…" : "Scan URL";
    if (isScanning) {
      clearFieldError();
      if (refs.scanError) {
        refs.scanError.hidden = true;
        refs.scanError.textContent = "";
      }
      if (refs.scanResult) refs.scanResult.hidden = true;
      if (refs.scanEmpty) refs.scanEmpty.hidden = true;
      if (refs.scanLoading) refs.scanLoading.hidden = false;
    } else if (refs.scanLoading) {
      refs.scanLoading.hidden = true;
    }
  }

  function renderLatestResult(result) {
    if (!refs.scanResult) return;
    refs.scanResult.innerHTML = renderScanResult(result);
    refs.scanResult.hidden = false;
    if (refs.scanEmpty) refs.scanEmpty.hidden = true;
    if (refs.scanError) {
      refs.scanError.hidden = true;
      refs.scanError.textContent = "";
    }
  }

  async function refreshAfterScan() {
    await Promise.allSettled([loadStats(), loadRecent()]);
  }

  /**
   * Validate, submit, and render a URL scan.
   * @param {string} rawUrl
   * @returns {Promise<object|null>} The saved scan result, or null on error.
   */
  async function submitUrl(rawUrl) {
    clearFieldError();
    const url = String(rawUrl ?? "").trim();
    if (!url) {
      showFieldError("Enter a URL to scan.");
      return null;
    }
    if (url.length > 2048) {
      showFieldError("URL must be at most 2,048 characters.");
      return null;
    }

    setScanning(true);
    try {
      const result = await client.scan(url);
      state.latestResult = result;
      renderLatestResult(result);
      await refreshAfterScan();
      return result;
    } catch (error) {
      if (refs.scanResult) refs.scanResult.hidden = true;
      if (refs.scanEmpty) refs.scanEmpty.hidden = true;
      if (refs.scanError) {
        refs.scanError.textContent = getErrorMessage(error);
        refs.scanError.hidden = false;
      }
      return null;
    } finally {
      setScanning(false);
    }
  }

  async function inspectScan(scanId) {
    if (!Number.isFinite(scanId) || scanId <= 0) {
      showToast("Invalid scan identifier.", "error");
      return;
    }
    try {
      const result = await client.getScan(scanId);
      state.latestResult = result;
      if (refs.urlInput) refs.urlInput.value = result.submitted_url || "";
      clearFieldError();
      navigate("scanner");
      setScanning(false);
      renderLatestResult(result);
      if (refs.scanEmpty) refs.scanEmpty.hidden = true;
      // Return to the top of the view. Aligning the card top with a sticky
      // header would hide its heading behind the top bar. The instant scroll is
      // repeated after layout settles so browser scroll anchoring cannot leave
      // the new view part-way down the page.
      const scrollToTop = () => {
        try {
          if (typeof win.scrollTo === "function") win.scrollTo({ top: 0, left: 0, behavior: "auto" });
        } catch {
          /* Scrolling is an enhancement only. */
        }
      };
      scrollToTop();
      const scrollTimer = win.setTimeout(scrollToTop, 0);
      if (scrollTimer && typeof scrollTimer.unref === "function") scrollTimer.unref();
    } catch (error) {
      showToast(getErrorMessage(error), "error");
    }
  }

  /* ----------------------------- Health ----------------------------- */

  async function loadHealth() {
    let ok = false;
    try {
      const health = await client.health();
      if (!health || health.status !== "ok" || health.database !== "connected") {
        throw new Error("The backend reported a degraded state.");
      }
      state.health = health;
      ok = true;
      if (refs.systemStatus) {
        refs.systemStatus.classList.remove("status-checking", "status-down");
        refs.systemStatus.classList.add("status-ok");
        refs.systemStatus.title = `${health.service || "API"} v${health.version || "?"} · Database ${health.database}`;
      }
      if (refs.systemStatusText) refs.systemStatusText.textContent = "Systems operational";
    } catch (error) {
      state.health = null;
      if (refs.systemStatus) {
        refs.systemStatus.classList.remove("status-checking", "status-ok");
        refs.systemStatus.classList.add("status-down");
        refs.systemStatus.title = getErrorMessage(error);
      }
      if (refs.systemStatusText) refs.systemStatusText.textContent = "Backend unavailable";
    }
    state.healthChecked = true;
    renderSettings();
    return ok;
  }

  /* ----------------------------- Stats and recent activity ----------------------------- */

  function renderStats(stats) {
    const total = Math.max(0, Number(stats?.total_scans) || 0);
    const distribution = stats?.risk_distribution || {};
    setText("statTotal", formatNumber(total));
    setText("statSafe", formatNumber(stats?.safe_urls));
    setText("statSuspicious", formatNumber(stats?.suspicious_urls));
    setText("statHigh", formatNumber(stats?.high_risk_urls));
    setText("distTotal", formatNumber(total));

    const rows = [
      ["low", "distLowBar", "distLowCount"],
      ["medium", "distMediumBar", "distMediumCount"],
      ["high", "distHighBar", "distHighCount"],
      ["critical", "distCriticalBar", "distCriticalCount"],
    ];
    for (const [key, barId, countId] of rows) {
      const count = Math.max(0, Number(distribution[key]) || 0);
      setText(countId, formatNumber(count));
      const bar = byId(barId);
      if (bar) bar.style.width = total > 0 ? `${Math.min(100, (count / total) * 100).toFixed(1)}%` : "0%";
    }

    const note = byId("distributionNote");
    if (note) {
      note.textContent = total === 0
        ? "No scans recorded yet. Statistics appear after the first analysis."
        : `Based on ${formatNumber(total)} recorded scan${total === 1 ? "" : "s"}. High risk includes high and critical.`;
    }
  }

  function renderStatsUnavailable() {
    for (const id of ["statTotal", "statSafe", "statSuspicious", "statHigh", "distTotal", "distLowCount", "distMediumCount", "distHighCount", "distCriticalCount"]) {
      setText(id, "—");
    }
    for (const id of ["distLowBar", "distMediumBar", "distHighBar", "distCriticalBar"]) {
      const bar = byId(id);
      if (bar) bar.style.width = "0%";
    }
    const note = byId("distributionNote");
    if (note) note.textContent = "Statistics are unavailable. They will update when the backend responds.";
  }

  async function loadStats() {
    try {
      const stats = await client.stats();
      state.stats = stats;
      renderStats(stats);
    } catch {
      state.stats = null;
      renderStatsUnavailable();
    }
  }

  function renderRecent() {
    if (refs.recentScansBody) refs.recentScansBody.innerHTML = renderRecentScans(state.recent);
    if (refs.recentFindingsBody) refs.recentFindingsBody.innerHTML = renderRecentFindings(state.recent);
  }

  async function loadRecent() {
    try {
      const data = await client.listScans({ page: 1, pageSize: RECENT_SCAN_LIMIT });
      state.recent = Array.isArray(data?.items) ? data.items : [];
      renderRecent();
    } catch (error) {
      const message = getErrorMessage(error, "Recent scans could not be loaded.");
      if (refs.recentScansBody) refs.recentScansBody.innerHTML = emptyRow(5, "Recent scans could not be loaded", message);
      if (refs.recentFindingsBody) refs.recentFindingsBody.innerHTML = emptyRow(4, "Recent findings could not be loaded", message);
    }
  }

  /* ----------------------------- Search and history ----------------------------- */

  function applySearch(rawQuery) {
    const query = String(rawQuery ?? "").trim().slice(0, 200);
    if (!query) {
      clearSearchAndReload();
      return;
    }
    state.query = query;
    state.history.page = 1;
    if (refs.globalSearchInput) refs.globalSearchInput.value = query;
    if (refs.searchClear) refs.searchClear.hidden = false;
    navigate("history", { load: false });
    loadHistory();
  }

  function clearSearchAndReload() {
    state.query = "";
    state.history.page = 1;
    if (refs.globalSearchInput) refs.globalSearchInput.value = "";
    if (refs.searchClear) refs.searchClear.hidden = true;
    if (state.currentView === "history") loadHistory();
    else if (state.currentView === "findings") loadFindings();
    else if (refs.historyFilterBar) refs.historyFilterBar.hidden = true;
  }

  function renderHistory(data) {
    const total = Math.max(0, Number(data?.total) || 0);
    const page = Math.max(1, Number(data?.page) || 1);
    const totalPages = Math.max(0, Number(data?.total_pages) || 0);
    const items = Array.isArray(data?.items) ? data.items : [];
    state.history.page = page;
    state.history.total = total;
    state.history.totalPages = totalPages;
    state.history.loaded = true;

    if (refs.historySummary) {
      if (state.query) {
        refs.historySummary.textContent = `${formatNumber(total)} scan${total === 1 ? "" : "s"} match “${state.query}”.`;
      } else if (total === 0) {
        refs.historySummary.textContent = "No scans recorded yet.";
      } else {
        refs.historySummary.textContent = `${formatNumber(total)} scan${total === 1 ? "" : "s"} recorded. Newest first.`;
      }
    }
    if (refs.historyFilterBar) refs.historyFilterBar.hidden = state.query === "";
    if (refs.historyFilterText) refs.historyFilterText.textContent = state.query;
    if (refs.historyBody) refs.historyBody.innerHTML = renderHistoryRows(items, state.query);
    if (refs.historyPageInfo) {
      refs.historyPageInfo.textContent = totalPages === 0 ? "Page 0 of 0" : `Page ${page} of ${totalPages}`;
    }
    if (refs.historyPrev) refs.historyPrev.disabled = page <= 1 || total === 0;
    if (refs.historyNext) refs.historyNext.disabled = totalPages === 0 || page >= totalPages;
  }

  async function loadHistory() {
    const requestId = ++historyRequestId;
    if (refs.historySummary) refs.historySummary.textContent = "Loading scan history…";
    if (refs.historyBody) refs.historyBody.innerHTML = loadingRow(6, "Loading scan history…");
    if (refs.historyPageInfo) refs.historyPageInfo.textContent = "Loading…";
    if (refs.historyPrev) refs.historyPrev.disabled = true;
    if (refs.historyNext) refs.historyNext.disabled = true;
    if (refs.historyRefresh) refs.historyRefresh.disabled = true;

    try {
      const data = await client.listScans({
        page: state.history.page,
        pageSize: state.history.pageSize,
        q: state.query,
      });
      if (requestId !== historyRequestId) return;

      const totalPages = Math.max(0, Number(data?.total_pages) || 0);
      if (totalPages > 0 && state.history.page > totalPages) {
        state.history.page = totalPages;
        loadHistory();
        return;
      }
      renderHistory(data);
    } catch (error) {
      if (requestId !== historyRequestId) return;
      const message = getErrorMessage(error, "Scan history could not be loaded.");
      state.history.loaded = false;
      if (refs.historySummary) refs.historySummary.textContent = "Unable to load scan history.";
      if (refs.historyBody) refs.historyBody.innerHTML = emptyRow(6, "Scan history could not be loaded", message);
      if (refs.historyPageInfo) refs.historyPageInfo.textContent = "Unavailable";
      showToast(message, "error");
    } finally {
      if (requestId === historyRequestId && refs.historyRefresh) refs.historyRefresh.disabled = false;
    }
  }

  /* ----------------------------- Findings ----------------------------- */

  function renderFindings(data) {
    const items = Array.isArray(data?.items) ? data.items : [];
    const groups = aggregateFindings(items);
    const totalRiskFindings = groups.reduce((sum, group) => sum + group.count, 0);
    const highHits = groups.reduce((sum, group) => sum + group.highCount, 0);
    const total = Math.max(0, Number(data?.total) || 0);
    const shown = items.length;

    setText("findingsTotal", formatNumber(totalRiskFindings));
    setText("findingsTypes", formatNumber(groups.length));
    setText("findingsHigh", formatNumber(highHits));

    const scope = state.query ? ` matching “${state.query}”` : "";
    const basis = total > shown
      ? `Based on the latest ${formatNumber(shown)} of ${formatNumber(total)}${scope} scans (maximum ${HISTORY_MAX_PAGE_SIZE} per view).`
      : `Based on ${formatNumber(total)}${scope} scan${total === 1 ? "" : "s"}.`;
    if (refs.findingsBasis) refs.findingsBasis.textContent = basis;

    if (!refs.findingsBody) return;
    if (groups.length === 0) {
      refs.findingsBody.innerHTML = emptyRow(
        5,
        "No risk findings recorded",
        state.query
          ? "No saved scan matching this search has a finding with points above zero."
          : "Only findings with points above zero are aggregated. Informational HTTPS notes are not counted.",
      );
      return;
    }

    refs.findingsBody.innerHTML = groups
      .map(
        (group) => `<tr>
          <td>
            <span class="cell-primary">${escapeHtml(group.name)}</span>
            <span class="cell-secondary mono">${escapeHtml(group.code)}</span>
          </td>
          <td class="desc-cell">${escapeHtml(group.description)}</td>
          <td>${severityBadge(group.severity)}</td>
          <td class="num">${formatNumber(group.count)}</td>
          <td class="num"><span class="score-number">+${formatNumber(group.totalPoints)}</span></td>
        </tr>`,
      )
      .join("");
  }

  async function loadFindings() {
    const requestId = ++findingsRequestId;
    if (refs.findingsBasis) refs.findingsBasis.textContent = "Loading findings…";
    if (refs.findingsBody) refs.findingsBody.innerHTML = loadingRow(5, "Loading findings…");
    if (refs.findingsRefresh) refs.findingsRefresh.disabled = true;

    try {
      const data = await client.listScans({ page: 1, pageSize: HISTORY_MAX_PAGE_SIZE, q: state.query });
      if (requestId !== findingsRequestId) return;
      renderFindings(data);
    } catch (error) {
      if (requestId !== findingsRequestId) return;
      const message = getErrorMessage(error, "Findings could not be loaded.");
      if (refs.findingsBasis) refs.findingsBasis.textContent = "Findings could not be loaded.";
      if (refs.findingsBody) refs.findingsBody.innerHTML = emptyRow(5, "Findings could not be loaded", message);
      for (const id of ["findingsTotal", "findingsTypes", "findingsHigh"]) setText(id, "—");
      showToast(message, "error");
    } finally {
      if (requestId === findingsRequestId && refs.findingsRefresh) refs.findingsRefresh.disabled = false;
    }
  }

  /* ----------------------------- Settings ----------------------------- */

  function applyPreferencesToControls() {
    if (doc.body) doc.body.classList.toggle("reduce-motion", state.preferences.reduceMotion);
    if (refs.historyPageSize) refs.historyPageSize.value = String(state.preferences.pageSize);
    if (refs.reduceMotion) refs.reduceMotion.checked = state.preferences.reduceMotion;
    state.history.pageSize = state.preferences.pageSize;
  }

  function renderSettings() {
    if (refs.settingsApiBase) refs.settingsApiBase.textContent = resolveApiBase(win);
    if (refs.settingsHealth) {
      if (state.health) {
        refs.settingsHealth.textContent = "Connected";
        refs.settingsHealth.className = "text-ok";
      } else if (state.healthChecked) {
        refs.settingsHealth.textContent = "Unavailable";
        refs.settingsHealth.className = "text-bad";
      } else {
        refs.settingsHealth.textContent = "Checking…";
        refs.settingsHealth.className = "";
      }
    }
    if (refs.settingsVersion) {
      refs.settingsVersion.textContent = state.health ? `v${state.health.version || "?"}` : "—";
    }
  }

  /* ----------------------------- Initial load ----------------------------- */

  async function refreshAll() {
    await Promise.allSettled([loadHealth(), loadStats(), loadRecent()]);
    if (state.currentView === "history") await loadHistory();
    else if (state.currentView === "findings") await loadFindings();
    renderSettings();
  }

  /* ----------------------------- Event wiring ----------------------------- */

  for (const item of refs.navItems) {
    item.addEventListener("click", () => navigate(item.dataset.view));
  }

  doc.addEventListener("click", (event) => {
    const target = event.target && typeof event.target.closest === "function" ? event.target : null;
    if (!target) return;

    const goto = target.closest("[data-goto]");
    if (goto) {
      event.preventDefault();
      navigate(goto.getAttribute("data-goto"));
      return;
    }

    const inspect = target.closest("[data-inspect-scan]");
    if (inspect) {
      event.preventDefault();
      inspectScan(Number(inspect.getAttribute("data-inspect-scan")));
    }
  });

  if (refs.profileButton) refs.profileButton.addEventListener("click", () => navigate("settings"));
  if (refs.menuToggle) {
    refs.menuToggle.addEventListener("click", () => {
      if (refs.sidebar && refs.sidebar.classList.contains("is-open")) closeSidebar();
      else openSidebar();
    });
  }
  if (refs.sidebarOverlay) refs.sidebarOverlay.addEventListener("click", closeSidebar);
  doc.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeSidebar();
  });
  win.addEventListener("popstate", () => {
    navigate(viewFromHash(win.location.hash), { updateHash: false, focus: false });
  });

  // Scanner form
  refs.scanForm.addEventListener("submit", (event) => {
    event.preventDefault();
    submitUrl(refs.urlInput.value);
  });
  refs.urlInput.addEventListener("input", clearScanFeedback);

  // Global search
  refs.globalSearchForm.addEventListener("submit", (event) => {
    event.preventDefault();
    applySearch(refs.globalSearchInput.value);
  });
  refs.globalSearchInput.addEventListener("input", () => {
    if (refs.searchClear) refs.searchClear.hidden = refs.globalSearchInput.value.length === 0;
  });
  refs.searchClear.addEventListener("click", () => {
    clearSearchAndReload();
    refs.globalSearchInput.focus();
  });

  // History controls
  refs.historyRefresh.addEventListener("click", () => loadHistory());
  refs.clearHistoryFilter.addEventListener("click", () => {
    clearSearchAndReload();
    refs.globalSearchInput.focus();
  });
  refs.historyPrev.addEventListener("click", () => {
    if (state.history.page > 1) {
      state.history.page -= 1;
      loadHistory();
    }
  });
  refs.historyNext.addEventListener("click", () => {
    if (state.history.totalPages > 0 && state.history.page < state.history.totalPages) {
      state.history.page += 1;
      loadHistory();
    }
  });

  // Findings controls
  refs.findingsRefresh.addEventListener("click", () => loadFindings());

  // Settings controls
  refs.historyPageSize.addEventListener("change", () => {
    const pageSize = normalizePageSize(refs.historyPageSize.value);
    state.preferences.pageSize = pageSize;
    state.history.pageSize = pageSize;
    state.history.page = 1;
    storageSet(storage, STORAGE_KEYS.pageSize, String(pageSize));
    if (state.currentView === "history") loadHistory();
  });
  refs.reduceMotion.addEventListener("change", () => {
    state.preferences.reduceMotion = Boolean(refs.reduceMotion.checked);
    storageSet(storage, STORAGE_KEYS.reduceMotion, String(state.preferences.reduceMotion));
    if (doc.body) doc.body.classList.toggle("reduce-motion", state.preferences.reduceMotion);
  });
  refs.clearPreferences.addEventListener("click", () => {
    storageRemove(storage, STORAGE_KEYS.pageSize);
    storageRemove(storage, STORAGE_KEYS.reduceMotion);
    state.preferences.pageSize = 10;
    state.preferences.reduceMotion = false;
    state.history.page = 1;
    applyPreferencesToControls();
    if (state.currentView === "history") loadHistory();
    showToast("Preferences reset.", "success");
  });
  refs.settingsRetry.addEventListener("click", async () => {
    refs.settingsRetry.disabled = true;
    try {
      const ok = await loadHealth();
      showToast(ok ? "Connection check passed." : "The backend is still unavailable.", ok ? "success" : "error");
    } finally {
      refs.settingsRetry.disabled = false;
    }
  });

  applyPreferencesToControls();

  async function initialize() {
    navigate(viewFromHash(win.location.hash), { updateHash: false, focus: false, load: false });
    await refreshAll();
  }

  const ready = initialize();

  return {
    ready,
    state,
    navigate,
    refreshAll,
    loadHealth,
    loadStats,
    loadRecent,
    loadHistory,
    loadFindings,
    submitUrl,
    inspectScan,
    applySearch,
    clearSearchAndReload,
  };
}

/* Auto-start in the browser. Tests set the disable flag before importing. */
const autoInitDisabled = typeof globalThis !== "undefined"
  && globalThis.__PHISHING_HUNTER_DISABLE_AUTO_INIT__ === true;

if (typeof document !== "undefined" && typeof window !== "undefined" && !autoInitDisabled) {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => initApp(), { once: true });
  } else {
    initApp();
  }
}
