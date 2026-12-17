/**
 * Test helpers: load the real index.html in jsdom and start the real app
 * controller with a fake API client and browser storage.
 */

import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";

const INDEX_HTML = readFileSync(new URL("../index.html", import.meta.url), "utf8");

process.env.PHISHING_HUNTER_TEST = "1";
globalThis.__PHISHING_HUNTER_DISABLE_AUTO_INIT__ = true;

export const EMPTY_STATS = Object.freeze({
  total_scans: 0,
  safe_urls: 0,
  suspicious_urls: 0,
  high_risk_urls: 0,
  risk_distribution: { low: 0, medium: 0, high: 0, critical: 0 },
  average_risk_score: 0,
  last_scan_at: null,
});

export const HEALTHY = Object.freeze({
  status: "ok",
  service: "Phishing Hunter API",
  version: "0.2.0",
  database: "connected",
  timestamp: "2026-12-17T12:00:00+00:00",
});

export function sampleResult(overrides = {}) {
  return {
    scan_id: 7,
    submitted_url: "http://8.8.8.8/login",
    normalized_url: "http://8.8.8.8/login",
    hostname: "8.8.8.8",
    registered_domain: "8.8.8.8",
    risk_score: 35,
    risk_level: "medium",
    risk_label: "Medium Risk",
    scan_status: "completed",
    findings: [
      {
        code: "ip_address_hostname",
        name: "IP address used as hostname",
        description: "The host is a public IP address instead of a domain name.",
        severity: "high",
        contribution: 20,
      },
      {
        code: "unencrypted_scheme",
        name: "Unencrypted HTTP scheme",
        description: "The URL uses HTTP, so data is not encrypted in transit.",
        severity: "medium",
        contribution: 10,
      },
      {
        code: "suspicious_url_keywords",
        name: "Suspicious URL keywords",
        description: "The URL contains 1 common lure term: 'login'.",
        severity: "low",
        contribution: 5,
      },
    ],
    explanation:
      "Preliminary risk score 35/100 (Medium Risk). Points came from these URL indicators. The URL was not visited. This is not a confirmed phishing verdict.",
    features: {
      hostname: "8.8.8.8",
      registered_domain: "8.8.8.8",
      url_length: 20,
      subdomain_count: 0,
      uses_https: false,
      is_ip_address: true,
      suspicious_characters: [],
      percent_encoding_count: 0,
      has_double_encoding: false,
      suspicious_keywords: ["login"],
      port: null,
      unusual_port: false,
      excessive_subdomain_depth: false,
    },
    disclaimer:
      "Offline heuristic score. It is not a confirmed phishing verdict. The URL was analyzed offline and was not visited. HTTPS alone does not mean a website is legitimate. A similarity score is not a probability of phishing.",
    created_at: "2026-12-17T12:00:00+00:00",
    ...overrides,
  };
}

export function sampleListItem(overrides = {}) {
  const result = sampleResult(overrides);
  const { explanation, disclaimer, features, registered_domain, ...rest } = result;
  void explanation;
  void disclaimer;
  void features;
  void registered_domain;
  return {
    ...rest,
    finding_count: result.findings.length,
    risk_finding_count: result.findings.filter((finding) => finding.contribution > 0).length,
    ...overrides,
  };
}

export function safeScan(overrides = {}) {
  return sampleResult({
    scan_id: 3,
    submitted_url: "https://example.com/",
    normalized_url: "https://example.com/",
    hostname: "example.com",
    registered_domain: "example.com",
    risk_score: 0,
    risk_level: "low",
    risk_label: "Low Risk",
    findings: [
      {
        code: "https_enabled",
        name: "HTTPS enabled",
        description: "HTTPS protects data in transit, but HTTPS alone does not make a site legitimate.",
        severity: "info",
        contribution: 0,
      },
    ],
    explanation:
      "Preliminary risk score 0/100 (Low Risk). No risk-scoring URL indicators were triggered. This is not a confirmed phishing verdict.",
    features: {
      hostname: "example.com",
      registered_domain: "example.com",
      url_length: 20,
      subdomain_count: 0,
      uses_https: true,
      is_ip_address: false,
      suspicious_characters: [],
      percent_encoding_count: 0,
      has_double_encoding: false,
      suspicious_keywords: [],
      port: null,
      unusual_port: false,
      excessive_subdomain_depth: false,
    },
    ...overrides,
  });
}

/**
 * Build a fake API client with the same method names as frontend/js/api.js.
 * Individual methods can be replaced for a test.
 */
export function createFakeApi(options = {}) {
  const scans = options.scans ? [...options.scans] : [];
  const calls = { health: 0, stats: 0, listScans: [], scan: [], getScan: [] };
  let nextId = options.nextId ?? 100;

  const api = {
    calls,
    scans,

    async health() {
      calls.health += 1;
      if (options.healthError) throw options.healthError;
      return { ...HEALTHY, ...(options.health || {}) };
    },

    async stats() {
      calls.stats += 1;
      if (options.statsError) throw options.statsError;
      if (options.stats) return options.stats;
      const total = scans.length;
      const distribution = { low: 0, medium: 0, high: 0, critical: 0 };
      let scoreSum = 0;
      for (const scan of scans) {
        if (distribution[scan.risk_level] !== undefined) distribution[scan.risk_level] += 1;
        scoreSum += Number(scan.risk_score) || 0;
      }
      return {
        total_scans: total,
        safe_urls: distribution.low,
        suspicious_urls: distribution.medium,
        high_risk_urls: distribution.high + distribution.critical,
        risk_distribution: distribution,
        average_risk_score: total ? Math.round((scoreSum / total) * 10) / 10 : 0,
        last_scan_at: total ? scans[0].created_at : null,
      };
    },

    async listScans(params = {}) {
      calls.listScans.push({ ...params });
      if (options.listError) throw options.listError;
      if (options.listScans) return options.listScans(params);

      const page = Math.max(1, Number(params.page) || 1);
      const pageSize = Math.max(1, Number(params.pageSize) || 10);
      const query = String(params.q || "").trim().toLowerCase();
      const filtered = query
        ? scans.filter((scan) =>
            [scan.submitted_url, scan.normalized_url, scan.hostname].some((value) =>
              String(value || "").toLowerCase().includes(query),
            ),
          )
        : scans;
      const start = (page - 1) * pageSize;
      return {
        items: filtered.slice(start, start + pageSize),
        total: filtered.length,
        page,
        page_size: pageSize,
        total_pages: filtered.length ? Math.ceil(filtered.length / pageSize) : 0,
        query: query || null,
      };
    },

    async scan(url) {
      calls.scan.push(url);
      if (options.scanError) throw options.scanError;
      if (options.scan) return options.scan(url);
      return sampleResult({
        scan_id: nextId++,
        submitted_url: url,
        normalized_url: url,
        hostname: new URL(url).hostname,
      });
    },

    async getScan(scanId) {
      calls.getScan.push(scanId);
      if (options.getScanError) throw options.getScanError;
      if (options.getScan) return options.getScan(scanId);
      return scans.find((scan) => scan.scan_id === scanId) || sampleResult({ scan_id: scanId });
    },
  };

  return api;
}

/**
 * Mount the real dashboard in jsdom.
 */
export async function mountApp({ apiClient, hash = "", storage, toastDurationMs = 0 } = {}) {
  const dom = new JSDOM(INDEX_HTML, {
    url: `http://localhost:8081/${hash}`,
    runScripts: "outside-only",
  });
  const { initApp } = await import("../js/app.js");
  const api = apiClient || createFakeApi();
  const app = initApp({
    document: dom.window.document,
    window: dom.window,
    apiClient: api,
    storage: storage !== undefined ? storage : dom.window.localStorage,
    toastDurationMs,
  });
  await app.ready;
  return { dom, window: dom.window, document: dom.window.document, app, api };
}

export async function waitFor(predicate, { timeoutMs = 1500, intervalMs = 5 } = {}) {
  const start = Date.now();
  for (;;) {
    if (predicate()) return;
    if (Date.now() - start > timeoutMs) {
      throw new Error("Timed out while waiting for a UI condition.");
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

export function submitForm(document, value) {
  const input = document.getElementById("urlInput");
  input.value = value;
  const form = document.getElementById("scanForm");
  form.dispatchEvent(new document.defaultView.Event("submit", { bubbles: true, cancelable: true }));
}

export function click(element) {
  element.dispatchEvent(new element.ownerDocument.defaultView.MouseEvent("click", { bubbles: true, cancelable: true }));
}
