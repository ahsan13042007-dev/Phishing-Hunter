import test from "node:test";
import assert from "node:assert/strict";

import { ApiError } from "../js/api.js";
import {
  click,
  createFakeApi,
  mountApp,
  safeScan,
  sampleListItem,
  sampleResult,
  submitForm,
  waitFor,
} from "./helpers.js";

test("dashboard renders zero values and honest empty states with no scan records", async () => {
  const api = createFakeApi();
  const { document } = await mountApp({ apiClient: api });

  assert.equal(document.getElementById("statTotal").textContent, "0");
  assert.equal(document.getElementById("statSafe").textContent, "0");
  assert.equal(document.getElementById("statSuspicious").textContent, "0");
  assert.equal(document.getElementById("statHigh").textContent, "0");
  assert.equal(document.getElementById("distTotal").textContent, "0");
  assert.equal(document.getElementById("distLowCount").textContent, "0");
  assert.equal(document.getElementById("distCriticalCount").textContent, "0");
  assert.match(document.getElementById("distributionNote").textContent, /No scans recorded yet/);
  assert.match(document.getElementById("recentScansBody").textContent, /No scans recorded yet/);
  assert.match(document.getElementById("recentFindingsBody").textContent, /No risk findings yet/);
  assert.equal(document.getElementById("scanEmpty").hidden, false);
  assert.equal(document.getElementById("scanResult").hidden, true);
  assert.equal(document.getElementById("systemStatusText").textContent, "Systems operational");
  assert.ok(document.getElementById("systemStatus").classList.contains("status-ok"));
  assert.equal(document.querySelector(".sidebar-nav .nav-item.is-active").dataset.view, "overview");
  assert.equal(document.getElementById("view-overview").hidden, false);
  assert.equal(document.getElementById("view-history").hidden, true);
  assert.equal(document.getElementById("scannerCard").closest("[data-scanner-host]").dataset.scannerHost, "overview");
  assert.equal(api.calls.health, 1);
  assert.equal(api.calls.stats, 1);
  assert.equal(api.calls.listScans.length, 1);
  assert.deepEqual(api.calls.listScans[0], { page: 1, pageSize: 5 });
});

test("dashboard renders real stats, risk distribution, recent scans, and risk findings", async () => {
  const scans = [
    sampleListItem({ scan_id: 15, hostname: "critical.example", risk_score: 100, risk_level: "critical", risk_label: "Critical Risk" }),
    sampleListItem({ scan_id: 14, hostname: "high.example", risk_score: 65, risk_level: "high", risk_label: "High Risk" }),
    sampleListItem({ scan_id: 13, hostname: "medium.example", risk_score: 35, risk_level: "medium", risk_label: "Medium Risk" }),
    sampleListItem(safeScan({ scan_id: 12 })),
    sampleListItem(safeScan({ scan_id: 11, hostname: "safe2.example", submitted_url: "https://safe2.example/", normalized_url: "https://safe2.example/" })),
  ];
  const api = createFakeApi({ scans });
  const { document } = await mountApp({ apiClient: api });

  assert.equal(document.getElementById("statTotal").textContent, "5");
  assert.equal(document.getElementById("statSafe").textContent, "2");
  assert.equal(document.getElementById("statSuspicious").textContent, "1");
  assert.equal(document.getElementById("statHigh").textContent, "2");
  assert.equal(document.getElementById("distTotal").textContent, "5");
  assert.equal(document.getElementById("distLowCount").textContent, "2");
  assert.equal(document.getElementById("distMediumCount").textContent, "1");
  assert.equal(document.getElementById("distHighCount").textContent, "1");
  assert.equal(document.getElementById("distCriticalCount").textContent, "1");
  assert.equal(document.getElementById("distLowBar").style.width, "40%");
  assert.equal(document.getElementById("distMediumBar").style.width, "20%");
  assert.equal(document.getElementById("distHighBar").style.width, "20%");
  assert.equal(document.getElementById("distCriticalBar").style.width, "20%");
  assert.match(document.getElementById("distributionNote").textContent, /5 recorded scans/);

  const recentScans = document.getElementById("recentScansBody").textContent;
  assert.match(recentScans, /critical\.example/);
  assert.match(recentScans, /Critical Risk/);
  assert.match(recentScans, /High Risk/);
  assert.equal(document.querySelectorAll("#recentScansBody tr").length, 5);

  const recentFindings = document.getElementById("recentFindingsBody").textContent;
  assert.match(recentFindings, /IP address used as hostname/);
  assert.match(recentFindings, /\+20/);
  // Informational HTTPS records must not be shown as risk findings.
  assert.doesNotMatch(recentFindings, /HTTPS enabled/);
  assert.equal(document.querySelectorAll("#recentFindingsBody tr").length, 6);
});

test("empty URL submission is rejected in the browser without calling the API", async () => {
  const api = createFakeApi();
  const { document } = await mountApp({ apiClient: api });

  submitForm(document, "   ");

  assert.equal(api.calls.scan.length, 0);
  assert.equal(document.getElementById("urlError").hidden, false);
  assert.match(document.getElementById("urlError").textContent, /Enter a URL to scan/);
  assert.equal(document.getElementById("urlField").classList.contains("is-invalid"), true);
  assert.equal(document.getElementById("urlInput").getAttribute("aria-invalid"), "true");
  assert.equal(document.getElementById("scanLoading").hidden, true);
});

test("URL submission shows a loading state, then renders the saved result and refreshes data", async () => {
  let resolveScan;
  const pending = new Promise((resolve) => {
    resolveScan = resolve;
  });
  const api = createFakeApi({ scan: () => pending });
  const { document } = await mountApp({ apiClient: api });
  const statsCallsBefore = api.calls.stats;
  const recentCallsBefore = api.calls.listScans.length;

  submitForm(document, "  http://8.8.8.8/login  ");

  // Loading state is visible while the request is pending.
  assert.deepEqual(api.calls.scan, ["http://8.8.8.8/login"]);
  assert.equal(document.getElementById("scanLoading").hidden, false);
  assert.equal(document.getElementById("scanButton").disabled, true);
  assert.equal(document.getElementById("urlInput").disabled, true);
  assert.equal(document.getElementById("scanButton").classList.contains("is-loading"), true);
  assert.equal(document.getElementById("scanButtonLabel").textContent, "Scanning…");
  assert.equal(document.getElementById("scanEmpty").hidden, true);
  assert.equal(document.getElementById("scanResult").hidden, true);
  assert.equal(document.getElementById("scanForm").getAttribute("aria-busy"), "true");

  resolveScan(sampleResult());
  await pending;
  await waitFor(
    () => document.getElementById("scanLoading").hidden && !document.getElementById("scanButton").disabled,
  );

  assert.equal(document.getElementById("scanResult").hidden, false);
  assert.equal(document.getElementById("scanEmpty").hidden, true);
  assert.equal(document.getElementById("scanError").hidden, true);
  assert.equal(document.getElementById("scanButtonLabel").textContent, "Scan URL");
  assert.equal(document.getElementById("scanButton").classList.contains("is-loading"), false);
  assert.equal(document.getElementById("urlInput").disabled, false);
  assert.equal(document.getElementById("scanForm").getAttribute("aria-busy"), "false");

  const result = document.getElementById("scanResult");
  const text = result.textContent;
  assert.match(text, /http:\/\/8\.8\.8\.8\/login/);
  assert.match(text, /35/);
  assert.match(text, /Medium Risk/);
  assert.match(text, /8\.8\.8\.8/);
  assert.match(text, /Analysis explanation/);
  assert.match(text, /IP address used as hostname/);
  assert.match(text, /Unencrypted HTTP scheme/);
  assert.match(text, /Suspicious URL keywords/);
  assert.match(text, /\+20 pts/);
  assert.match(text, /\+10 pts/);
  assert.match(text, /\+5 pts/);
  assert.match(text, /HTTP is not encrypted|uses HTTP/);
  assert.match(text, /not a confirmed phishing verdict/);
  assert.match(text, /HTTPS alone does not mean a website is legitimate/);
  assert.equal(result.querySelectorAll(".finding-item").length, 3);
  assert.equal(result.querySelectorAll("a[href]").length, 0, "submitted URLs must not be clickable");
  assert.equal(result.querySelector(".score-value").textContent, "35");
  assert.ok(result.querySelector(".result-score").classList.contains("risk-medium"));

  // Dashboard data is refreshed after a successful scan.
  assert.ok(api.calls.stats > statsCallsBefore);
  assert.ok(api.calls.listScans.length > recentCallsBefore);
});

test("API errors are shown in the scanner and the form becomes usable again", async () => {
  const api = createFakeApi({
    scanError: new ApiError("Only http:// and https:// URLs are supported.", {
      status: 400,
      code: "unsupported_scheme",
    }),
  });
  const { document } = await mountApp({ apiClient: api });

  submitForm(document, "ftp://example.com/file");
  await waitFor(() => !document.getElementById("scanError").hidden);

  assert.equal(document.getElementById("scanLoading").hidden, true);
  assert.equal(document.getElementById("scanButton").disabled, false);
  assert.equal(document.getElementById("urlInput").disabled, false);
  assert.equal(document.getElementById("scanButtonLabel").textContent, "Scan URL");
  assert.equal(document.getElementById("scanError").textContent, "Only http:// and https:// URLs are supported.");
  assert.equal(document.getElementById("scanResult").hidden, true);
  assert.equal(document.getElementById("scanEmpty").hidden, true);
  assert.deepEqual(api.calls.scan, ["ftp://example.com/file"]);

  // Editing the URL clears the old server error and restores the empty state.
  const input = document.getElementById("urlInput");
  input.value = "https://example.com/";
  input.dispatchEvent(new document.defaultView.Event("input", { bubbles: true }));
  assert.equal(document.getElementById("scanError").hidden, true);
  assert.equal(document.getElementById("scanEmpty").hidden, false);
});

test("every sidebar item switches to a real view and the scanner card moves with it", async () => {
  const scans = [
    sampleListItem({ scan_id: 21, submitted_url: "http://8.8.8.8/login", normalized_url: "http://8.8.8.8/login", hostname: "8.8.8.8" }),
    sampleListItem(safeScan({ scan_id: 20 })),
  ];
  const api = createFakeApi({ scans });
  const { document, window } = await mountApp({ apiClient: api });
  const nav = (view) => document.querySelector(`.sidebar-nav [data-view="${view}"]`);
  const activeView = () => document.querySelector(".content > .view.is-active").dataset.view;

  click(nav("scanner"));
  assert.equal(activeView(), "scanner");
  assert.equal(document.title, "URL Scanner · Phishing Hunter");
  assert.equal(document.getElementById("pageTitle").textContent, "URL Scanner");
  assert.equal(document.getElementById("view-scanner").hidden, false);
  assert.equal(document.getElementById("scannerCard").closest("[data-scanner-host]").dataset.scannerHost, "scanner");
  assert.equal(nav("scanner").getAttribute("aria-current"), "page");
  assert.equal(nav("overview").hasAttribute("aria-current"), false);
  assert.equal(window.location.hash, "#/scanner");

  click(nav("threat-intel"));
  assert.equal(activeView(), "threat-intel");
  assert.equal(document.getElementById("pageTitle").textContent, "Threat Intelligence");
  assert.match(document.getElementById("view-threat-intel").textContent, /Threat intelligence feeds are not active/);
  assert.match(document.getElementById("view-threat-intel").textContent, /Later phase preview/);
  assert.match(document.getElementById("view-threat-intel").textContent, /Brand impersonation detection/);
  assert.match(document.getElementById("view-threat-intel").textContent, /Available · Phase 2A/);

  click(nav("history"));
  await waitFor(() => document.querySelectorAll("#historyBody [data-inspect-scan]").length === 2);
  assert.equal(activeView(), "history");
  assert.equal(document.getElementById("pageTitle").textContent, "Scan History");
  assert.match(document.getElementById("historySummary").textContent, /2 scans recorded/);
  assert.equal(document.getElementById("historyPageInfo").textContent, "Page 1 of 1");
  assert.equal(document.getElementById("historyPrev").disabled, true);
  assert.equal(document.getElementById("historyNext").disabled, true);
  assert.match(document.getElementById("historyBody").textContent, /http:\/\/8\.8\.8\.8\/login/);
  assert.match(document.getElementById("historyBody").textContent, /Medium Risk/);
  assert.deepEqual(api.calls.listScans.at(-1), { page: 1, pageSize: 10, q: "" });

  click(nav("findings"));
  await waitFor(() => /Based on 2 scans/.test(document.getElementById("findingsBasis").textContent));
  assert.equal(activeView(), "findings");
  assert.equal(document.getElementById("pageTitle").textContent, "Findings");
  assert.equal(document.getElementById("findingsTotal").textContent, "3");
  assert.equal(document.getElementById("findingsTypes").textContent, "3");
  assert.equal(document.getElementById("findingsHigh").textContent, "1");
  assert.match(document.getElementById("findingsBody").textContent, /IP address used as hostname/);
  assert.doesNotMatch(document.getElementById("findingsBody").textContent, /HTTPS enabled/);
  assert.match(document.getElementById("findingsBody").textContent, /\+20/);

  click(nav("settings"));
  await waitFor(() => document.getElementById("settingsHealth").textContent === "Connected");
  assert.equal(activeView(), "settings");
  assert.equal(document.getElementById("pageTitle").textContent, "Settings");
  assert.equal(document.getElementById("settingsApiBase").textContent, "http://localhost:8000/api");
  assert.equal(document.getElementById("settingsVersion").textContent, "v0.2.0");
  assert.match(document.getElementById("view-settings").textContent, /no user accounts or server-side profiles/i);

  click(nav("overview"));
  assert.equal(activeView(), "overview");
  assert.equal(document.getElementById("scannerCard").closest("[data-scanner-host]").dataset.scannerHost, "overview");
  assert.equal(document.getElementById("pageTitle").textContent, "Overview");
});

test("health check failure marks the system as unavailable instead of showing fake status", async () => {
  const api = createFakeApi({ healthError: new ApiError("Cannot reach the Phishing Hunter API.", { code: "network_error" }) });
  const { document } = await mountApp({ apiClient: api });

  assert.equal(document.getElementById("systemStatusText").textContent, "Backend unavailable");
  assert.ok(document.getElementById("systemStatus").classList.contains("status-down"));
  assert.equal(document.getElementById("systemStatus").classList.contains("status-ok"), false);

  click(document.querySelector('.sidebar-nav [data-view="settings"]'));
  await waitFor(() => document.getElementById("settingsHealth").textContent === "Unavailable");
  assert.equal(document.getElementById("settingsHealth").classList.contains("text-bad"), true);
});

test("history pagination requests the next page and updates the controls", async () => {
  const items = Array.from({ length: 12 }, (_, index) =>
    sampleListItem({ scan_id: index + 1, hostname: `host${index + 1}.example` }),
  );
  const api = createFakeApi({
    listScans: ({ page = 1, pageSize = 10, q = "" } = {}) => ({
      items: items.slice((page - 1) * pageSize, page * pageSize),
      total: items.length,
      page,
      page_size: pageSize,
      total_pages: Math.ceil(items.length / pageSize),
      query: q || null,
    }),
  });
  const { document } = await mountApp({ apiClient: api, hash: "#/history" });

  await waitFor(() => document.getElementById("historyPageInfo").textContent === "Page 1 of 2");
  assert.equal(document.querySelectorAll("#historyBody tr").length, 10);
  assert.equal(document.getElementById("historyPrev").disabled, true);
  assert.equal(document.getElementById("historyNext").disabled, false);

  click(document.getElementById("historyNext"));
  await waitFor(() => document.getElementById("historyPageInfo").textContent === "Page 2 of 2");
  assert.equal(document.querySelectorAll("#historyBody tr").length, 2);
  assert.equal(document.getElementById("historyPrev").disabled, false);
  assert.equal(document.getElementById("historyNext").disabled, true);
  assert.deepEqual(api.calls.listScans.at(-1), { page: 2, pageSize: 10, q: "" });

  click(document.getElementById("historyPrev"));
  await waitFor(() => document.getElementById("historyPageInfo").textContent === "Page 1 of 2");
  assert.equal(document.getElementById("historyPrev").disabled, true);
});

test("topbar search filters scan history and can be cleared", async () => {
  const scans = [
    sampleListItem({ scan_id: 31, submitted_url: "https://shop.example.org/login", normalized_url: "https://shop.example.org/login", hostname: "shop.example.org" }),
    sampleListItem(safeScan({ scan_id: 30, submitted_url: "https://example.com/", normalized_url: "https://example.com/", hostname: "example.com" })),
  ];
  const api = createFakeApi({ scans });
  const { document } = await mountApp({ apiClient: api });

  const input = document.getElementById("globalSearchInput");
  const form = document.getElementById("globalSearchForm");
  input.value = "shop";
  input.dispatchEvent(new document.defaultView.Event("input", { bubbles: true }));
  assert.equal(document.getElementById("searchClear").hidden, false);
  form.dispatchEvent(new document.defaultView.Event("submit", { bubbles: true, cancelable: true }));

  await waitFor(() => document.querySelector(".content > .view.is-active").dataset.view === "history");
  await waitFor(() => document.querySelectorAll("#historyBody [data-inspect-scan]").length === 1);
  assert.equal(document.getElementById("historyFilterBar").hidden, false);
  assert.equal(document.getElementById("historyFilterText").textContent, "shop");
  assert.match(document.getElementById("historySummary").textContent, /1 scan match/);
  assert.match(document.getElementById("historyBody").textContent, /shop\.example\.org/);
  assert.deepEqual(api.calls.listScans.at(-1), { page: 1, pageSize: 10, q: "shop" });

  click(document.getElementById("clearHistoryFilter"));
  await waitFor(() => document.querySelectorAll("#historyBody [data-inspect-scan]").length === 2);
  assert.equal(document.getElementById("historyFilterBar").hidden, true);
  assert.equal(input.value, "");
  assert.equal(document.getElementById("searchClear").hidden, true);
  assert.deepEqual(api.calls.listScans.at(-1), { page: 1, pageSize: 10, q: "" });
});

test("inspecting a history row loads scan detail into the URL Scanner view", async () => {
  const detail = sampleResult({ scan_id: 42, hostname: "kept.example", submitted_url: "https://kept.example/login", normalized_url: "https://kept.example/login" });
  const scans = [sampleListItem(detail)];
  const api = createFakeApi({ scans, getScan: async () => detail });
  const { document } = await mountApp({ apiClient: api });

  click(document.querySelector('.sidebar-nav [data-view="history"]'));
  await waitFor(() => document.querySelector("#historyBody [data-inspect-scan]"));
  click(document.querySelector("#historyBody [data-inspect-scan]"));

  await waitFor(() => document.querySelector(".content > .view.is-active").dataset.view === "scanner");
  await waitFor(() => !document.getElementById("scanResult").hidden);
  assert.deepEqual(api.calls.getScan, [42]);
  assert.equal(document.getElementById("scannerCard").closest("[data-scanner-host]").dataset.scannerHost, "scanner");
  assert.equal(document.getElementById("urlInput").value, "https://kept.example/login");
  assert.match(document.getElementById("scanResult").textContent, /kept\.example/);
  assert.equal(document.getElementById("scanLoading").hidden, true);
});

test("a failed history lookup shows an error toast and keeps the current view", async () => {
  const scans = [sampleListItem({ scan_id: 55 })];
  const api = createFakeApi({
    scans,
    getScanError: new ApiError("Scan 55 was not found.", { status: 404, code: "scan_not_found" }),
  });
  const { document } = await mountApp({ apiClient: api, toastDurationMs: 0 });

  click(document.querySelector('.sidebar-nav [data-view="history"]'));
  await waitFor(() => document.querySelector("#historyBody [data-inspect-scan]"));
  click(document.querySelector("#historyBody [data-inspect-scan]"));
  await waitFor(() => document.querySelector(".toast-error"));

  assert.equal(document.querySelector(".toast-error").textContent, "Scan 55 was not found.");
  assert.equal(document.querySelector(".content > .view.is-active").dataset.view, "history");
  assert.equal(document.getElementById("scanResult").hidden, true);
});

test("settings preferences are saved in storage and reset to defaults", async () => {
  const storage = new Map();
  const fakeStorage = {
    getItem: (key) => (storage.has(key) ? storage.get(key) : null),
    setItem: (key, value) => storage.set(key, String(value)),
    removeItem: (key) => storage.delete(key),
  };
  const { document, window } = await mountApp({ apiClient: createFakeApi(), storage: fakeStorage, toastDurationMs: 0 });

  const pageSize = document.getElementById("historyPageSize");
  pageSize.value = "25";
  pageSize.dispatchEvent(new window.Event("change", { bubbles: true }));
  assert.equal(storage.get("phishing-hunter.history-page-size"), "25");

  const motion = document.getElementById("reduceMotion");
  motion.checked = true;
  motion.dispatchEvent(new window.Event("change", { bubbles: true }));
  assert.equal(storage.get("phishing-hunter.reduce-motion"), "true");
  assert.equal(document.body.classList.contains("reduce-motion"), true);

  click(document.getElementById("clearPreferences"));
  assert.equal(storage.has("phishing-hunter.history-page-size"), false);
  assert.equal(storage.has("phishing-hunter.reduce-motion"), false);
  assert.equal(pageSize.value, "10");
  assert.equal(motion.checked, false);
  assert.equal(document.body.classList.contains("reduce-motion"), false);
});

test("a scan with a domain finding renders the domain-intelligence card in the scanner", async () => {
  const domainResult = sampleResult({
    scan_id: 77,
    submitted_url: "https://paypa1.com/",
    normalized_url: "https://paypa1.com/",
    hostname: "paypa1.com",
    registered_domain: "paypa1.com",
    risk_score: 35,
    risk_level: "medium",
    risk_label: "Medium Risk",
    findings: [
      {
        code: "typosquatting_domain",
        name: "Typosquatting look-alike domain",
        description: "The registered domain is close to the protected brand PayPal.",
        severity: "high",
        contribution: 35,
        category: "typosquatting",
        detection_method: "number_substitution",
        evidence: { observed_label: "paypa1", matched_alias: "paypal" },
        matched_brand: "paypal",
        matched_brand_name: "PayPal",
        expected_domain: "paypal.com",
        observed_domain: "paypa1.com",
        similarity: 0.833,
        confidence: "high",
      },
    ],
  });
  const api = createFakeApi({ scan: () => domainResult });
  const { document } = await mountApp({ apiClient: api });

  submitForm(document, "https://paypa1.com/");
  await waitFor(() => !document.getElementById("scanResult").hidden);

  const result = document.getElementById("scanResult");
  const text = result.textContent;
  assert.match(text, /Domain intelligence/);
  assert.match(text, /Protected brand detected/);
  assert.match(text, /PayPal/);
  assert.match(text, /Official domain/);
  assert.match(text, /paypal\.com/);
  assert.match(text, /Observed domain/);
  assert.match(text, /paypa1\.com/);
  assert.match(text, /Similarity/);
  assert.match(text, /83%/);
  assert.match(text, /Detection category/);
  assert.match(text, /typosquatting/);
  assert.match(text, /Detection method/);
  assert.match(text, /number substitution/);
  assert.match(text, /Indicator severity/);
  assert.match(text, /high/);
  assert.equal(result.querySelectorAll(".domain-card").length, 1);
  assert.ok(result.querySelectorAll(".evidence-list dt").length >= 2);
  assert.equal(result.querySelectorAll("a[href]").length, 0);
});

test("an older result payload without domain findings still renders safely", async () => {
  const legacy = safeScan({ scan_id: 78 });
  const api = createFakeApi({ scan: () => legacy });
  const { document } = await mountApp({ apiClient: api });

  submitForm(document, "https://example.com/");
  await waitFor(() => !document.getElementById("scanResult").hidden);

  const result = document.getElementById("scanResult");
  assert.match(result.textContent, /No protected-brand or look-alike domain indicators were detected/);
  assert.equal(result.querySelectorAll(".domain-card").length, 0);
  assert.match(result.textContent, /Low Risk/);
});
