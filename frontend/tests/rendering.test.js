import test from "node:test";
import assert from "node:assert/strict";

import {
  aggregateFindings,
  escapeHtml,
  formatDateTime,
  formatNumber,
  formatSimilarity,
  getErrorMessage,
  renderHistoryRows,
  renderRecentFindings,
  renderRecentScans,
  renderScanResult,
} from "../js/app.js";
import { safeScan, sampleListItem, sampleResult } from "./helpers.js";

test("escapeHtml neutralizes all HTML-sensitive characters", () => {
  assert.equal(escapeHtml(`<script>alert("x")</script> & 'test'`), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;test&#39;");
  assert.equal(escapeHtml(null), "");
  assert.equal(escapeHtml(undefined), "");
  assert.equal(escapeHtml(0), "0");
});

test("formatNumber and formatDateTime handle valid and invalid values", () => {
  assert.equal(formatNumber(1250), "1,250");
  assert.equal(formatNumber(undefined), "0");
  assert.equal(formatNumber("not a number"), "0");
  assert.equal(formatDateTime(undefined), "Unknown time");
  assert.equal(formatDateTime("not-a-date"), "Unknown time");
  assert.match(formatDateTime("2026-12-17T12:00:00+00:00"), /2026/);
});

test("getErrorMessage prefers a real error message and falls back safely", () => {
  assert.equal(getErrorMessage(new Error("Backend is down.")), "Backend is down.");
  assert.equal(getErrorMessage({ message: "  " }), "Something went wrong. Please try again.");
  assert.equal(getErrorMessage(null), "Something went wrong. Please try again.");
});

test("renderScanResult shows every required result part", () => {
  const html = renderScanResult(sampleResult());
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /Submitted URL/);
  assert.match(text, /http:\/\/8\.8\.8\.8\/login/);
  assert.match(text, /Extracted domain/);
  assert.match(text, /Registered domain \(PSL\)/);
  assert.match(text, /Normalized URL/);
  assert.match(text, /Scan ID/);
  assert.match(text, /Scanned at/);
  assert.match(text, /Scan status/);
  assert.match(text, /Analysis explanation/);
  assert.match(text, /Extracted URL characteristics/);
  assert.match(text, /Detected characteristics/);
  assert.match(text, /IP-address host/);
  assert.match(text, /URL length/);
  assert.match(text, /20 characters/);
  assert.match(text, /Medium Risk/);
  assert.match(html, /class="score-value">35</);
  assert.match(text, /\+20 pts/);
  assert.match(text, /\+10 pts/);
  assert.match(text, /\+5 pts/);
  assert.match(text, /not a confirmed phishing verdict/);
  assert.match(text, /HTTPS alone does not mean a website is legitimate/);
  assert.match(html, /class="risk-meter-marker" style="left: 35%"/);
  assert.match(html, /risk-meter-low/);
  assert.match(html, /risk-meter-critical/);
  assert.equal((html.match(/class="finding-item/g) || []).length, 3);
  // Submitted URLs are rendered as text, never as links.
  assert.doesNotMatch(html, /<a\s/);
});

test("renderScanResult shows zero-point informational findings and the HTTPS caveat", () => {
  const html = renderScanResult(safeScan());
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /Low Risk/);
  assert.match(text, /HTTPS enabled/);
  assert.match(text, /\+0 pts/);
  assert.match(text, /HTTPS alone does not make a site legitimate/);
  assert.match(text, /No risk-scoring URL indicators were triggered/);
  assert.equal((html.match(/class="finding-item is-info"/g) || []).length, 1);
  assert.match(html, /style="left: 0%"/);
  assert.match(text, /IP-address host No/);
  assert.match(text, /HTTPS Yes/);
});

test("renderScanResult escapes hostile values from stored URLs and findings", () => {
  const hostile = sampleResult({
    submitted_url: 'https://example.com/?q=<img src=x onerror="alert(1)">',
    normalized_url: 'https://example.com/?q=<script>alert("x")</script>',
    hostname: "<b>bad.example</b>",
    risk_score: 80,
    risk_level: "critical",
    risk_label: "Critical Risk",
    findings: [
      {
        code: "xss",
        name: '<script>alert("finding")</script>',
        description: '<img src=x onerror="alert(2)"> & more',
        severity: "critical",
        contribution: 20,
      },
    ],
    explanation: "<svg onload=alert(3)>",
    disclaimer: "<b>disclaimer</b>",
  });

  const html = renderScanResult(hostile);

  assert.ok(!html.includes("<img"));
  assert.ok(!html.includes("<script>"));
  assert.ok(!html.includes("<svg onload"));
  assert.ok(!html.includes("<b>bad.example</b>"));
  assert.ok(!html.includes("<b>disclaimer</b>"));
  assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"));
  assert.ok(html.includes("&lt;script&gt;alert(&quot;finding&quot;)&lt;/script&gt;"));
  assert.ok(html.includes("&lt;svg onload=alert(3)&gt;"));
  assert.ok(html.includes("&lt;b&gt;disclaimer&lt;/b&gt;"));
  // The only SVG left is the static disclaimer icon rendered by the template.
  assert.equal((html.match(/<svg/g) || []).length, 1);
});

test("formatSimilarity renders a bounded percentage and a dash for missing values", () => {
  assert.equal(formatSimilarity(0.833), "83%");
  assert.equal(formatSimilarity(1), "100%");
  assert.equal(formatSimilarity(0), "0%");
  assert.equal(formatSimilarity(1.7), "100%");
  assert.equal(formatSimilarity(-2), "0%");
  assert.equal(formatSimilarity(null), "—");
  assert.equal(formatSimilarity(undefined), "—");
  assert.equal(formatSimilarity("not a number"), "—");
});

test("renderScanResult shows domain intelligence details for a look-alike finding", () => {
  const result = sampleResult({
    scan_id: 8,
    submitted_url: "https://paypa1.com/login",
    normalized_url: "https://paypa1.com/login",
    hostname: "paypa1.com",
    registered_domain: "paypa1.com",
    risk_score: 40,
    risk_level: "medium",
    risk_label: "Medium Risk",
    features: {
      ...sampleResult().features,
      hostname: "paypa1.com",
      submitted_hostname: "PaYPa1.com",
      unicode_hostname: "paypa1.com",
      registered_domain: "paypa1.com",
      effective_tld: "com",
      subdomains: [],
      is_ip_address: false,
      uses_https: true,
      suspicious_keywords: ["login"],
    },
    findings: [
      {
        code: "typosquatting_domain",
        name: "Typosquatting look-alike domain",
        description: "The registered domain uses a label close to PayPal. Similarity is not a probability of phishing.",
        severity: "high",
        contribution: 35,
        category: "typosquatting",
        detection_method: "number_substitution",
        evidence: { observed_label: "paypa1", matched_alias: "paypal", similarity: 0.833 },
        matched_brand: "paypal",
        matched_brand_name: "PayPal",
        expected_domain: "paypal.com",
        observed_domain: "paypa1.com",
        similarity: 0.833,
        confidence: "high",
      },
    ],
  });

  const html = renderScanResult(result);
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /Domain intelligence 1/);
  assert.match(text, /Protected brand detected PayPal/);
  assert.match(text, /Official domain paypal\.com/);
  assert.match(text, /Observed domain paypa1\.com/);
  assert.match(text, /Similarity 83%/);
  assert.match(text, /Detection category typosquatting/);
  assert.match(text, /Detection method number substitution/);
  assert.match(text, /Indicator severity high/);
  assert.match(text, /observed label paypa1/);
  assert.match(text, /PaYPa1\.com/);
  assert.match(html, /class="domain-card"/);
  assert.match(html, /class="evidence-list"/);
  assert.equal((html.match(/class="domain-card"/g) || []).length, 1);
  // Domain cards never turn URLs or domains into clickable links.
  assert.doesNotMatch(html, /<a\s/);
});

test("renderScanResult distinguishes critical indicator severity from a High overall risk band", () => {
  const html = renderScanResult(sampleResult({
    scan_id: 10,
    submitted_url: "https://раураl.com/",
    normalized_url: "https://xn--l-7sba6dbr.com/",
    hostname: "xn--l-7sba6dbr.com",
    submitted_hostname: "раураl.com",
    unicode_hostname: "раураl.com",
    registered_domain: "xn--l-7sba6dbr.com",
    risk_score: 60,
    risk_level: "high",
    risk_label: "High Risk",
    findings: [
      {
        code: "homograph_brand_impersonation",
        name: "Unicode homograph brand impersonation",
        description: "The Unicode label matches a protected brand.",
        severity: "critical",
        contribution: 60,
        category: "homograph",
        detection_method: "unicode_confusable_brand",
        matched_brand: "paypal",
        matched_brand_name: "PayPal",
        expected_domain: "paypal.com",
        observed_domain: "xn--l-7sba6dbr.com",
        similarity: 1,
        confidence: "high",
      },
    ],
  }));
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /60 \/100/);
  assert.match(text, /High Risk/);
  assert.match(text, /Indicator severity critical/);
  assert.match(text, /Indicator severity describes one finding\. The overall risk band describes the summed scan score\./);
});

test("renderScanResult shows an honest empty state when no domain finding exists", () => {
  const html = renderScanResult(sampleResult());
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /Domain intelligence 0/);
  assert.match(text, /No protected-brand or look-alike domain indicators were detected/);
  assert.equal((html.match(/class="domain-card"/g) || []).length, 0);
});

test("renderScanResult shows informational IDN and official-brand cards safely", () => {
  const html = renderScanResult(sampleResult({
    scan_id: 9,
    submitted_url: "https://example.com/",
    normalized_url: "https://example.com/",
    hostname: "example.com",
    registered_domain: "example.com",
    risk_score: 0,
    risk_level: "low",
    risk_label: "Low Risk",
    findings: [
      {
        code: "internationalized_domain",
        name: "Internationalized domain name (informational)",
        description: "Internationalized domains are normal for many languages.",
        severity: "info",
        contribution: 0,
        category: "idn",
        detection_method: "idn_informational",
        evidence: { punycode_labels: ["xn--bcher-kva"], unicode_hostname: "bücher.example" },
        observed_domain: "xn--bcher-kva.example",
      },
    ],
  }));
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  assert.match(text, /Domain intelligence 1/);
  assert.match(text, /Protected brand detected —/);
  assert.match(text, /Official domain —/);
  assert.match(text, /Observed domain xn--bcher-kva\.example/);
  assert.match(text, /Similarity —/);
  assert.match(text, /Detection category idn/);
  assert.match(text, /Indicator severity info/);
  assert.match(text, /bücher\.example/);
  assert.match(text, /\+0 pts/);
});

test("renderScanResult escapes hostile domain-intelligence fields and evidence", () => {
  const html = renderScanResult(sampleResult({
    findings: [
      {
        code: "typosquatting_domain",
        name: '<img src=x onerror="alert(1)">',
        description: '<script>alert("domain")</script>',
        severity: "high",
        contribution: 35,
        category: "typosquatting",
        detection_method: "<b>method</b>",
        evidence: {
          note: '<img src=x onerror="alert(2)">',
          nested: { value: '<svg onload=alert(3)>' },
          list: ['<script>alert(4)</script>'],
        },
        matched_brand: "<b>paypal</b>",
        matched_brand_name: '<img src=x onerror="alert(5)">',
        expected_domain: '<script>alert(6)</script>',
        observed_domain: '<svg onload=alert(7)>',
        similarity: 0.5,
      },
    ],
  }));

  assert.ok(!html.includes('<img src=x'));
  assert.ok(!html.includes('<script>'));
  assert.ok(!html.includes('<svg onload'));
  assert.ok(!html.includes('<b>paypal</b>'));
  assert.ok(!html.includes('<b>method</b>'));
  assert.ok(html.includes('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;'));
  assert.ok(html.includes('&lt;img src=x onerror=&quot;alert(2)&quot;&gt;'));
  assert.ok(html.includes('&lt;script&gt;alert(&quot;domain&quot;)&lt;/script&gt;'));
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  assert.match(text, /Similarity 50%/);
  assert.equal((html.match(/<svg/g) || []).length, 1);
});

test("renderScanResult tolerates missing optional fields", () => {
  const html = renderScanResult({
    submitted_url: "https://example.com/",
    risk_score: 0,
    risk_level: "low",
  });

  assert.match(html, /Low Risk/);
  assert.match(html, /No characteristics were returned/);
  assert.match(html, /Unknown time/);
  assert.match(html, /No risk-scoring|Phase 1 preliminary|Not a confirmed/i);
});

test("renderRecentScans shows an honest empty state or escaped rows", () => {
  assert.match(renderRecentScans([]), /No scans recorded yet/);
  assert.match(renderRecentScans(null), /No scans recorded yet/);

  const html = renderRecentScans([
    sampleListItem({ scan_id: 9, hostname: "xss.example", normalized_url: 'https://xss.example/?q="><img src=x>' }),
  ]);
  assert.match(html, /xss\.example/);
  assert.ok(!html.includes("<img"));
  assert.match(html, /data-inspect-scan="9"/);
  assert.match(html, /Medium Risk/);
  assert.match(html, /35<small>\/100<\/small>/);
});

test("renderRecentFindings leaves out informational findings and respects the limit", () => {
  const safe = sampleListItem(safeScan());
  const risky = sampleListItem(sampleResult());
  const empty = renderRecentFindings([safe]);
  assert.match(empty, /No risk findings yet/);

  const html = renderRecentFindings([safe, risky]);
  assert.doesNotMatch(html, /HTTPS enabled/);
  assert.match(html, /IP address used as hostname/);
  assert.match(html, /Unencrypted HTTP scheme/);
  assert.match(html, /Suspicious URL keywords/);
  assert.equal((html.match(/<tr>/g) || []).length, 3);

  const limited = renderRecentFindings([risky, risky], 2);
  assert.equal((limited.match(/<tr>/g) || []).length, 2);
});

test("renderHistoryRows renders rows, pagination-independent content, and query-aware empty state", () => {
  const noQuery = renderHistoryRows([]);
  assert.match(noQuery, /No scans found/);
  assert.match(noQuery, /Submit a URL in the URL Scanner/);

  const withQuery = renderHistoryRows([], '<b>"shop"</b>');
  assert.match(withQuery, /No saved scan matches/);
  assert.ok(withQuery.includes("&lt;b&gt;&quot;shop&quot;&lt;/b&gt;"));
  assert.ok(!withQuery.includes("<b>"));

  const rows = renderHistoryRows([sampleListItem({ scan_id: 77 })], "");
  assert.match(rows, /data-inspect-scan="77"/);
  assert.match(rows, /http:\/\/8\.8\.8\.8\/login/);
  assert.match(rows, /Medium Risk/);
  assert.match(rows, /3<\/span><span class="text-muted"> \/ 3/);
});

test("aggregateFindings groups by code, counts high-severity hits, and sorts by total points", () => {
  const first = sampleListItem({
    scan_id: 1,
    findings: [
      { code: "ip_address_hostname", name: "IP address used as hostname", description: "IP host.", severity: "high", contribution: 20 },
      { code: "suspicious_url_keywords", name: "Suspicious URL keywords", description: "One keyword.", severity: "low", contribution: 5 },
      { code: "https_enabled", name: "HTTPS enabled", description: "Info.", severity: "info", contribution: 0 },
    ],
  });
  const second = sampleListItem({
    scan_id: 2,
    findings: [
      { code: "ip_address_hostname", name: "IP address used as hostname", description: "IP host.", severity: "high", contribution: 20 },
      { code: "suspicious_url_keywords", name: "Suspicious URL keywords", description: "Three keywords.", severity: "high", contribution: 15 },
      { code: "url_length", name: "Unusually long URL", description: "Length.", severity: "medium", contribution: 10 },
    ],
  });

  const groups = aggregateFindings([first, second]);
  assert.deepEqual(groups.map((group) => group.code), [
    "ip_address_hostname",
    "suspicious_url_keywords",
    "url_length",
  ]);

  const ip = groups[0];
  assert.equal(ip.count, 2);
  assert.equal(ip.totalPoints, 40);
  assert.equal(ip.highCount, 2);
  assert.equal(ip.severity, "high");

  const keywords = groups[1];
  assert.equal(keywords.count, 2);
  assert.equal(keywords.totalPoints, 20);
  assert.equal(keywords.highCount, 1);
  assert.equal(keywords.severity, "high");
  assert.equal(keywords.description, "Three keywords.");

  const length = groups[2];
  assert.equal(length.count, 1);
  assert.equal(length.totalPoints, 10);
  assert.equal(length.highCount, 0);

  // Informational findings are never aggregated as risk findings.
  assert.equal(groups.some((group) => group.code === "https_enabled"), false);
  assert.deepEqual(aggregateFindings([]), []);
});
