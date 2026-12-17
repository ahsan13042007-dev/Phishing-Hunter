import test from "node:test";
import assert from "node:assert/strict";

import { ApiError, createApiClient, extractErrorMessage, resolveApiBase } from "../js/api.js";

function jsonResponse(status, data) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("resolveApiBase uses localhost:8000 for local development", () => {
  assert.equal(resolveApiBase({ location: { hostname: "localhost", protocol: "http:" } }), "http://localhost:8000/api");
  assert.equal(resolveApiBase({ location: { hostname: "127.0.0.1", protocol: "http:" } }), "http://127.0.0.1:8000/api");
});

test("resolveApiBase uses /api for remote hosts and honors a configured override", () => {
  assert.equal(resolveApiBase({ location: { hostname: "hunter.example.com", protocol: "https:" } }), "/api");
  assert.equal(
    resolveApiBase({
      location: { hostname: "hunter.example.com", protocol: "https:" },
      PHISHING_HUNTER_CONFIG: { apiBaseUrl: "https://api.hunter.example.com/v1///" },
    }),
    "https://api.hunter.example.com/v1",
  );
  assert.equal(
    resolveApiBase({
      location: { hostname: "localhost", protocol: "http:" },
      PHISHING_HUNTER_CONFIG: { apiBaseUrl: "/api" },
    }),
    "/api",
  );
});

test("extractErrorMessage reads normalized errors, raw strings, validation lists, and fallbacks", () => {
  assert.equal(extractErrorMessage({ detail: { code: "x", message: "Bad URL." } }, 400), "Bad URL.");
  assert.equal(extractErrorMessage({ detail: "Plain detail." }, 400), "Plain detail.");
  assert.equal(extractErrorMessage({ detail: [{ msg: "Field required." }] }, 422), "Field required.");
  assert.equal(extractErrorMessage(null, 500), "Request failed with HTTP status 500.");
  assert.equal(extractErrorMessage({ detail: { code: "x" } }, 502), "Request failed with HTTP status 502.");
});

test("API client sends the expected requests and returns parsed JSON", async () => {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init });
    if (url.endsWith("/scan")) {
      return jsonResponse(201, { scan_id: 1, risk_score: 35 });
    }
    if (url.includes("/scans?")) {
      return jsonResponse(200, { items: [], total: 0, page: 1, page_size: 10, total_pages: 0 });
    }
    if (url.endsWith("/health")) return jsonResponse(200, { status: "ok" });
    return jsonResponse(200, {});
  };
  const client = createApiClient({ baseUrl: "http://api.test/api/", fetchImpl, timeoutMs: 500 });

  const created = await client.scan("https://example.com/");
  assert.deepEqual(created, { scan_id: 1, risk_score: 35 });
  assert.equal(requests[0].url, "http://api.test/api/scan");
  assert.equal(requests[0].init.method, "POST");
  assert.equal(requests[0].init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(requests[0].init.body), { url: "https://example.com/" });
  assert.ok(requests[0].init.signal instanceof AbortSignal);

  await client.listScans({ page: 2, pageSize: 25, q: " example.org " });
  assert.equal(requests[1].url, "http://api.test/api/scans?page=2&page_size=25&q=example.org");
  await client.listScans({ page: 1, pageSize: 10, q: "   " });
  assert.equal(requests[2].url, "http://api.test/api/scans?page=1&page_size=10");
  await client.getScan(42);
  assert.equal(requests[3].url, "http://api.test/api/scans/42");
  await client.listScans({ q: "a/b?c" });
  assert.match(requests[4].url, /q=a%2Fb%3Fc/);
  await client.health();
  assert.equal(requests[5].url, "http://api.test/api/health");
});

test("API client converts an error response into ApiError with status, code, and message", async () => {
  const client = createApiClient({
    baseUrl: "http://api.test/api",
    fetchImpl: async () => jsonResponse(400, { detail: { code: "private_target_blocked", message: "Local addresses are not allowed." } }),
  });

  await assert.rejects(
    () => client.scan("http://127.0.0.1/"),
    (error) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.status, 400);
      assert.equal(error.code, "private_target_blocked");
      assert.equal(error.message, "Local addresses are not allowed.");
      return true;
    },
  );
});

test("API client handles non-JSON errors, empty responses, and network failures", async () => {
  const nonJson = createApiClient({
    baseUrl: "http://api.test/api",
    fetchImpl: async () => new Response("Bad gateway", { status: 502 }),
  });
  await assert.rejects(
    () => nonJson.health(),
    (error) => error instanceof ApiError && error.status === 502 && /502/.test(error.message),
  );

  const empty = createApiClient({
    baseUrl: "http://api.test/api",
    fetchImpl: async () => new Response("", { status: 200 }),
  });
  await assert.rejects(
    () => empty.health(),
    (error) => error instanceof ApiError && error.status === 200 && error.code === "invalid_response",
  );

  const offline = createApiClient({
    baseUrl: "http://api.test/api",
    fetchImpl: async () => {
      throw new TypeError("fetch failed");
    },
  });
  await assert.rejects(
    () => offline.stats(),
    (error) => error instanceof ApiError && error.code === "network_error" && /Cannot reach/.test(error.message),
  );
});

test("API client aborts a slow request and reports a timeout error", async () => {
  const client = createApiClient({
    baseUrl: "http://api.test/api",
    timeoutMs: 10,
    fetchImpl: (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => {
          const error = new Error("aborted");
          error.name = "AbortError";
          reject(error);
        });
      }),
  });

  await assert.rejects(
    () => client.health(),
    (error) => error instanceof ApiError && error.code === "timeout" && /timed out/.test(error.message),
  );
});
