/**
 * Small fetch wrapper for the Phishing Hunter API.
 * It adds JSON handling, request timeouts, and consistent error messages.
 */

export class ApiError extends Error {
  constructor(message, { status = 0, code = "request_failed" } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const DEFAULT_TIMEOUT_MS = 12_000;

/**
 * Resolve the API base URL from runtime config or the current page location.
 * @param {Window|undefined} win
 * @returns {string}
 */
export function resolveApiBase(win = typeof window !== "undefined" ? window : undefined) {
  const override = win?.PHISHING_HUNTER_CONFIG?.apiBaseUrl;
  if (typeof override === "string" && override.trim() !== "") {
    return override.trim().replace(/\/+$/, "");
  }

  const location = win?.location;
  if (location && LOCAL_HOSTS.has(location.hostname)) {
    // Local development: frontend on :8081, backend on :8000.
    return `http://${location.hostname}:8000/api`;
  }
  // Docker and same-origin deployments use the nginx /api proxy.
  return "/api";
}

/**
 * Pull a safe, readable message from an error response body.
 * @param {unknown} data
 * @param {number} status
 * @returns {string}
 */
export function extractErrorMessage(data, status) {
  const detail = data && typeof data === "object" ? data.detail : undefined;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    if (typeof detail.message === "string" && detail.message.trim() !== "") {
      return detail.message;
    }
  }
  if (typeof detail === "string" && detail.trim() !== "") {
    return detail;
  }
  if (Array.isArray(detail) && detail[0] && typeof detail[0].msg === "string") {
    return detail[0].msg;
  }
  return `Request failed with HTTP status ${status}.`;
}

function extractErrorCode(data) {
  const detail = data && typeof data === "object" ? data.detail : undefined;
  if (detail && typeof detail === "object" && !Array.isArray(detail) && typeof detail.code === "string") {
    return detail.code;
  }
  return "http_error";
}

/**
 * Create an API client.
 * @param {{ baseUrl?: string, fetchImpl?: typeof fetch, timeoutMs?: number, win?: Window }} options
 */
export function createApiClient(options = {}) {
  const win = options.win ?? (typeof window !== "undefined" ? window : undefined);
  const baseUrl = (options.baseUrl ?? resolveApiBase(win)).replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? (typeof fetch !== "undefined" ? fetch.bind(globalThis) : undefined);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  async function request(path, { method = "GET", body, signal } = {}) {
    if (!fetchImpl) {
      throw new ApiError("This browser cannot send API requests.", { code: "fetch_unavailable" });
    }

    const controller = new AbortController();
    let timedOut = false;
    const timeoutId = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const abortFromCaller = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", abortFromCaller, { once: true });
    }

    try {
      const response = await fetchImpl(`${baseUrl}${path}`, {
        method,
        headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      let data = null;
      const raw = await response.text();
      if (raw) {
        try {
          data = JSON.parse(raw);
        } catch {
          data = null;
        }
      }

      if (!response.ok) {
        throw new ApiError(extractErrorMessage(data, response.status), {
          status: response.status,
          code: extractErrorCode(data),
        });
      }
      if (data === null) {
        throw new ApiError("The server returned an empty or invalid response.", {
          status: response.status,
          code: "invalid_response",
        });
      }
      return data;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (timedOut) {
        throw new ApiError("The request timed out. Check that the backend is running and try again.", {
          status: 0,
          code: "timeout",
        });
      }
      throw new ApiError(
        "Cannot reach the Phishing Hunter API. Check that the backend is running and try again.",
        { status: 0, code: "network_error" },
      );
    } finally {
      clearTimeout(timeoutId);
      if (signal) signal.removeEventListener("abort", abortFromCaller);
    }
  }

  return {
    baseUrl,
    health: () => request("/health"),
    scan: (url) => request("/scan", { method: "POST", body: { url } }),
    listScans: ({ page = 1, pageSize = 10, q = "" } = {}) => {
      const params = new URLSearchParams();
      params.set("page", String(page));
      params.set("page_size", String(pageSize));
      if (typeof q === "string" && q.trim() !== "") params.set("q", q.trim());
      return request(`/scans?${params.toString()}`);
    },
    getScan: (scanId) => request(`/scans/${encodeURIComponent(String(scanId))}`),
    stats: () => request("/stats"),
  };
}

export const api = createApiClient();
