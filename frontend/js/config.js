/*
 * Runtime configuration loaded before the app module.
 *
 * Leave apiBaseUrl empty to use the automatic default:
 *   - localhost / 127.0.0.1 -> http://<host>:8000/api  (local development)
 *   - any other host        -> /api                     (behind the nginx proxy)
 *
 * Set a full URL here only if the backend runs at a different address. If you
 * do, also add the frontend origin to CORS_ORIGINS on the backend.
 */
window.PHISHING_HUNTER_CONFIG = Object.freeze({
  apiBaseUrl: "",
});
