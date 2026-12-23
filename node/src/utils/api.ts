import axios from "axios";
import { ConfigManager } from "../core/config-manager.js";

export const API = "https://rafter.so/api/";

/**
 * The API base in effect right now.
 *
 * `RAFTER_API_URL`, read fresh on every call rather than cached at import
 * time, overrides the production default in `API`. This is how the test
 * suite points the CLI at a local, non-routable port instead of the live
 * backend — see `node/tests/env-isolation-setup.ts`. Production never sets
 * the var, so this is a no-op outside tests.
 *
 * Every request carries the API key, so the override must be https, or plain
 * http to a loopback host. Anything else is ignored with a warning. A remote
 * https override is honored with a one-time notice, since the key goes there.
 */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
let warnedApiOverride = false;

function resolveApiBase(): string {
  const override = process.env.RAFTER_API_URL;
  if (!override) return API;
  let url: URL | null = null;
  try { url = new URL(override); } catch { /* reported below */ }
  const loopback = url !== null && LOOPBACK_HOSTS.has(url.hostname);
  const allowed = url !== null && (url.protocol === "https:" || (url.protocol === "http:" && loopback));
  if (!loopback && !warnedApiOverride) {
    warnedApiOverride = true;
    console.error(allowed
      ? `rafter: RAFTER_API_URL is set; sending requests and your API key to ${url!.origin}`
      : `rafter: ignoring RAFTER_API_URL (must be https, or http to localhost); using ${API}`);
  }
  return allowed ? override : API;
}

/**
 * sable-2s6p — the HTTP client for every authenticated Rafter API call.
 *
 * `maxRedirects: 0` is the point of it. axios (via follow-redirects) replays
 * request headers on a redirect, and unlike `Authorization` the custom
 * `x-api-key` header is not stripped when the host changes. Since the API base
 * is user-settable (`--rafter-url`, self-hosted installs), a 302 from a
 * misconfigured or hostile endpoint would walk the caller's API key to another
 * host. Nothing in this CLI needs to follow a redirect, so none of them do.
 *
 * Use this for anything that sends `x-api-key`. Plain `axios` is fine for
 * user-supplied webhooks and other unauthenticated calls.
 */
export const apiClient = axios.create({
  maxRedirects: 0,
});

/**
 * A redirect target is attacker-controlled if the endpoint is. Header values
 * cannot contain CR/LF, but ESC is a legal byte, so an unsanitized Location can
 * emit ANSI sequences that rewrite the user's terminal. Strip anything
 * non-printable and cap the length.
 */
function safeForTerminal(value: unknown): string {
  if (typeof value !== "string") return "";
  // eslint-disable-next-line no-control-regex
  const printable = value.replace(/[\u0000-\u001f\u007f-\u009f]/g, "");
  return printable.length > 200 ? `${printable.slice(0, 200)}…` : printable;
}

// A refused redirect otherwise surfaces as a bare "Request failed with status
// code 302", which tells the user nothing about why. Name the cause.
apiClient.interceptors.response.use(undefined, (error: any) => {
  const status = error?.response?.status;
  if (status >= 300 && status < 400) {
    const target = safeForTerminal(error?.response?.headers?.location) || "another host";
    error.message =
      `The Rafter API redirected to ${target}, and Rafter does not follow redirects ` +
      `on authenticated requests — your API key would be sent to the redirect target. ` +
      `If you are pointing Rafter at a self-hosted instance, use its final URL.`;
  }
  return Promise.reject(error);
});

/** Join API with a path segment without producing a double slash, regardless of leading/trailing slashes on either side. */
export function apiUrl(path: string): string {
  return `${resolveApiBase().replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

// Exit codes
/**
 * Read timeout for short-lived API calls (status polls and the like), in ms.
 * Mirrors the read half of Python's `API_TIMEOUT_SHORT`.
 */
export const API_TIMEOUT_SHORT_MS = 30_000;

export const EXIT_SUCCESS = 0;
export const EXIT_GENERAL_ERROR = 1;
export const EXIT_SCAN_NOT_FOUND = 2;
export const EXIT_QUOTA_EXHAUSTED = 3;
export const EXIT_INSUFFICIENT_SCOPE = 4;
// sable-9ddf — a paid Plus scan was refused because approval is required and no
// explicit confirmation (--yes / RAFTER_CONFIRM=1 / interactive yes) was given.
export const EXIT_CONFIRMATION_REQUIRED = 5;
// sable-aytn — a commit/PR scan finished without covering every commit
// completely (a unit failed or was partial). Never read as clean in CI.
export const EXIT_INCOMPLETE = 6;

/**
 * Detect a 403 error from the API and print a helpful message.
 * Returns the appropriate exit code, or -1 if not a 403.
 */
export function handle403(e: any): number {
  if (!e || e.response?.status !== 403) return -1;
  const body = e.response?.data;
  if (typeof body === "object" && body?.scan_mode) {
    const mode = body.scan_mode;
    const limit = body.limit ?? "?";
    // The API sends `remaining`, not `used`; `used` is kept for older servers.
    const used =
      body.used ??
      (typeof body.limit === "number" && typeof body.remaining === "number"
        ? body.limit - body.remaining
        : limit);
    console.error(
      `Error: ${mode.charAt(0).toUpperCase() + mode.slice(1)} scan limit reached (${used}/${limit} used this billing period).\nUpgrade your plan or wait for your quota to reset.`
    );
    return EXIT_QUOTA_EXHAUSTED;
  }
  const msg = typeof body === "string" ? body : body?.error ?? "";
  if (msg.includes("scope")) {
    console.error(
      'Error: This API key only has read access.\nTo trigger scans, create a key with "Read & Scan" scope at https://rfrr.co/account'
    );
  } else {
    console.error(`Error: Forbidden (403) — ${msg || "access denied"}`);
  }
  return EXIT_INSUFFICIENT_SCOPE;
}

/** @deprecated Use handle403 instead */
export function handleScopeError(e: any): boolean {
  return handle403(e) >= 0;
}

const INVALID_KEY = "The API key contains characters that cannot be sent to the server. Check for a stray character where it is set.";

/**
 * Lowest precedence: a key persisted in the GLOBAL ~/.rafter/config.json via
 * `rafter agent config set backend.apiKey`. Read through load() (global only)
 * — loadWithPolicy() never merges backend.*, so a project-local .rafter.yml
 * can NOT inject a key that would redirect scans to another account.
 */
export function storedKey(): string | undefined {
  try {
    const stored = new ConfigManager().get("backend.apiKey");
    return typeof stored === "string" ? stored : undefined;
  } catch {
    return undefined; // Config unreadable: as if no key were stored.
  }
}

/** The API key without surrounding whitespace. Throws, without the key, when HTTP cannot carry it. */
export function usableKey(key: string | undefined): string | undefined {
  // Not trim(): it and Python's strip() disagree on what else is whitespace.
  const trimmed = key?.replace(/^[ \t\r\n\v\f]+|[ \t\r\n\v\f]+$/g, "");
  if (trimmed && /[^\t\x20-\x7e\x80-\xff]/.test(trimmed)) throw new Error(INVALID_KEY);
  return trimmed || undefined;
}

export function resolveKey(cliKey?: string): string {
  try {
    const key = usableKey(cliKey) ?? usableKey(process.env.RAFTER_API_KEY) ?? usableKey(storedKey());
    if (key) return key;
  } catch (e) {
    console.error((e as Error).message);
    process.exit(EXIT_GENERAL_ERROR);
  }
  console.error("No API key provided. Use --api-key, set RAFTER_API_KEY, or run 'rafter agent config set backend.apiKey <key>'");
  process.exit(EXIT_GENERAL_ERROR);
}

export function writePayload(data: any, fmt?: string, quiet?: boolean): number {
  const payload = fmt === "md" && data.markdown ? data.markdown : JSON.stringify(data, null, quiet ? 0 : 2);

  // Stream to stdout for pipelines
  process.stdout.write(payload);
  return EXIT_SUCCESS;
}
