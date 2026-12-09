/**
 * OAuth 2.1 authorization server: metadata, authorize (login + consent), token, revoke.
 * S256 PKCE only, exact redirect_uri matching, hashed single-use codes, rotating refresh tokens.
 */
import { createHmac } from "node:crypto";
import { getAdminUserByUsernameOrEmail, type AdminUserRow } from "../db/admin-users.repo.ts";
import {
  MAX_ACTIVE_TOKENS_PER_CLIENT,
  consumeAuthCode,
  countActiveTokensForClient,
  getAuthCodeByHash,
  getClient,
  getTokenByHash,
  insertAuthCode,
  insertToken,
  insertTokenPair,
  maybeSweepExpiredOAuthRows,
  revokeTokenFamily,
  rotateRefreshToken,
  DeadlockExhausted,
  type OAuthClientRow,
  type RefreshRotation,
} from "../db/oauth.repo.ts";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  AUTH_CODE_TTL_SECONDS,
  INTERNAL_API_SECRET,
  MCP_RESOURCE_URL,
  OAUTH_ERROR_REDIRECT_ORIGINS,
  PUBLIC_BASE_URL,
  REFRESH_TOKEN_TTL_SECONDS,
  TRUSTED_PROXIES,
  isLoopbackOrigin,
} from "../env.ts";
import { closeSessionsForClient } from "../mcp/transport.ts";
import { resolveClientAddress } from "./client-ip.ts";
import { constantTimeEqual, newUuid, randomToken, sha256Hex } from "./hashing.ts";
import { authorizationServerMetadata, protectedResourceMetadata, SUPPORTED_SCOPES } from "./metadata.ts";
import { isPkceMethodSupported, validCodeChallenge, verifyPkceS256 } from "./pkce.ts";

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };
const CSRF_MAX_AGE_MS = 10 * 60_000;
/** RFC 7617 protection space for the token and revocation endpoints. */
const CLIENT_REALM = "acw-relay";

/** Hard ceiling for OAuth form/JSON bodies (AUD-V15-H04). */
export const MAX_OAUTH_BODY_BYTES = 64 * 1024;
/** Maximum byte length accepted for password or client_secret before Argon2id (AUD-V15-H04). */
export const MAX_SECRET_INPUT_BYTES = 1024;
/** Uniform error_description for every client authentication failure (AUD-V15-M04). */
export const INVALID_CLIENT_DESCRIPTION = "invalid client credentials";
/** Bound parallel Argon2id verifications (~64 MiB each) so a burst cannot OOM-kill the 512 MiB relay (AUD-V15-H04). */
export const MAX_CONCURRENT_HASH_VERIFIES = 2;
export const MAX_QUEUED_HASH_VERIFIES = 4;

/**
 * Argon2id hash of a random value nobody holds. The unknown-username and unknown-client paths
 * verify against it so they cost exactly one hash, like a real check: an early return would make
 * response time an existence oracle (AUD-M16).
 */
const DUMMY_PASSWORD_HASH =
  "$argon2id$v=19$m=65536,t=2,p=1$D/UXtPlfGj9aqwcJyCuuVYvq4mhlJFX+5QAZct0T9r0$XAJWbjhoXvsgKTqYoHxhlSzaGjSmYhbiNuw157wpoqQ";

export class HashLimiterBusyError extends Error {
  constructor() {
    super("password verification concurrency limit exceeded");
    this.name = "HashLimiterBusyError";
  }
}

export interface HashSemaphore {
  run<T>(task: () => Promise<T>): Promise<T>;
  stats(): { active: number; queued: number };
}

/**
 * In-process concurrency semaphore with a small bounded queue (AUD-V15-H04). Transfers active
 * slots directly to the next queued waiter so concurrent arrivals can never overshoot `maxConcurrent`.
 */
export function createHashSemaphore(
  maxConcurrent = MAX_CONCURRENT_HASH_VERIFIES,
  maxQueued = MAX_QUEUED_HASH_VERIFIES,
): HashSemaphore {
  const limit = Math.max(1, Math.floor(maxConcurrent));
  const queueCap = Math.max(0, Math.floor(maxQueued));
  let active = 0;
  const queue: Array<() => void> = [];

  const release = (): void => {
    const next = queue.shift();
    if (next) {
      next();
    } else {
      active -= 1;
    }
  };

  return {
    async run<T>(task: () => Promise<T>): Promise<T> {
      if (active >= limit) {
        if (queue.length >= queueCap) throw new HashLimiterBusyError();
        await new Promise<void>((resolve) => queue.push(resolve));
      } else {
        active += 1;
      }
      try {
        return await task();
      } finally {
        release();
      }
    },
    stats() {
      return { active, queued: queue.length };
    },
  };
}

const hashSemaphore = createHashSemaphore();

/**
 * Shared relay-wide Argon2id verification gate (AUD-V15-H04): used by both OAuth endpoints and
 * `/ws/agent` upgrades so concurrent requests across all entrypoints never exceed the 512 MiB
 * container's memory budget.
 */
export async function verifyPasswordHash(
  candidate: string,
  hash: string,
  semaphore: HashSemaphore = hashSemaphore,
): Promise<boolean> {
  if (Buffer.byteLength(candidate, "utf8") > MAX_SECRET_INPUT_BYTES) return false;
  return semaphore.run(async () => {
    try {
      return await Bun.password.verify(candidate, hash);
    } catch {
      return false;
    }
  });
}

function hashBusyOAuthResponse(): Response {
  return oauthError("temporarily_unavailable", "authentication service is busy, retry shortly", 503, {
    "retry-after": "1",
  });
}

function json(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...extraHeaders } });
}

function oauthError(
  error: string,
  description: string,
  status = 400,
  extraHeaders: Record<string, string> = {},
): Response {
  return json({ error, error_description: description }, status, extraHeaders);
}

// ---------------------------------------------------------------- rate limiting

const buckets = new Map<string, { count: number; resetAt: number }>();
const MAX_BUCKETS = 10_000;

/**
 * The throttle key. The address comes from the socket peer unless that peer is a configured
 * trusted proxy, so a client-supplied X-Forwarded-For can never rotate its own bucket.
 */
export function clientKey(
  scope: string,
  peer: string,
  forwardedFor: string | null,
  trusted: ReadonlySet<string> = TRUSTED_PROXIES,
): string {
  return `${scope}:${resolveClientAddress(peer, forwardedFor, trusted)}`;
}

/** Evicts expired buckets, then the oldest insertion, so the table can never grow unbounded. */
function makeRoom(now: number): void {
  for (const [key, bucket] of buckets) {
    if (buckets.size < MAX_BUCKETS) return;
    // Map iteration is insertion order, so stop at the first bucket that is still live.
    if (bucket.resetAt > now) break;
    buckets.delete(key);
  }
  while (buckets.size >= MAX_BUCKETS) {
    const oldest = buckets.keys().next();
    if (oldest.done) return;
    buckets.delete(oldest.value);
  }
}

export function isRateLimited(key: string, limit: number, windowMs = 60_000, now = Date.now()): boolean {
  if (buckets.size >= MAX_BUCKETS) makeRoom(now);
  const bucket = buckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    // Re-inserting keeps Map order tracking the reset time for makeRoom's eviction order.
    buckets.delete(key);
    buckets.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }
  bucket.count += 1;
  return bucket.count > limit;
}

/** Test hook: the bucket table is bounded by MAX_BUCKETS. */
export function rateLimitBucketCount(): number {
  return buckets.size;
}

/** Per-username authorize POST throttle parameters (AUD-V20-M05). */
export const AUTHORIZE_USER_RATE_LIMIT = 10;
export const AUTHORIZE_USER_RATE_WINDOW_MS = 5 * 60_000;

/**
 * Normalises a submitted username into a canonical rate-limit key so Unicode compatibility forms,
 * combining accents or letter-case variants cannot bypass per-username throttling (AUD-V20-M05).
 */
export function normalizeUsernameThrottleKey(username: string): string {
  return username
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .trim()
    .toLowerCase()
    .slice(0, 256);
}

/**
 * Accent-insensitive guard for MySQL utf8mb4_0900_ai_ci lookups: requires an exact case-folded
 * match against either the stored username or stored email address.
 */
export function matchesOAuthLoginIdentifier(
  user: Pick<AdminUserRow, "username" | "email">,
  submitted: string,
): boolean {
  const submittedLower = submitted.trim().toLowerCase();
  if (submittedLower === "") return false;
  return (
    user.username.toLowerCase() === submittedLower ||
    (user.email !== null && user.email.toLowerCase() === submittedLower)
  );
}

// ---------------------------------------------------------------- validation helpers

/** Exact string equality only: any normalisation would let a prefix/suffix/trailing-slash slip through. */
export function isRedirectUriAllowed(redirectUri: unknown, registered: readonly string[]): boolean {
  if (typeof redirectUri !== "string" || redirectUri === "") return false;
  return registered.some((candidate) => constantTimeEqual(candidate, redirectUri));
}

function acceptedResource(value: string | null): string | null | undefined {
  if (value === null || value === "") return null;
  // RFC 8707 resource indicator: only our own MCP endpoint (or its origin) may be bound.
  if (value === MCP_RESOURCE_URL || value === PUBLIC_BASE_URL) return MCP_RESOURCE_URL;
  return undefined;
}

/**
 * The scope the request may actually receive. `null` means the client asked for something it may
 * not have and the caller answers invalid_scope: an all-unknown request must never widen to the
 * whole catalogue. An absent scope still means the client's registered catalogue (or
 * SUPPORTED_SCOPES when it registered none), which is the widening the consent screen advertises.
 */
export function requestedScope(raw: string | null, allowed: string[]): string | null {
  const catalogue = allowed.length > 0 ? allowed : SUPPORTED_SCOPES;
  if (!raw) return catalogue.join(" ");
  const wanted = raw.split(/\s+/).filter(Boolean);
  if (wanted.length === 0) return catalogue.join(" ");
  // Unknown scopes are dropped rather than granted, so the result can only be narrower.
  const granted = [...new Set(wanted.filter((scope) => catalogue.includes(scope)))];
  return granted.length > 0 ? granted.join(" ") : null;
}

// ---------------------------------------------------------------- CSRF (consent form)

/** Consent CSRF key. Fail closed: a published fallback would let anyone forge the form token. */
export function csrfSecret(secret: string | undefined = INTERNAL_API_SECRET): string {
  if (!secret) throw new Error("INTERNAL_API_SECRET is required to issue consent CSRF tokens");
  return secret;
}

/** Every parameter the consent POST will act on. The token covers all of them plus the cookie. */
export interface ConsentBinding {
  clientId: string;
  redirectUri: string;
  scope: string;
  resource: string | null;
  state: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  responseType: string;
}

/** Browser-binding cookie: unguessable, HttpOnly, Lax, scoped to the authorize endpoint. */
const CONSENT_COOKIE = "acw_consent";
const CONSENT_COOKIE_RE = /^[A-Za-z0-9_-]{43}$/;

export function newConsentCookie(): string {
  return randomToken(32);
}

export function consentCookieHeader(value: string): string {
  // Secure only when the relay is actually served over TLS: a Secure cookie on the documented
  // http://127.0.0.1:8120 dev base URL would never come back and the consent would always fail.
  const secure = PUBLIC_BASE_URL.startsWith("https://") ? "; Secure" : "";
  return `${CONSENT_COOKIE}=${value}; Path=/oauth/authorize; HttpOnly; SameSite=Lax; Max-Age=${CSRF_MAX_AGE_MS / 1000}${secure}`;
}

/** Clears the consent cookie after a terminal Approve or Deny POST (AUD-V15-L08). */
export function clearConsentCookieHeader(): string {
  const secure = PUBLIC_BASE_URL.startsWith("https://") ? "; Secure" : "";
  return `${CONSENT_COOKIE}=; Path=/oauth/authorize; HttpOnly; SameSite=Lax; Max-Age=0${secure}`;
}

export function consentCookieFrom(header: string | null): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const equals = part.indexOf("=");
    if (equals < 0) continue;
    if (part.slice(0, equals).trim() !== CONSENT_COOKIE) continue;
    const value = part.slice(equals + 1).trim();
    return CONSENT_COOKIE_RE.test(value) ? value : null;
  }
  return null;
}

/**
 * JSON, not a delimiter join: a newline smuggled into `state` must not be able to shift fields and
 * make one binding's signature verify another. The field order is fixed.
 */
function consentPayload(binding: ConsentBinding, cookie: string, issuedAt: number): string {
  return JSON.stringify([
    binding.clientId,
    binding.redirectUri,
    binding.scope,
    binding.resource,
    binding.state,
    binding.codeChallenge,
    binding.codeChallengeMethod,
    binding.responseType,
    cookie,
    issuedAt,
  ]);
}

export function consentCsrfToken(binding: ConsentBinding, cookie: string, issuedAt = Date.now()): string {
  const mac = createHmac("sha256", csrfSecret())
    .update(consentPayload(binding, cookie, issuedAt))
    .digest("base64url");
  return `${issuedAt}.${mac}`;
}

/**
 * The cookie value is part of the MAC input, so a missing, foreign or stale cookie fails the
 * constant-time compare below: there is no second plaintext comparison of it to get wrong.
 */
export function verifyConsentCsrfToken(
  token: string | null,
  binding: ConsentBinding,
  cookie: string | null,
  now = Date.now(),
): boolean {
  if (!token || !cookie) return false;
  const split = token.indexOf(".");
  if (split <= 0) return false;
  const issuedAt = Number(token.slice(0, split));
  if (!Number.isFinite(issuedAt)) return false;
  if (now - issuedAt > CSRF_MAX_AGE_MS || issuedAt - now > CSRF_MAX_AGE_MS) return false;
  return constantTimeEqual(consentCsrfToken(binding, cookie, issuedAt), token);
}

// ---------------------------------------------------------------- HTML

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}

export interface AuthorizeParams {
  client: OAuthClientRow;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  resource: string | null;
  scope: string;
  responseType: string;
}

/** The signed view of a consent: everything the POST will act on, and nothing else. */
function consentBindingOf(params: AuthorizeParams): ConsentBinding {
  return {
    clientId: params.client.clientId,
    redirectUri: params.redirectUri,
    scope: params.scope,
    resource: params.resource,
    state: params.state,
    codeChallenge: params.codeChallenge,
    codeChallengeMethod: "S256",
    responseType: params.responseType,
  };
}

function hiddenFields(params: AuthorizeParams, csrf: string): string {
  const fields: Array<[string, string | null]> = [
    // Without this the POST handler rejects every Approve and Deny with response_type must be code.
    ["response_type", params.responseType],
    ["client_id", params.client.clientId],
    ["redirect_uri", params.redirectUri],
    ["state", params.state],
    ["code_challenge", params.codeChallenge],
    ["code_challenge_method", "S256"],
    ["resource", params.resource],
    ["scope", params.scope],
    ["csrf", csrf],
  ];
  return fields
    .filter(([, value]) => value !== null && value !== "")
    .map(([name, value]) => `<input type="hidden" name="${name}" value="${escapeHtml(String(value))}">`)
    .join("\n");
}

function pageCsp(formAction: string): string {
  return `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; base-uri 'none'; frame-ancestors 'none'`;
}

/**
 * Origin of an already-validated redirect_uri, or null when none can be derived. The browser
 * matches form-action as scheme + host + port, so the origin is exactly the source to allow.
 */
export function redirectOrigin(redirectUri: string | null): string | null {
  if (!redirectUri) return null;
  try {
    const origin = new URL(redirectUri).origin;
    // "null" is the opaque origin of data:/blob: URLs; nothing but http(s) belongs in a CSP.
    return /^https?:\/\/[^\s/]+$/.test(origin) ? origin : null;
  } catch {
    return null;
  }
}

/**
 * Consent pages need exactly one extra form-action source.
 *
 * The consent form only ever posts to itself (handoffPage hands the code back on a follow-up page),
 * so 'self' alone would be enough; the validated redirect origin stays listed as a second line of
 * defence for any agent that still follows the POST's redirect. form-action does not fall back to
 * default-src, so the source must be listed explicitly. The value is the origin of a redirect_uri
 * that already matched a registered client URI, never caller input.
 */
export function consentCsp(redirectUri: string | null): string {
  const origin = redirectOrigin(redirectUri);
  return pageCsp(origin === null ? "'self'" : `'self' ${origin}`);
}

function htmlPage(title: string, body: string, status = 200, headers: Record<string, string> = {}): Response {
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0f1115;
         font: 15px/1.5 ui-sans-serif, system-ui, sans-serif; color: #e6e8ec; }
  main { width: min(34rem, calc(100vw - 2rem)); background: #161a22; border: 1px solid #242a35;
         border-radius: 14px; padding: 1.75rem; box-shadow: 0 18px 40px rgba(0,0,0,.45); }
  h1 { margin: 0 0 .35rem; font-size: 1.2rem; }
  p { margin: .25rem 0 1rem; color: #9aa4b2; font-size: .9rem; }
  dl { margin: 0 0 1.25rem; display: grid; grid-template-columns: 6.5rem 1fr; gap: .35rem .75rem; font-size: .85rem; }
  dt { color: #7f8a99; }
  dd { margin: 0; word-break: break-all; }
  label { display: block; margin: .75rem 0 .25rem; font-size: .8rem; color: #9aa4b2; }
  input[type=text], input[type=password] { width: 100%; box-sizing: border-box; padding: .6rem .7rem;
         border-radius: 9px; border: 1px solid #2c3442; background: #0f131a; color: inherit; font: inherit; }
  .actions { display: flex; gap: .6rem; margin-top: 1.25rem; }
  button { flex: 1; padding: .65rem 1rem; border-radius: 9px; border: 1px solid transparent;
           font: inherit; font-weight: 600; cursor: pointer; }
  button[value=approve] { background: #2f6feb; color: #fff; }
  button[value=reject] { background: #232a35; color: #d5dae2; border-color: #333c4b; }
  .error { background: #3a1a1e; border: 1px solid #682f37; color: #ffb3be; padding: .6rem .75rem;
           border-radius: 9px; font-size: .85rem; margin-bottom: 1rem; }
  code { background: #0f131a; padding: .1rem .3rem; border-radius: 5px; font-size: .85em; }
</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "content-security-policy": pageCsp("'self'"),
      ...headers,
    },
  });
}

export interface SafeErrorRedirectInput {
  redirectUri: string | null;
  errorCode: string;
  errorDescription: string;
  state: string | null;
  clientRegisteredRedirect: boolean;
  origins?: ReadonlySet<string>;
}

/** Portless loopback origin (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) for allowlist matching. */
function loopbackOriginWithoutPort(target: URL): string {
  const host = target.hostname === "::1" ? "[::1]" : target.hostname;
  return `http://${host}`;
}

function hasDisallowedUrlParts(raw: string, parsed: URL): boolean {
  return (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.hash !== "" ||
    raw.includes("#")
  );
}

/**
 * Where an authorize error may be sent back to, or null when nothing is trusted. A redirect_uri that
 * already matched the client's registration is the RFC 6749 error path and is followed as-is (still
 * forbidding non-HTTP(S) schemes, userinfo and fragments); the unregistered case is the
 * deleted-or-unknown client, where every target — including loopback HTTP — must be authorised by
 * `OAUTH_ERROR_REDIRECT_ORIGINS` (AUD-V15-M03, AUD-V15-L08).
 */
export function buildSafeErrorRedirectUrl(input: SafeErrorRedirectInput): string | null {
  if (!input.redirectUri) return null;
  let target: URL;
  try {
    target = new URL(input.redirectUri);
  } catch {
    return null;
  }
  // javascript:, data: and file: are never a return target, registered or not.
  if (target.protocol !== "https:" && target.protocol !== "http:") return null;
  // RFC 6749 §3.1.2 forbids fragments; embedded credentials (user:pass@) are a phishing vector (AUD-V15-L08).
  if (hasDisallowedUrlParts(input.redirectUri, target)) return null;
  if (!input.clientRegisteredRedirect) {
    const allowed = input.origins ?? OAUTH_ERROR_REDIRECT_ORIGINS;
    if (target.protocol === "https:") {
      if (!allowed.has(target.origin)) return null;
    } else if (isLoopbackOrigin(target.origin)) {
      // Loopback callbacks use ephemeral ports (RFC 8252), so a portless loopback entry in the
      // allowlist covers any port on that host while an empty allowlist still fails closed (AUD-V15-M03).
      if (!allowed.has(target.origin) && !allowed.has(loopbackOriginWithoutPort(target))) {
        return null;
      }
    } else {
      return null;
    }
  }
  target.searchParams.set("error", input.errorCode);
  target.searchParams.set("error_description", input.errorDescription);
  if (input.state !== null && input.state !== "") target.searchParams.set("state", input.state);
  return target.toString();
}

/** Seconds the countdown waits before handing the browser back to the client. */
export const ERROR_REDIRECT_SECONDS = 5;

function parseSafeHttpRedirect(raw: string): URL | null {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
  if (hasDisallowedUrlParts(raw, parsed)) return null;
  return parsed;
}

/**
 * The authorization error page. With no trusted target it is the static, fail-closed page: the only
 * recovery is a fresh attempt from the MCP client. With one, the per-response nonced inline script
 * drives both the countdown and the final `window.location.replace`, so Cancel truly stops the
 * redirect while `#acw-return` remains the no-JS fallback (AUD-V15-M02).
 */
export function errorPage(
  message: string,
  status = 400,
  redirectUrl?: string | null,
  extraHeaders: Record<string, string> = {},
): Response {
  const safeTarget = redirectUrl ? parseSafeHttpRedirect(redirectUrl) : null;
  if (!safeTarget) {
    return htmlPage(
      "Authorization error",
      `<h1>Authorization error</h1><div class="error">${escapeHtml(message)}</div>
     <p>Close this tab and start the connection again from your MCP client.</p>`,
      status,
      // No form and no script on this page, so neither needs a source in the CSP.
      { ...extraHeaders, "content-security-policy": pageCsp("'none'") },
    );
  }
  // One nonce per response: a replayed copy cannot reuse an earlier one, and this is the only place
  // on the relay where inline script is allowed at all.
  const nonce = crypto.randomUUID();
  const href = escapeHtml(safeTarget.toString());
  return htmlPage(
    "Authorization error",
    `<h1>Authorization error</h1>
<div class="error">${escapeHtml(message)}</div>
<p id="acw-countdown">Returning to previous site in ${ERROR_REDIRECT_SECONDS}s…</p>
<p><a id="acw-return" href="${href}">Return now</a></p>
<p><button type="button" id="acw-cancel">Cancel auto-redirect</button></p>
<script nonce="${nonce}">
(function () {
  var left = ${ERROR_REDIRECT_SECONDS};
  var label = document.getElementById("acw-countdown");
  var link = document.getElementById("acw-return");
  var cancel = document.getElementById("acw-cancel");
  var timer = 0;
  var cancelled = false;
  function tick() {
    if (cancelled) return;
    left -= 1;
    if (left <= 0) {
      label.textContent = "Returning to previous site now…";
      if (link && link.href) window.location.replace(link.href);
      return;
    }
    label.textContent = "Returning to previous site in " + left + "s…";
    timer = setTimeout(tick, 1000);
  }
  timer = setTimeout(tick, 1000);
  cancel.addEventListener("click", function () {
    cancelled = true;
    clearTimeout(timer);
    label.textContent = "Auto-redirect cancelled.";
  });
})();
</script>`,
    status,
    {
      ...extraHeaders,
      "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`,
    },
  );
}

export function consentPage(params: AuthorizeParams, csrf: string, cookie: string, error?: string): Response {
  const body = `<h1>Authorize ${escapeHtml(params.client.name)}</h1>
<p>${escapeHtml(params.client.description ?? "This client wants to control your workstation through the MCP relay.")}</p>
${error ? `<div class="error">${escapeHtml(error)}</div>` : ""}
<dl>
  <dt>Client</dt><dd>${escapeHtml(params.client.clientId)}</dd>
  <dt>Redirect</dt><dd>${escapeHtml(params.redirectUri)}</dd>
  <dt>Scope</dt><dd>${escapeHtml(params.scope)}</dd>
  <dt>Resource</dt><dd>${escapeHtml(params.resource ?? MCP_RESOURCE_URL)}</dd>
</dl>
<form method="post" action="/oauth/authorize" autocomplete="off">
${hiddenFields(params, csrf)}
<label for="username">Username or email</label>
<input id="username" name="username" type="text" required autofocus placeholder="Username or email">
<label for="password">Password</label>
<input id="password" name="password" type="password" required>
<div class="actions">
  <button type="submit" name="decision" value="approve">Approve</button>
  <button type="submit" name="decision" value="reject" formnovalidate>Deny</button>
</div>
</form>
<p>Only approve if you started this connection yourself.</p>`;
  // formnovalidate on Deny: without it the browser refuses the submit while the required
  // username/password inputs are empty, so a denial could not be sent at all.
  return htmlPage("Authorize MCP client", body, 200, {
    "content-security-policy": consentCsp(params.redirectUri),
    "set-cookie": consentCookieHeader(cookie),
  });
}

/**
 * Handing the code back has to survive `form-action`. Chrome applies that directive to *every* hop of
 * a form POST's redirect chain and names the form's own URL in the violation, so a 302 to the client
 * — or through an OAuth redirect proxy that adds a hop we cannot know, which is exactly what Google's
 * does before it reaches Gemini — is blocked and the consent silently never completes (AUD-C02
 * follow-up). The POST therefore answers with a same-origin page that navigates itself: a navigation
 * started by a document is not a form submission, so form-action stops applying after this response.
 */
export function handoffPage(
  location: string,
  params: Record<string, string | null>,
  extraHeaders: Record<string, string> = {},
): Response {
  // AUD-V15-L08: refuse non-HTTP(S) schemes (javascript:, data:, file:) and URLs with credentials/fragments.
  const target = parseSafeHttpRedirect(location);
  if (!target) {
    return errorPage("The registered redirect URI is not a valid HTTP(S) URL.", 400, null, extraHeaders);
  }
  for (const [name, value] of Object.entries(params)) {
    if (value !== null && value !== "") target.searchParams.set(name, value);
  }
  const href = target.toString();
  return htmlPage(
    "Returning to the client",
    `<h1>Returning to the client</h1>
<p>The relay answered. If your browser does not move on by itself, use the link below.</p>
<p><a href="${escapeHtml(href)}">Continue</a></p>`,
    200,
    {
      ...extraHeaders,
      // No form here, and the Refresh navigation below is not a form submission.
      "content-security-policy": pageCsp("'none'"),
      refresh: `0; url=${href}`,
    },
  );
}

// ---------------------------------------------------------------- body parsing

function mediaTypeOf(contentType: string | null): string {
  if (!contentType) return "";
  return contentType.split(";", 1)[0].trim().toLowerCase();
}

export type ReadParamsResult =
  | { ok: true; params: Map<string, string> }
  | { ok: false; status: 400 | 413; error: string };

async function readBoundedBody(
  req: Request,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; reason: "too_large" | "malformed" }> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared.trim());
    if (Number.isFinite(length) && length > maxBytes) {
      await req.body?.cancel().catch(() => {});
      return { ok: false, reason: "too_large" };
    }
  }
  if (!req.body) return { ok: true, text: "" };

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "malformed" };
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder("utf-8", { fatal: false }).decode(combined) };
}

/**
 * Streaming byte-limited parameter reader for OAuth POST endpoints (AUD-V15-H04). Explicitly
 * rejects `multipart/form-data`, enforces a 64 KiB cap, and restricts JSON to endpoints that opt in.
 */
export async function readParams(
  req: Request,
  options: { allowJson?: boolean; maxBytes?: number } = {},
): Promise<ReadParamsResult> {
  const mediaType = mediaTypeOf(req.headers.get("content-type"));
  const allowJson = options.allowJson ?? false;
  const maxBytes = options.maxBytes ?? MAX_OAUTH_BODY_BYTES;

  if (mediaType === "multipart/form-data") {
    await req.body?.cancel().catch(() => {});
    return { ok: false, status: 400, error: "multipart/form-data is not supported" };
  }
  if (mediaType !== "application/x-www-form-urlencoded" && !(allowJson && mediaType === "application/json")) {
    await req.body?.cancel().catch(() => {});
    return { ok: false, status: 400, error: "unsupported content-type" };
  }

  const body = await readBoundedBody(req, maxBytes);
  if (!body.ok) {
    return body.reason === "too_large"
      ? { ok: false, status: 413, error: "request body too large" }
      : { ok: false, status: 400, error: "malformed request body" };
  }

  const map = new Map<string, string>();
  if (mediaType === "application/json") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body.text);
    } catch {
      return { ok: false, status: 400, error: "malformed request body" };
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "malformed request body" };
    }
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === "string") map.set(key, value);
      else if (typeof value === "number" && Number.isFinite(value)) map.set(key, String(value));
    }
    return { ok: true, params: map };
  }

  const search = new URLSearchParams(body.text);
  for (const [key, value] of search.entries()) {
    map.set(key, value);
  }
  return { ok: true, params: map };
}

function param(params: Map<string, string>, name: string): string | null {
  const value = params.get(name);
  return value === undefined || value.trim() === "" ? null : value.trim();
}

// ---------------------------------------------------------------- authorize

/** A rejected authorize request, in a shape the error page and the safe-return helper both read. */
export interface AuthorizeFailure {
  ok: false;
  errorCode: string;
  errorDescription: string;
  redirectUri: string | null;
  state: string | null;
  clientRegisteredRedirect: boolean;
}

export async function resolveAuthorizeParams(
  params: Map<string, string>,
): Promise<{ ok: true; value: AuthorizeParams } | AuthorizeFailure> {
  const redirectUri = param(params, "redirect_uri");
  const state = param(params, "state");
  // clientRegisteredRedirect stays false until the redirect_uri has matched the client, which is what
  // tells buildSafeErrorRedirectUrl whether this is the RFC 6749 path or the deleted-client case.
  const fail = (
    errorCode: string,
    errorDescription: string,
    clientRegisteredRedirect = false,
  ): AuthorizeFailure => ({ ok: false, errorCode, errorDescription, redirectUri, state, clientRegisteredRedirect });

  if (param(params, "response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
  const clientId = param(params, "client_id");
  if (!clientId) return fail("invalid_request", "client_id is required");
  const client = await getClient(clientId);
  if (!client || !client.isActive || client.ownerActive === false) {
    return fail("unauthorized_client", "unknown or inactive client");
  }
  // A client_credentials-only client must not drive the interactive flow (AUD-H14).
  if (!grantAllowed(client, "authorization_code")) {
    return fail("unauthorized_client", "this client may not use the authorization_code grant");
  }

  if (!redirectUri) return fail("invalid_request", "redirect_uri is required");
  if (!isRedirectUriAllowed(redirectUri, client.redirectUris)) {
    return fail("invalid_request", "redirect_uri does not exactly match a registered URI");
  }

  const challenge = param(params, "code_challenge");
  if (!validCodeChallenge(challenge)) {
    return fail("invalid_request", "code_challenge must be 43-128 base64url chars", true);
  }
  const method = param(params, "code_challenge_method") ?? "S256";
  if (!isPkceMethodSupported(method)) return fail("invalid_request", "code_challenge_method must be S256", true);

  const resource = acceptedResource(param(params, "resource"));
  if (resource === undefined) return fail("invalid_target", "resource is not served by this relay", true);

  const scope = requestedScope(param(params, "scope"), client.scopes);
  if (scope === null) return fail("invalid_scope", "requested scope is not available to this client", true);

  return {
    ok: true,
    value: {
      client,
      redirectUri,
      state,
      codeChallenge: challenge as string,
      resource,
      scope,
      responseType: "code",
    },
  };
}

async function handleAuthorizeGet(req: Request, url: URL, peer: string): Promise<Response> {
  if (isRateLimited(clientKey("authorize-get", peer, req.headers.get("x-forwarded-for")), 60)) {
    return errorPage("Too many requests, slow down.", 429);
  }
  const params = new Map<string, string>();
  url.searchParams.forEach((value, key) => params.set(key, value));
  const resolved = await resolveAuthorizeParams(params).catch((): AuthorizeFailure => ({
    ok: false,
    errorCode: "server_error",
    errorDescription: "internal error",
    redirectUri: null,
    state: null,
    clientRegisteredRedirect: false,
  }));
  if (!resolved.ok) return errorPage(resolved.errorDescription, 400, buildSafeErrorRedirectUrl(resolved));
  // The cookie is set here and required by the POST, so a token lifted from another browser or
  // another consent cannot be replayed (AUD-M15).
  const cookie = newConsentCookie();
  return consentPage(resolved.value, consentCsrfToken(consentBindingOf(resolved.value), cookie), cookie);
}

async function handleAuthorizePost(req: Request, peer: string): Promise<Response> {
  if (isRateLimited(clientKey("authorize-post", peer, req.headers.get("x-forwarded-for")), 10)) {
    return errorPage("Too many attempts, try again later.", 429);
  }
  const parsed = await readParams(req, { allowJson: false });
  if (!parsed.ok) {
    return errorPage(parsed.status === 413 ? "Request body is too large." : "Malformed request body.", parsed.status);
  }
  const params = parsed.params;

  const resolved = await resolveAuthorizeParams(params).catch((): AuthorizeFailure => ({
    ok: false,
    errorCode: "server_error",
    errorDescription: "internal error",
    redirectUri: null,
    state: null,
    clientRegisteredRedirect: false,
  }));
  if (!resolved.ok) return errorPage(resolved.errorDescription, 400, buildSafeErrorRedirectUrl(resolved));
  const authorize = resolved.value;
  const binding = consentBindingOf(authorize);
  const cookie = consentCookieFrom(req.headers.get("cookie"));

  // The token covers every field this POST acts on plus the browser cookie, so a token minted for
  // another consent, or replayed without the cookie, is refused here.
  if (cookie === null || !verifyConsentCsrfToken(param(params, "csrf"), binding, cookie)) {
    return errorPage("The consent form expired. Start the connection again.", 400);
  }
  // Re-rendering keeps the same cookie: the form on screen stays submittable.
  const retry = (message: string): Response => consentPage(authorize, consentCsrfToken(binding, cookie), cookie, message);

  if (param(params, "decision") !== "approve") {
    return handoffPage(
      authorize.redirectUri,
      {
        error: "access_denied",
        error_description: "The user denied the request",
        state: authorize.state,
      },
      { "set-cookie": clearConsentCookieHeader() },
    );
  }

  const submitted = param(params, "username");
  const password = params.get("password") ?? "";
  if (!submitted || !password) return retry("Username or email and password are required.");
  // Cap input lengths ahead of DB lookup and Argon2id so oversized payloads never waste memory (AUD-V15-H04).
  if (Buffer.byteLength(submitted, "utf8") > 256 || Buffer.byteLength(password, "utf8") > MAX_SECRET_INPUT_BYTES) {
    return retry("Invalid username or password.");
  }
  // AUD-V20-M05: enforce per-identifier rate limiting in addition to per-IP limiting so distributed
  // brute-force attempts against one account cannot bypass the IP bucket.
  if (
    isRateLimited(
      `authorize-user:${normalizeUsernameThrottleKey(submitted)}`,
      AUTHORIZE_USER_RATE_LIMIT,
      AUTHORIZE_USER_RATE_WINDOW_MS,
    )
  ) {
    return errorPage("Too many attempts, try again later.", 429);
  }

  const fetchedUser = await getAdminUserByUsernameOrEmail(submitted).catch(() => null);
  const user = fetchedUser && matchesOAuthLoginIdentifier(fetchedUser, submitted) ? fetchedUser : null;
  // Always one Argon2id verification, even for an unknown or accent-mismatched identifier: an
  // early return would make response time an account-existence oracle (AUD-M16).
  let passwordOk: boolean;
  try {
    passwordOk = await verifyPasswordHash(password, user?.passwordHash ?? DUMMY_PASSWORD_HASH);
  } catch (err) {
    if (err instanceof HashLimiterBusyError) {
      return errorPage("Authentication service is busy. Please try again shortly.", 503, null, {
        "retry-after": "1",
      });
    }
    passwordOk = false;
  }
  if (!user || !passwordOk || !user.isActive) return retry("Invalid username or password.");
  // Tenant isolation (Invariant 14) + AUD-V20-M05: only the user who owns this OAuth client may
  // authorize it, and the user-visible message stays identical to invalid credentials so an
  // attacker holding a foreign client_id cannot use the consent form as a password-validation oracle.
  const clientOwner = authorize.client.ownerUserId?.trim().toLowerCase() ?? "";
  const userIdNorm = user.id.trim().toLowerCase();
  if (clientOwner === "" || clientOwner !== userIdNorm) {
    console.warn(`[oauth] authorize rejected: user does not own client ${authorize.client.clientId}`);
    return retry("Invalid username or password.");
  }

  const code = randomToken(32);
  try {
    await insertAuthCode({
      id: newUuid(),
      codeHash: sha256Hex(code),
      clientId: authorize.client.clientId,
      userId: user.id,
      redirectUri: authorize.redirectUri,
      scope: authorize.scope,
      resource: authorize.resource,
      codeChallenge: authorize.codeChallenge,
      codeChallengeMethod: "S256",
      expiresAt: new Date(Date.now() + AUTH_CODE_TTL_SECONDS * 1000),
    });
  } catch {
    return errorPage("Could not issue an authorization code. Try again.", 500);
  }

  void maybeSweepExpiredOAuthRows();
  return handoffPage(authorize.redirectUri, { code, state: authorize.state }, { "set-cookie": clearConsentCookieHeader() });
}

// ---------------------------------------------------------------- token

interface ClientAuth {
  client: OAuthClientRow;
  method: "basic" | "post" | "none";
}

export type ClientAuthResult = { ok: true; value: ClientAuth } | { ok: false; response: Response };

export interface AuthenticateClientDeps {
  lookupClient?: (clientId: string) => Promise<OAuthClientRow | null>;
  verifyHash?: (candidate: string, hash: string) => Promise<boolean>;
}

function decodeBasicPart(value: string): string | null {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return null;
  }
}

function parseBasic(header: string): [string, string] | null {
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header.trim());
  if (!match) return null;
  const encoded = match[1];
  if (encoded.length === 0 || encoded.length % 4 !== 0 || encoded.length > 4096) return null;
  try {
    const raw = Buffer.from(encoded, "base64");
    // Buffer.from ignores invalid padding/trailing bits; verify canonical round-trip (AUD-V15-L08).
    if (raw.toString("base64") !== encoded) return null;
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    const split = decoded.indexOf(":");
    if (split < 0) return null;
    const id = decodeBasicPart(decoded.slice(0, split));
    const secret = decodeBasicPart(decoded.slice(split + 1));
    if (!id || secret === null) return null;
    return [id, secret];
  } catch {
    return null;
  }
}

export async function authenticateClient(
  req: Request,
  params: Map<string, string>,
  deps: AuthenticateClientDeps = {},
): Promise<ClientAuthResult> {
  const invalid = (): ClientAuthResult => ({ ok: false, response: invalidClientResponse(INVALID_CLIENT_DESCRIPTION) });
  const lookupClient = deps.lookupClient ?? getClient;
  const verify = deps.verifyHash ?? verifyPasswordHash;

  const authHeader = req.headers.get("authorization");
  let clientId: string | null = null;
  let secret: string | null = null;
  let method: ClientAuth["method"] = "none";

  if (authHeader !== null && authHeader.trim() !== "") {
    // AUD-V15-L08: never fall back to POST body when an Authorization header is present but malformed,
    // and reject dual authentication (Basic header combined with body client_secret or conflicting client_id).
    const basic = parseBasic(authHeader);
    if (!basic) return invalid();
    if (params.has("client_secret")) return invalid();
    const bodyClientId = param(params, "client_id");
    if (bodyClientId !== null && bodyClientId !== basic[0]) return invalid();
    [clientId, secret] = basic;
    method = "basic";
  } else {
    clientId = param(params, "client_id");
    secret = params.get("client_secret") ?? null;
    method = secret ? "post" : "none";
  }

  // Input-only rejections happen before DB lookup so they cannot leak client existence or type.
  if (!clientId || Buffer.byteLength(clientId, "utf8") > 256) return invalid();
  if (secret !== null && Buffer.byteLength(secret, "utf8") > MAX_SECRET_INPUT_BYTES) return invalid();

  const client = await lookupClient(clientId).catch(() => null);
  const runVerify = async (candidate: string, hash: string): Promise<{ busy: true } | { busy: false; ok: boolean }> => {
    try {
      return { busy: false, ok: await verify(candidate, hash) };
    } catch (err) {
      if (err instanceof HashLimiterBusyError) return { busy: true };
      return { busy: false, ok: false };
    }
  };

  if (!client || !client.isActive || client.ownerActive === false) {
    // One Argon2id verification on the unknown/inactive path too (AUD-M16, AUD-V15-M04).
    const dummy = await runVerify(secret ?? "", DUMMY_PASSWORD_HASH);
    return dummy.busy ? { ok: false, response: hashBusyOAuthResponse() } : invalid();
  }

  // Empty secret hash marks a public client: PKCE is then the only proof.
  if (client.clientSecretHash === "") {
    if (method !== "none") {
      // AUD-V15-M04: cost one dummy Argon2id verify and return the exact same error description so
      // callers cannot distinguish a public client rejecting a secret from a bad confidential secret.
      const dummy = await runVerify(secret ?? "", DUMMY_PASSWORD_HASH);
      return dummy.busy ? { ok: false, response: hashBusyOAuthResponse() } : invalid();
    }
    return { ok: true, value: { client, method } };
  }

  if (!secret) {
    // AUD-V15-M04: run the dummy hash even when secret is empty/missing so timing cannot reveal
    // whether client_id exists or is confidential.
    const dummy = await runVerify("", DUMMY_PASSWORD_HASH);
    return dummy.busy ? { ok: false, response: hashBusyOAuthResponse() } : invalid();
  }

  const check = await runVerify(secret, client.clientSecretHash);
  if (check.busy) return { ok: false, response: hashBusyOAuthResponse() };
  if (!check.ok) return invalid();
  return { ok: true, value: { client, method } };
}

/**
 * RFC 6749 §5.2: a 401 for invalid_client must carry a WWW-Authenticate challenge. The error code
 * and description are uniform across all authentication failures (AUD-L12, AUD-V15-M04).
 */
export function invalidClientResponse(description = INVALID_CLIENT_DESCRIPTION): Response {
  return oauthError("invalid_client", description, 401, { "www-authenticate": `Basic realm="${CLIENT_REALM}"` });
}

/**
 * Fail closed when a client's registered grantTypes list is empty (AUD-V20-L12): an empty array
 * must never silently authorise every grant type.
 */
export function grantAllowed(client: Pick<OAuthClientRow, "grantTypes">, grant: string): boolean {
  return client.grantTypes.length > 0 && client.grantTypes.includes(grant);
}

class TooManyActiveTokensError extends Error {
  constructor() {
    super("client has reached the maximum number of active tokens");
    this.name = "TooManyActiveTokensError";
  }
}

function tokenResponse(accessToken: string, refreshToken: string | null, scope: string): Response {
  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    scope,
  });
}

async function issueTokens(input: {
  clientId: string;
  userId: string | null;
  scope: string;
  resource: string | null;
  parentTokenId: string | null;
  withRefresh: boolean;
}): Promise<{ accessToken: string; refreshToken: string | null }> {
  const now = new Date();
  const nowMs = now.getTime();
  // AUD-V20-M07: bound active tokens per client so a looping client cannot bloat oauth_tokens.
  const activeCount = await countActiveTokensForClient(input.clientId, now);
  if (activeCount >= MAX_ACTIVE_TOKENS_PER_CLIENT) {
    throw new TooManyActiveTokensError();
  }
  const accessToken = randomToken(32);
  const shared = {
    clientId: input.clientId,
    userId: input.userId,
    scope: input.scope,
    resource: input.resource,
  };
  if (!input.withRefresh) {
    // No family: there is nothing to rotate, so this single bearer token is revoked individually.
    await insertToken({
      ...shared,
      id: newUuid(),
      tokenHash: sha256Hex(accessToken),
      tokenType: "access",
      expiresAt: new Date(nowMs + ACCESS_TOKEN_TTL_SECONDS * 1000),
      parentTokenId: input.parentTokenId,
      familyId: null,
    });
    void maybeSweepExpiredOAuthRows();
    return { accessToken, refreshToken: null };
  }
  // parent_token_id means "the row that issued this row", so the refresh row is inserted first as
  // the family root and the access row points at it. Both share familyId = refreshId so revocation
  // locks only this family (AUD-V20-M07). Both rows commit atomically in one transaction (AUD-V15-L08).
  const refreshToken = randomToken(48);
  const refreshId = newUuid();
  await insertTokenPair(
    {
      refresh: {
        ...shared,
        id: refreshId,
        tokenHash: sha256Hex(refreshToken),
        tokenType: "refresh",
        expiresAt: new Date(nowMs + REFRESH_TOKEN_TTL_SECONDS * 1000),
        parentTokenId: input.parentTokenId,
        familyId: refreshId,
      },
      access: {
        ...shared,
        id: newUuid(),
        tokenHash: sha256Hex(accessToken),
        tokenType: "access",
        expiresAt: new Date(nowMs + ACCESS_TOKEN_TTL_SECONDS * 1000),
        parentTokenId: refreshId,
        familyId: refreshId,
      },
    },
    undefined,
    now,
  );
  void maybeSweepExpiredOAuthRows();
  return { accessToken, refreshToken };
}

async function handleAuthorizationCodeGrant(
  client: OAuthClientRow,
  params: Map<string, string>,
): Promise<Response> {
  // Before consumeAuthCode: a disallowed grant must not burn the single-use code.
  if (!grantAllowed(client, "authorization_code")) {
    return oauthError("unauthorized_client", "authorization_code is not allowed for this client");
  }
  const code = param(params, "code");
  const verifier = param(params, "code_verifier");
  if (!code) return oauthError("invalid_request", "code is required");
  if (!verifier) return oauthError("invalid_request", "code_verifier is required");

  const row = await getAuthCodeByHash(sha256Hex(code));
  if (!row || row.clientId !== client.clientId) return oauthError("invalid_grant", "authorization code is invalid");
  // AUD-V20-L12: fail closed if the client has no owner or the auth code's user does not match it.
  const clientOwner = client.ownerUserId?.trim().toLowerCase() ?? "";
  const codeUser = row.userId?.trim().toLowerCase() ?? "";
  if (clientOwner === "" || codeUser === "" || codeUser !== clientOwner) {
    return oauthError("invalid_grant", "authorization code is invalid");
  }
  if (row.usedAt) return oauthError("invalid_grant", "authorization code was already used");
  if (!row.expiresAt || Date.parse(row.expiresAt) <= Date.now()) return oauthError("invalid_grant", "authorization code expired");
  if (param(params, "redirect_uri") !== row.redirectUri) return oauthError("invalid_grant", "redirect_uri mismatch");
  if (!isPkceMethodSupported(row.codeChallengeMethod)) return oauthError("invalid_grant", "unsupported code challenge method");
  if (!verifyPkceS256(verifier, row.codeChallenge)) return oauthError("invalid_grant", "code_verifier does not match the challenge");

  const requested = acceptedResource(param(params, "resource"));
  if (requested === undefined) return oauthError("invalid_target", "resource is not served by this relay");
  if (row.resource && requested && requested !== row.resource) return oauthError("invalid_grant", "resource binding mismatch");

  // Single-use: exactly one exchange can flip used_at.
  if (!(await consumeAuthCode(row.codeHash))) return oauthError("invalid_grant", "authorization code was already used");

  try {
    const tokens = await issueTokens({
      clientId: row.clientId,
      userId: row.userId,
      scope: row.scope,
      resource: row.resource ?? requested,
      parentTokenId: null,
      withRefresh: grantAllowed(client, "refresh_token"),
    });
    return tokenResponse(tokens.accessToken, tokens.refreshToken, row.scope);
  } catch (err) {
    if (err instanceof TooManyActiveTokensError) {
      return oauthError("slow_down", "too many active tokens for this client; revoke unused tokens first", 429);
    }
    return oauthError("server_error", "could not issue tokens", 500);
  }
}

/**
 * The answer for a failed rotation. A deadlock that outlived every retry is retryable by definition:
 * 503 with Retry-After, never a 500 that reads as a broken server.
 */
export function rotationFailureResponse(err: unknown): Response {
  if (err instanceof DeadlockExhausted) {
    return oauthError("temporarily_unavailable", "could not rotate the refresh token", 503, { "retry-after": "1" });
  }
  return oauthError("server_error", "could not rotate the refresh token", 500);
}

export interface RefreshGrantDeps {
  rotate?: typeof rotateRefreshToken;
  closeSessions?: typeof closeSessionsForClient;
}

export async function handleRefreshTokenGrant(
  client: OAuthClientRow,
  params: Map<string, string>,
  deps: RefreshGrantDeps = {},
): Promise<Response> {
  if (!grantAllowed(client, "refresh_token")) return oauthError("unauthorized_client", "refresh_token is not allowed for this client");
  const raw = param(params, "refresh_token");
  if (!raw) return oauthError("invalid_request", "refresh_token is required");

  const rotate = deps.rotate ?? rotateRefreshToken;
  const closeSessions = deps.closeSessions ?? closeSessionsForClient;

  // One transaction in the repo: lock, decide, revoke the seed, insert the successor pair. A
  // parallel replay of the same token loses on the row lock and takes the reuse path.
  let rotation: RefreshRotation;
  try {
    rotation = await rotate({
      refreshTokenHash: sha256Hex(raw),
      clientId: client.clientId,
      now: new Date(),
      ttlSeconds: { access: ACCESS_TOKEN_TTL_SECONDS, refresh: REFRESH_TOKEN_TTL_SECONDS },
      // Minting stays here: the repo only writes rows.
      issue: () => {
        const accessToken = randomToken(32);
        const refreshToken = randomToken(48);
        return {
          accessToken,
          accessTokenHash: sha256Hex(accessToken),
          refreshToken,
          refreshTokenHash: sha256Hex(refreshToken),
        };
      },
    });
  } catch (err) {
    return rotationFailureResponse(err);
  }
  if (!rotation.ok) {
    if (rotation.reason === "reused") {
      // AUD-V15-M05: kill active MCP SSE streams opened with the compromised client immediately.
      try {
        closeSessions(client.clientId);
      } catch {
        // Best effort only; the token family is already revoked in the database.
      }
    }
    // Both failures are invalid_grant; only the description separates a replay from a bad token.
    return oauthError(
      "invalid_grant",
      rotation.reason === "reused" ? "refresh token reuse detected" : "refresh token is invalid",
    );
  }
  if (deps.rotate === undefined) void maybeSweepExpiredOAuthRows();
  return tokenResponse(rotation.accessToken, rotation.refreshToken, rotation.scope);
}

async function handleClientCredentialsGrant(
  client: OAuthClientRow,
  authMethod: ClientAuth["method"],
  params: Map<string, string>,
): Promise<Response> {
  if (!grantAllowed(client, "client_credentials")) return oauthError("unauthorized_client", "client_credentials is not allowed for this client");
  if (authMethod === "none") return invalidClientResponse(INVALID_CLIENT_DESCRIPTION);
  if (!client.ownerUserId || client.ownerUserId.trim() === "") return invalidClientResponse(INVALID_CLIENT_DESCRIPTION);
  const requested = acceptedResource(param(params, "resource"));
  if (requested === undefined) return oauthError("invalid_target", "resource is not served by this relay");
  const scope = requestedScope(param(params, "scope"), client.scopes);
  if (scope === null) return oauthError("invalid_scope", "requested scope is not available to this client");
  try {
    const tokens = await issueTokens({
      clientId: client.clientId,
      userId: null,
      scope,
      resource: requested,
      parentTokenId: null,
      withRefresh: false,
    });
    return tokenResponse(tokens.accessToken, null, scope);
  } catch (err) {
    if (err instanceof TooManyActiveTokensError) {
      return oauthError("slow_down", "too many active tokens for this client; revoke unused tokens first", 429);
    }
    return oauthError("server_error", "could not issue tokens", 500);
  }
}

async function handleToken(req: Request, peer: string): Promise<Response> {
  if (isRateLimited(clientKey("token", peer, req.headers.get("x-forwarded-for")), 60)) {
    return oauthError("slow_down", "too many token requests", 429);
  }
  const parsed = await readParams(req, { allowJson: true });
  if (!parsed.ok) return oauthError("invalid_request", parsed.error, parsed.status);
  const params = parsed.params;
  const grantType = param(params, "grant_type");
  if (!grantType) return oauthError("invalid_request", "grant_type is required");

  const auth = await authenticateClient(req, params);
  if (!auth.ok) return auth.response;
  const { client, method } = auth.value;

  switch (grantType) {
    case "authorization_code":
      return handleAuthorizationCodeGrant(client, params);
    case "refresh_token":
      return handleRefreshTokenGrant(client, params);
    case "client_credentials":
      return handleClientCredentialsGrant(client, method, params);
    default:
      return oauthError("unsupported_grant_type", `grant_type ${grantType} is not supported`);
  }
}

// ---------------------------------------------------------------- revoke

async function handleRevoke(req: Request, peer: string): Promise<Response> {
  if (isRateLimited(clientKey("revoke", peer, req.headers.get("x-forwarded-for")), 60)) {
    return oauthError("slow_down", "too many revoke requests", 429);
  }
  const parsed = await readParams(req, { allowJson: true });
  if (!parsed.ok) return oauthError("invalid_request", parsed.error, parsed.status);
  const params = parsed.params;
  const raw = param(params, "token");
  if (!raw) return oauthError("invalid_request", "token is required");

  const auth = await authenticateClient(req, params);
  if (!auth.ok) return auth.response;

  const row = await getTokenByHash(sha256Hex(raw)).catch(() => null);
  // RFC 7009: unknown tokens and foreign tokens are reported as success, not as a probe target.
  if (row && row.clientId === auth.value.client.clientId) {
    // Revoking any member kills its whole rotation family, so a leaked access token cannot leave a
    // live refresh token behind (or the other way round).
    await revokeTokenFamily(row.id, {
      clientId: row.clientId,
      familyId: row.familyId ?? null,
      tokenType: row.tokenType,
      parentTokenId: row.parentTokenId,
    }).catch(() => 0);
    // A revoked family leaves the client's open MCP sessions streaming on a dead grant, so they are
    // closed here too (AUD-L12). RFC 7009 fixes the 200 either way: a stream that refuses to close
    // must not turn a completed revocation into an error.
    try {
      closeSessionsForClient(row.clientId);
    } catch {
      // Best effort only; the tokens are already revoked, which is what the caller asked for.
    }
  }
  return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
}

// ---------------------------------------------------------------- dispatch

function metadataResponse(method: string, body: unknown): Response {
  const payload = JSON.stringify(body);
  return new Response(method === "HEAD" ? null : payload, {
    status: 200,
    headers: {
      ...JSON_HEADERS,
      "content-length": String(Buffer.byteLength(payload, "utf8")),
    },
  });
}

/** `peer` is the socket address from Bun.serve; the caller must not pass a header value. */
export async function handleOAuthRequest(req: Request, url: URL, peer: string): Promise<Response | null> {
  const path = url.pathname;

  if (
    (req.method === "GET" || req.method === "HEAD") &&
    (path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp")
  ) {
    return metadataResponse(req.method, protectedResourceMetadata());
  }
  if ((req.method === "GET" || req.method === "HEAD") && path === "/.well-known/oauth-authorization-server") {
    return metadataResponse(req.method, authorizationServerMetadata());
  }
  if (path === "/oauth/authorize") {
    if (req.method === "GET") return handleAuthorizeGet(req, url, peer);
    if (req.method === "POST") return handleAuthorizePost(req, peer);
    return oauthError("invalid_request", "method not allowed", 405);
  }
  if (path === "/oauth/token") {
    if (req.method !== "POST") return oauthError("invalid_request", "method not allowed", 405);
    return handleToken(req, peer);
  }
  if (path === "/oauth/revoke") {
    if (req.method !== "POST") return oauthError("invalid_request", "method not allowed", 405);
    return handleRevoke(req, peer);
  }
  return null;
}
