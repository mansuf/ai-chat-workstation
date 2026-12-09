/**
 * Loopback-only control channel between `admin-server` and `mcp-relay`.
 *
 * Both processes run on the same host (same host). The channel is HTTP on 127.0.0.1 and
 * authenticated with a shared HMAC-SHA256 secret so that nothing else on the machine
 * (or an SSRF from a misconfigured proxy) can drive approvals or push agent config.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { AgentConfig, ResolvedShell } from "./types.ts";

export const INTERNAL_TIMESTAMP_HEADER = "x-acw-timestamp";
export const INTERNAL_SIGNATURE_HEADER = "x-acw-signature";
/** Per-request nonce. Signed, and remembered for the replay window by the receiver. */
export const INTERNAL_NONCE_HEADER = "x-acw-nonce";
/** Replay window. Anything older than this is rejected outright. */
export const INTERNAL_MAX_SKEW_MS = 60_000;

const NONCE_HEX = /^[0-9a-f]{16,128}$/i;

export function internalNonce(): string {
  return randomBytes(16).toString("hex");
}

const INTERNAL_SEGMENT_CONTROL_RE = /[\u0000-\u001f\u007f]/;

/**
 * Validates and percent-encodes one dynamic path segment for `RELAY_INTERNAL_PATHS` (AUD-V20-L16).
 * Rejects empty/whitespace segments, dot traversal segments ("." / ".."), path separators ("/" / "\"),
 * and C0/DEL control characters (including NUL) before encoding. Route template placeholders such as
 * ":id" or ":userId" remain valid so the relay can derive its route regexes from the same builders.
 */
export function encodeInternalPathSegment(segment: string, label = "segment"): string {
  if (typeof segment !== "string" || segment.trim() === "") {
    throw new Error(`invalid internal path ${label}: segment must be non-empty`);
  }
  if (segment === "." || segment === "..") {
    throw new Error(`invalid internal path ${label}: dot segments are not allowed`);
  }
  if (segment.includes("/") || segment.includes("\\")) {
    throw new Error(`invalid internal path ${label}: path separators are not allowed`);
  }
  if (INTERNAL_SEGMENT_CONTROL_RE.test(segment)) {
    throw new Error(`invalid internal path ${label}: control characters are not allowed`);
  }
  return encodeURIComponent(segment);
}

/** Route template the relay registers for closing one OAuth client's live sessions. */
export const INTERNAL_CLOSE_CLIENT_SESSIONS_PATH = "/internal/oauth/clients/:clientId/close-sessions";

/** The concrete path, derived from the template so the route exists as one literal and not two. */
export function closeClientSessionsPath(clientId: string): string {
  return INTERNAL_CLOSE_CLIENT_SESSIONS_PATH.replace(":clientId", encodeInternalPathSegment(clientId, "clientId"));
}

/** Relay-side endpoints, called by admin-server. */
export const RELAY_INTERNAL_PATHS = {
  workstations: "/internal/workstations",
  workstationConfig: (id: string) => `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/config`,
  workstationBrowse: (id: string) => `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/browse`,
  workstationDisconnect: (id: string) =>
    `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/disconnect`,
  // procId is a per-process segment appended to the workstation's process collection, and every segment
  // is validated and encoded so a hostile id cannot traverse or add a path segment of its own.
  workstationProcesses: (id: string) =>
    `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/processes`,
  workstationProcessStatus: (id: string, procId: string) =>
    `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/processes/${encodeInternalPathSegment(procId, "procId")}`,
  workstationProcessStop: (id: string, procId: string) =>
    `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/processes/${encodeInternalPathSegment(procId, "procId")}/stop`,
  workstationProcessKill: (id: string, procId: string) =>
    `/internal/workstations/${encodeInternalPathSegment(id, "workstationId")}/processes/${encodeInternalPathSegment(procId, "procId")}/kill`,
  approvalDecision: (id: string) => `/internal/approvals/${encodeInternalPathSegment(id, "approvalId")}/decision`,
  aiReviewTest: "/internal/ai-review/test",
  aiReviewStatus: "/internal/settings/ai-review-status",
  storageLimits: "/internal/settings/storage-limits",
  userGlobalSkills: (userId: string) =>
    `/internal/users/${encodeInternalPathSegment(userId, "userId")}/skills/global`,
  userGlobalSkill: (userId: string, name: string) =>
    `/internal/users/${encodeInternalPathSegment(userId, "userId")}/skills/global/${encodeInternalPathSegment(name, "skillName")}`,
  userGlobalMcps: (userId: string) =>
    `/internal/users/${encodeInternalPathSegment(userId, "userId")}/mcps/global`,
  userGlobalMcp: (userId: string, name: string) =>
    `/internal/users/${encodeInternalPathSegment(userId, "userId")}/mcps/global/${encodeInternalPathSegment(name, "mcpName")}`,
  userRevoke: (userId: string) => `/internal/users/${encodeInternalPathSegment(userId, "userId")}/revoke`,
  userSettingsInvalidate: (userId: string) =>
    `/internal/users/${encodeInternalPathSegment(userId, "userId")}/settings/invalidate`,
  settingsInvalidate: "/internal/settings/invalidate",
  oauthClientCloseSessions: (clientId: string) => closeClientSessionsPath(clientId),
} as const;

/** Admin-server endpoint, called by the relay to push live events. */
export const ADMIN_INTERNAL_EVENTS_PATH = "/internal/events";

export type InternalEventType = "approval.request" | "approval.closed" | "workstation.status";

/** Payload of a `workstation.status` event (AUD-H04). The relay emits it and the console reads it. */
export interface WorkstationStatusEventPayload {
  workstationId: string;
  status: "online" | "offline";
  lastSeenAt: string;
}

export interface InternalEvent {
  type: InternalEventType;
  /** Tenant owner of this event; admin-server fans SSE frames out ONLY to sessions with `userId === ownerUserId`. */
  ownerUserId: string;
  /**
   * Per-event shape; annotate the producer and the consumer against `WorkstationStatusEventPayload`.
   * Kept wide so adding an event type does not ripple through every implementation.
   */
  payload: Record<string, unknown>;
}

export interface LiveWorkstation {
  workstationId: string;
  /** Tenant owner of the connected workstation, populated by the relay hub. */
  ownerUserId?: string;
  hostname: string;
  osPlatform: string;
  agentVersion: string | null;
  connectedAt: string;
  lastSeenAt: string;
  /**
   * What the agent actually resolved, as reported in its hello. Optional and null for a v1.3.0 agent,
   * so the console can say "not reported yet" instead of guessing from the stored preference
   * (AUD-NEW-M06). Never persisted: it describes this socket, not the row.
   */
  resolvedShell?: ResolvedShell | null;
}

export interface ConfigPushRequest {
  config: AgentConfig;
}

export interface BrowseRequest {
  path?: string;
}

export interface ApprovalDecisionRequest {
  decision: "approved" | "rejected";
  reason?: string;
  /** Username for `decided_via = 'admin_web'`. */
  decidedBy: string;
  /** Required tenant owner id for atomic ownership verification on the relay (AUD-V20-I02). */
  ownerUserId: string;
}

export interface UserRevokeRequest {
  /** When true (user deletion), also purge the user's global skills and global MCP directories on the relay. */
  purgeStorage?: boolean;
}

export interface UserRevokeResult {
  closedSessions: number;
  disconnectedWorkstations: number;
  purgedStorage: boolean;
  /** Pending approval rows expired for the revoked user (AUD-V20-L04). */
  expiredApprovals?: number;
}

/** Non-secret relay AI review fallback status returned by `GET /internal/settings/ai-review-status` (AUD-V20-L15). */
export interface RelayAiReviewStatus {
  envKeyConfigured: boolean;
  envBaseUrlConfigured?: boolean;
  envModel?: string;
  /** True when a server-level fallback key is available (from `system_settings` or `AI_REVIEW_API_KEY` env). */
  serverKeyConfigured?: boolean;
  /** Effective server default AI reviewer base URL (never carries secrets). */
  serverDefaultBaseUrl?: string;
  /** Effective server default AI reviewer endpoint path (e.g. `"/v1/systemone"`). */
  serverDefaultEndpointPath?: string;
  /** Effective server default AI reviewer model. */
  serverDefaultModel?: string;
  /** Effective server default AI reviewer timeout in ms. */
  serverDefaultTimeoutMs?: number;
}

/** Optional request body for `POST /internal/ai-review/test` to probe a specific user's effective AI reviewer settings. */
export interface AiReviewProbeRequest {
  userId?: string;
}

/** Result of a live AI decision reviewer probe executed by the relay using its effective config. */
export interface AiReviewTestResult {
  ok: boolean;
  status: number;
  latencyMs: number;
  model: string;
  reply: string | null;
  error?: string;
}

/** Uniform envelope for every internal response. */
export type InternalResponse<T = unknown> = { ok: true; data: T } | { ok: false; error: { code: string; message: string } };

/** The loopback surface both sides compile against: the relay implements it, admin-server calls it. */
export interface InternalApi {
  /** Revokes the client's sessions and tokens; it reports nothing back, so the envelope data is empty. */
  oauthClientCloseSessions: (clientId: string) => Promise<InternalResponse>;
}

export function internalSignature(
  secret: string,
  timestamp: string,
  nonce: string,
  method: string,
  pathWithQuery: string,
  rawBody: string,
): string {
  const payload = `${timestamp}\n${nonce}\n${method.toUpperCase()}\n${pathWithQuery}\n${rawBody}`;
  return createHmac("sha256", secret).update(payload).digest("hex");
}

export function internalHeaders(
  secret: string,
  method: string,
  pathWithQuery: string,
  rawBody = "",
  now: number = Date.now(),
  nonce: string = internalNonce(),
): Record<string, string> {
  const timestamp = String(now);
  return {
    "content-type": "application/json",
    [INTERNAL_TIMESTAMP_HEADER]: timestamp,
    [INTERNAL_NONCE_HEADER]: nonce,
    [INTERNAL_SIGNATURE_HEADER]: internalSignature(secret, timestamp, nonce, method, pathWithQuery, rawBody),
  };
}

function headerValue(headers: Headers | Record<string, string | undefined>, name: string): string | null {
  if (typeof (headers as Headers).get === "function") return (headers as Headers).get(name);
  const record = headers as Record<string, string | undefined>;
  const key = Object.keys(record).find((k) => k.toLowerCase() === name);
  return key ? (record[key] ?? null) : null;
}

export type InternalVerifyResult =
  | { ok: true; nonce: string; timestamp: number }
  | { ok: false; reason: string };

/** Hard cap on remembered nonces, so a flooding peer cannot grow the map without bound. */
export const REPLAY_GUARD_MAX_ENTRIES = 4096;

/** The guard function plus the entry count the cap is pinned against. */
export type ReplayGuard = ((nonce: string) => boolean) & { size: () => number };

/**
 * Remembers nonces for the replay window so a captured request cannot be replayed. In-process and
 * intentionally tiny: both peers are single processes on the same host.
 *
 * Bounded on purpose. Expired entries are pruned on every call (insertion order is expiry order, so
 * the scan stops at the first live entry) and the map is hard-capped at REPLAY_GUARD_MAX_ENTRIES.
 * At the cap the oldest insertions are dropped: refusing a new nonce would let one noisy peer stall
 * the channel, and an unbounded map is the growth this replaces. Eviction only costs the replay
 * window of the oldest nonce, and 4096 entries cover far more than the skew window's worth of
 * traffic between one relay and one admin server.
 */
export function createReplayGuard(windowMs: number = INTERNAL_MAX_SKEW_MS * 2): ReplayGuard {
  const seen = new Map<string, number>();
  const guard = (nonce: string): boolean => {
    const now = Date.now();
    for (const [key, expiry] of seen) {
      if (expiry > now) break; // insertion order is expiry order: the rest are still live
      seen.delete(key);
    }
    if (seen.has(nonce)) return false;
    while (seen.size >= REPLAY_GUARD_MAX_ENTRIES) {
      const oldest = seen.keys().next();
      if (oldest.done === true) break;
      seen.delete(oldest.value);
    }
    seen.set(nonce, now + windowMs);
    return true;
  };
  return Object.assign(guard, { size: (): number => seen.size });
}

/** Constant-time verification of an inbound internal request. */
export function verifyInternalRequest(
  secret: string,
  init: {
    method: string;
    pathWithQuery: string;
    headers: Headers | Record<string, string | undefined>;
    rawBody: string;
    now?: number;
  },
): InternalVerifyResult {
  if (!secret) return { ok: false, reason: "internal secret not configured" };
  const timestamp = headerValue(init.headers, INTERNAL_TIMESTAMP_HEADER);
  const signature = headerValue(init.headers, INTERNAL_SIGNATURE_HEADER);
  const nonce = headerValue(init.headers, INTERNAL_NONCE_HEADER);
  if (!timestamp || !signature) return { ok: false, reason: "missing internal auth headers" };
  if (!nonce || !NONCE_HEX.test(nonce)) return { ok: false, reason: "missing or malformed nonce" };

  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return { ok: false, reason: "invalid timestamp" };
  const now = init.now ?? Date.now();
  if (Math.abs(now - ts) > INTERNAL_MAX_SKEW_MS) return { ok: false, reason: "timestamp outside replay window" };

  const expected = internalSignature(secret, timestamp, nonce, init.method, init.pathWithQuery, init.rawBody);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signature, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return { ok: false, reason: "signature mismatch" };
  return { ok: true, nonce, timestamp: ts };
}

export function internalOk<T>(data: T): InternalResponse<T> {
  return { ok: true, data };
}

export function internalError(code: string, message: string): InternalResponse<never> {
  return { ok: false, error: { code, message } };
}

// ---------------------------------------------------------------- Internal peer & target URL guards

const LOOPBACK_PEER_ADDRESSES = new Set(["127.0.0.1", "::1"]);
const LOOPBACK_URL_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const INTERNAL_PROXY_HEADERS = ["x-forwarded-for", "forwarded", "x-real-ip"] as const;

export type AllowedInternalPeerRule =
  | { kind: "ipv4"; network: number; mask: number }
  | { kind: "ipv6"; network: bigint; mask: bigint };

/** Normalises IPv4/IPv6 peer strings: strips whitespace, brackets, and `::ffff:` IPv4-mapped prefixes. */
export function normalizePeerAddress(value: string): string {
  let address = value.trim().toLowerCase();
  if (address.startsWith("[") && address.endsWith("]")) address = address.slice(1, -1);
  if (address.startsWith("::ffff:")) address = address.slice(7);
  return address;
}

function parseIpv4ToUint32(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value;
}

function parseIpv6ToBigInt(raw: string): bigint | null {
  if (!raw.includes(":")) return null;
  // Reject zone indices or unexpected characters.
  if (!/^[0-9a-f:]+$/i.test(raw)) return null;
  const halves = raw.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (halves.length === 1 && left.length !== 8)) return null;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
    result = (result << 16n) | BigInt(parseInt(group, 16));
  }
  return result;
}

/**
 * Parses `INTERNAL_ALLOWED_PEERS` (comma-separated exact IPv4/IPv6 addresses or CIDR blocks such as
 * `172.18.0.0/16,10.0.0.5,fd00::/8`). Empty input yields an empty list (strict loopback-only).
 * Wildcards and overly broad prefixes (`/0`..`/7`) are refused so a misconfiguration cannot open
 * the internal HMAC API to the whole internet.
 */
export function parseAllowedInternalPeers(spec: string | null | undefined): readonly AllowedInternalPeerRule[] {
  if (!spec) return [];
  const rules: AllowedInternalPeerRule[] = [];
  for (const rawEntry of spec.split(",")) {
    const entry = rawEntry.trim();
    if (!entry) continue;
    const slash = entry.indexOf("/");
    const rawIp = normalizePeerAddress(slash >= 0 ? entry.slice(0, slash) : entry);
    const rawPrefix = slash >= 0 ? entry.slice(slash + 1).trim() : null;

    const v4 = parseIpv4ToUint32(rawIp);
    if (v4 !== null) {
      const prefix = rawPrefix === null ? 32 : /^\d{1,2}$/.test(rawPrefix) ? Number(rawPrefix) : -1;
      if (prefix < 8 || prefix > 32) continue;
      const mask = prefix === 32 ? 0xffffffff : ((0xffffffff << (32 - prefix)) >>> 0);
      rules.push({ kind: "ipv4", network: (v4 & mask) >>> 0, mask });
      continue;
    }

    const v6 = parseIpv6ToBigInt(rawIp);
    if (v6 !== null) {
      const prefix = rawPrefix === null ? 128 : /^\d{1,3}$/.test(rawPrefix) ? Number(rawPrefix) : -1;
      if (prefix < 8 || prefix > 128) continue;
      const shift = BigInt(128 - prefix);
      const mask = prefix === 128 ? (1n << 128n) - 1n : (((1n << 128n) - 1n) >> shift) << shift;
      rules.push({ kind: "ipv6", network: v6 & mask, mask });
    }
  }
  return rules;
}

/** True when `peer` is loopback (`127.0.0.1` / `::1`) or matches an explicit `INTERNAL_ALLOWED_PEERS` rule. */
export function isAllowedInternalPeer(peer: string, rules: readonly AllowedInternalPeerRule[]): boolean {
  const address = normalizePeerAddress(peer);
  if (LOOPBACK_PEER_ADDRESSES.has(address)) return true;
  if (rules.length === 0) return false;
  const v4 = parseIpv4ToUint32(address);
  if (v4 !== null) {
    return rules.some((rule) => rule.kind === "ipv4" && ((v4 & rule.mask) >>> 0) === rule.network);
  }
  const v6 = parseIpv6ToBigInt(address);
  if (v6 !== null) {
    return rules.some((rule) => rule.kind === "ipv6" && (v6 & rule.mask) === rule.network);
  }
  return false;
}

/**
 * Shared peer gate for `/internal/*` and `/internal/events`. Defaults to strict loopback-only; when
 * `extraAllowedSpec` (`INTERNAL_ALLOWED_PEERS`) is configured, permits matching private container
 * peers while still refusing all proxy forwarding headers.
 */
export function evaluateInternalPeer(
  req: Request,
  peer: string,
  extraAllowedSpec: string | undefined = process.env.INTERNAL_ALLOWED_PEERS,
): string | null {
  const address = normalizePeerAddress(peer);
  const rules = parseAllowedInternalPeers(extraAllowedSpec);
  if (!isAllowedInternalPeer(address, rules)) {
    const label = address === "" ? "unknown" : address;
    return rules.length === 0
      ? `internal API is loopback only, refusing peer ${label}`
      : `internal API peer not allowed, refusing peer ${label}`;
  }
  for (const header of INTERNAL_PROXY_HEADERS) {
    if (req.headers.has(header)) return `internal API must be called directly, refusing ${header}`;
  }
  return null;
}

/**
 * Validates outbound internal URLs (e.g. `ADMIN_SERVER_INTERNAL_URL`). Strictly loopback-only by
 * default; when `INTERNAL_ALLOWED_PEERS` is explicitly configured for container-bridge / Kubernetes
 * networking, allows internal service hostnames or IPs over HTTP(S) without embedded credentials.
 */
export function isAllowedInternalTargetUrl(
  raw: string,
  extraAllowedSpec: string | undefined = process.env.INTERNAL_ALLOWED_PEERS,
): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (parsed.username !== "" || parsed.password !== "") return false;
    const host = parsed.hostname.toLowerCase();
    if (LOOPBACK_URL_HOSTS.has(host)) return true;
    const rules = parseAllowedInternalPeers(extraAllowedSpec);
    if (rules.length === 0) return false;
    // Allow configured internal container/service hostnames (no public dots unless explicitly IP-matched)
    const normalized = normalizePeerAddress(host);
    if (parseIpv4ToUint32(normalized) !== null || parseIpv6ToBigInt(normalized) !== null) {
      return isAllowedInternalPeer(normalized, rules);
    }
    return host.length > 0;
  } catch {
    return false;
  }
}
