/** Environment helpers, shared setting bounds, AI policy defaults, and SSRF validators shared by both servers. */
import { lookup as dnsLookup } from "node:dns/promises";
import { isIP } from "node:net";
import type {
  AiReviewConcern,
  AiReviewConcernAction,
  AiReviewMaxRisk,
  AiReviewPolicy,
  GlobalStoreLimits,
  StorageLimitsHostCaps,
  UserStorageLimits,
} from "./types.ts";
import { MAX_GLOBAL_SKILLS, MAX_GLOBAL_SKILLS_TOTAL_BYTES } from "./skills.ts";
import { MAX_GLOBAL_MCPS, MAX_GLOBAL_MCPS_TOTAL_BYTES } from "./mcps.ts";

export function env(name: string, fallback?: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    if (fallback === undefined) throw new Error(`Missing required env var: ${name}`);
    return fallback;
  }
  return value;
}

export interface EnvIntOptions {
  /** Inclusive lower bound; defaults to 1 when `fallback >= 1`, or `fallback` otherwise (e.g. 0). */
  min?: number;
  /** Inclusive upper bound, when set. */
  max?: number;
}

const SIGNED_INT_RE = /^-?\d+$/;

/**
 * Parses a strict base-10 safe integer from the environment. Whitespace-only values, floats,
 * non-decimal notations (`0x10`, `1e3`), unsafe integers and out-of-range values fall back cleanly
 * instead of sneaking 0, negative timeouts, or fractional limits into servers (AUD-V15-L12).
 */
export function envInt(name: string, fallback: number, opts?: EnvIntOptions): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (trimmed === "" || !SIGNED_INT_RE.test(trimmed)) return fallback;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) return fallback;
  const min = opts?.min ?? (fallback >= 1 ? 1 : fallback);
  if (parsed < min) return fallback;
  if (opts?.max !== undefined && parsed > opts.max) return fallback;
  return parsed === 0 ? 0 : parsed;
}

export function envBool(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed === "") return fallback;
  return trimmed === "1" || trimmed === "true";
}

export const DEFAULTS = {
  approvalTimeoutMs: 120_000,
  accessTokenTtlSeconds: 3600,
  refreshTokenTtlSeconds: 2_592_000,
  maxOutputBytes: 256 * 1024,
  aiReviewBaseUrl: "",
  aiReviewEndpointPath: "/v1/systemone",
  aiReviewModel: "jev-1.14.0",
  aiReviewTimeoutMs: 30_000,
} as const;

export const AI_REVIEW_ENDPOINT_PATH_MAX_CHARS = 256;

export type AiReviewEndpointPathValidation =
  | { ok: true; value: string }
  | { ok: false; error: string };

const ENDPOINT_PATH_CONTROL_RE = /[\u0000-\u001f\u007f]/;
const ENDPOINT_PATH_WHITESPACE_RE = /\s/;

/**
 * Validates and normalizes an AI reviewer endpoint path (default `"/v1/systemone"`).
 * Empty/whitespace-only inputs fall back to `fallback` (pass `fallback = ""` when checking explicit empty).
 * Non-empty paths must start with `"/"`, be at most 256 characters, contain no whitespace, control
 * characters, `?`, `#`, `..`, `\`, or `//`, and have trailing `/` stripped unless the path is `"/"`.
 */
export function normalizeAiReviewEndpointPath(
  raw: unknown,
  fallback: string = DEFAULTS.aiReviewEndpointPath,
): AiReviewEndpointPathValidation {
  if (raw !== undefined && raw !== null && typeof raw !== "string") {
    return { ok: false, error: "AI review endpoint path must be a string" };
  }
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  const candidate = trimmed === "" ? fallback.trim() : trimmed;
  if (candidate === "") {
    return { ok: true, value: "" };
  }
  if (!candidate.startsWith("/")) {
    return { ok: false, error: 'AI review endpoint path must start with "/"' };
  }
  if (candidate.length > AI_REVIEW_ENDPOINT_PATH_MAX_CHARS) {
    return {
      ok: false,
      error: `AI review endpoint path must be at most ${AI_REVIEW_ENDPOINT_PATH_MAX_CHARS} characters`,
    };
  }
  if (ENDPOINT_PATH_CONTROL_RE.test(candidate)) {
    return { ok: false, error: "AI review endpoint path must not contain control characters" };
  }
  if (ENDPOINT_PATH_WHITESPACE_RE.test(candidate)) {
    return { ok: false, error: "AI review endpoint path must not contain whitespace" };
  }
  if (candidate.includes("?") || candidate.includes("#")) {
    return { ok: false, error: "AI review endpoint path must not contain a query string or fragment" };
  }
  if (candidate.includes("\\")) {
    return { ok: false, error: "AI review endpoint path must not contain backslashes" };
  }
  if (candidate.includes("//")) {
    return { ok: false, error: 'AI review endpoint path must not contain "//"' };
  }
  if (candidate.includes("..")) {
    return { ok: false, error: 'AI review endpoint path must not contain ".."' };
  }
  if (candidate.split("/").includes(".")) {
    return { ok: false, error: 'AI review endpoint path must not contain "." segments' };
  }
  const normalized = candidate === "/" ? "/" : candidate.replace(/\/+$/, "");
  return { ok: true, value: normalized };
}

/**
 * Hard absolute bounds for per-user global skills and global MCPs quotas.
 * Host operators may configure lower or higher host caps within `[min, max]`, and per-user
 * preferences always clamp strictly within `[min, min(max, hostCap)]`.
 */
export const STORAGE_LIMIT_BOUNDS = {
  globalSkillsMaxFolders: {
    min: 1,
    max: 10_000,
    default: MAX_GLOBAL_SKILLS,
  },
  globalSkillsMaxBytes: {
    min: 1024 * 1024,
    max: 4 * 1024 * 1024 * 1024,
    default: MAX_GLOBAL_SKILLS_TOTAL_BYTES,
  },
  globalMcpsMaxFolders: {
    min: 1,
    max: 10_000,
    default: MAX_GLOBAL_MCPS,
  },
  globalMcpsMaxBytes: {
    min: 1024 * 1024,
    max: 4 * 1024 * 1024 * 1024,
    default: MAX_GLOBAL_MCPS_TOTAL_BYTES,
  },
} as const;

export const DEFAULT_USER_STORAGE_LIMITS: UserStorageLimits = Object.freeze({
  globalSkills: Object.freeze({
    maxFolders: STORAGE_LIMIT_BOUNDS.globalSkillsMaxFolders.default,
    maxBytes: STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes.default,
  }),
  globalMcps: Object.freeze({
    maxFolders: STORAGE_LIMIT_BOUNDS.globalMcpsMaxFolders.default,
    maxBytes: STORAGE_LIMIT_BOUNDS.globalMcpsMaxBytes.default,
  }),
});

/**
 * Single source of truth for numeric system/user setting bounds across admin-server and mcp-relay
 * (AUD-V20-L07, AUD-V20-I06). `approvalTimeoutMs.max` is aligned at 600_000 ms (10 min) so it fits
 * inside Nginx and MCP transport timeouts.
 */
export const SETTINGS_LIMITS = {
  approvalTimeoutMs: {
    min: 5_000,
    max: 600_000,
    default: DEFAULTS.approvalTimeoutMs,
  },
  maxOutputBytes: {
    min: 1_024,
    max: 8 * 1024 * 1024,
    default: DEFAULTS.maxOutputBytes,
  },
  aiReviewTimeoutMs: {
    min: 5_000,
    max: 600_000,
    default: DEFAULTS.aiReviewTimeoutMs,
  },
  ...STORAGE_LIMIT_BOUNDS,
} as const;

export type GlobalStoreLimitKind = "globalSkills" | "globalMcps";

function boundsForStoreKind(kind: GlobalStoreLimitKind): {
  folders: { readonly min: number; readonly max: number; readonly default: number };
  bytes: { readonly min: number; readonly max: number; readonly default: number };
} {
  return kind === "globalSkills"
    ? {
        folders: STORAGE_LIMIT_BOUNDS.globalSkillsMaxFolders,
        bytes: STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes,
      }
    : {
        folders: STORAGE_LIMIT_BOUNDS.globalMcpsMaxFolders,
        bytes: STORAGE_LIMIT_BOUNDS.globalMcpsMaxBytes,
      };
}

function clampBoundedLimitInt(
  raw: unknown,
  bounds: { readonly min: number; readonly max: number; readonly default: number },
  hostCap?: number,
): number {
  const hasHostCap = typeof hostCap === "number" && Number.isFinite(hostCap);
  const effectiveMax = hasHostCap
    ? Math.max(bounds.min, Math.min(bounds.max, Math.trunc(hostCap)))
    : bounds.max;
  const fallback = hasHostCap
    ? effectiveMax
    : Math.max(bounds.min, Math.min(effectiveMax, bounds.default));
  if (typeof raw !== "number" || !Number.isFinite(raw)) return fallback;
  return Math.max(bounds.min, Math.min(effectiveMax, Math.trunc(raw)));
}

/**
 * Clamps one global store's `{ maxFolders, maxBytes }` strictly into `[min, min(max, hostCap)]`.
 * Missing or non-finite values fall back to the clamped host cap when provided, or the store default.
 */
export function clampGlobalStoreLimits(
  kind: GlobalStoreLimitKind,
  raw: Partial<GlobalStoreLimits> | null | undefined,
  hostCap?: Partial<GlobalStoreLimits> | null,
): GlobalStoreLimits {
  const bounds = boundsForStoreKind(kind);
  return {
    maxFolders: clampBoundedLimitInt(raw?.maxFolders, bounds.folders, hostCap?.maxFolders),
    maxBytes: clampBoundedLimitInt(raw?.maxBytes, bounds.bytes, hostCap?.maxBytes),
  };
}

/**
 * Clamps both globalSkills and globalMcps limits strictly into `[min, min(max, hostCap)]`.
 * Always returns a fresh object so shared defaults are never mutated.
 */
export function clampUserStorageLimits(
  raw:
    | {
        globalSkills?: Partial<GlobalStoreLimits> | null;
        globalMcps?: Partial<GlobalStoreLimits> | null;
      }
    | null
    | undefined,
  hostCaps?:
    | {
        globalSkills?: Partial<GlobalStoreLimits> | null;
        globalMcps?: Partial<GlobalStoreLimits> | null;
      }
    | null,
): UserStorageLimits {
  return {
    globalSkills: clampGlobalStoreLimits("globalSkills", raw?.globalSkills, hostCaps?.globalSkills),
    globalMcps: clampGlobalStoreLimits("globalMcps", raw?.globalMcps, hostCaps?.globalMcps),
  };
}

/**
 * Trust boundary for untrusted `user_settings.storage_limits_json` payloads.
 * Never throws, never mutates `raw`, and always returns fresh limits clamped within
 * `[min, min(max, hostCap)]`.
 */
export function normalizeUserStorageLimits(
  raw: unknown,
  hostCaps?: Partial<StorageLimitsHostCaps> | null,
): UserStorageLimits {
  const record = asRecord(raw);
  const rawSkills = asRecord(record?.globalSkills);
  const rawMcps = asRecord(record?.globalMcps);
  return clampUserStorageLimits(
    {
      globalSkills: rawSkills
        ? {
            maxFolders: typeof rawSkills.maxFolders === "number" ? rawSkills.maxFolders : undefined,
            maxBytes: typeof rawSkills.maxBytes === "number" ? rawSkills.maxBytes : undefined,
          }
        : undefined,
      globalMcps: rawMcps
        ? {
            maxFolders: typeof rawMcps.maxFolders === "number" ? rawMcps.maxFolders : undefined,
            maxBytes: typeof rawMcps.maxBytes === "number" ? rawMcps.maxBytes : undefined,
          }
        : undefined,
    },
    hostCaps,
  );
}

/** Canonical 36-char hyphenated UUID used for `owner_user_id` storage namespaces and internal routes. */
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Validates and normalises a tenant `ownerUserId` to a lowercase canonical UUID.
 * Shared by the relay and admin-server so a caller-supplied id can never traverse or alias another
 * user's directory under GLOBAL_SKILLS_DIR or GLOBAL_MCPS_DIR.
 */
export function validateOwnerUserId(userId: string): string {
  const trimmed = typeof userId === "string" ? userId.trim() : "";
  if (!UUID_PATTERN.test(trimmed)) {
    throw new Error(`invalid ownerUserId: expected a UUID, got ${JSON.stringify(userId)}`);
  }
  return trimmed.toLowerCase();
}

/**
 * The one set of bounds for the AI review decision policy. The console's maxLength, the admin server's
 * zod schema and this normaliser all read these, so the three cannot drift into disagreeing about what
 * a storable policy is.
 */
export const AI_REVIEW_POLICY_LIMITS = {
  maxRules: 50,
  maxRuleChars: 300,
  maxCustomInstructionsChars: 2_000,
  minProbability: 0.6,
  maxProbability: 0.99,
  defaultProbability: 0.6,
} as const;

/**
 * Defaults for a policy nobody configured: the three rule lists are silent, nothing above medium risk is
 * auto-approved, and every hard concern rejects. Only `ambiguous_intent` escalates, because a human
 * popup is the right answer to "the intent is unclear", not a refusal.
 *
 * The concern key order below is load-bearing: downstream lanes derive the concern list from
 * `Object.keys(concernActions)`, so a reordered object reorders the console's matrix.
 */
export const DEFAULT_AI_REVIEW_POLICY: AiReviewPolicy = Object.freeze({
  allowedRules: Object.freeze([]) as unknown as string[],
  deniedRules: Object.freeze([]) as unknown as string[],
  escalateRules: Object.freeze([]) as unknown as string[],
  maxAutoApproveRisk: "medium",
  minApproveProbability: AI_REVIEW_POLICY_LIMITS.defaultProbability,
  customInstructions: "",
  concernActions: Object.freeze({
    scope_escape: "reject",
    destructive: "reject",
    exfiltration: "reject",
    persistence_privilege: "reject",
    blocked_command: "reject",
    prompt_injection: "reject",
    resource_abuse: "reject",
    ambiguous_intent: "escalate",
  }),
});

/** Narrowing helper for untrusted JSON: arrays, functions and primitives are not settings objects. */
function asRecord(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  return raw as Record<string, unknown>;
}

/**
 * Keeps the first `maxRules` non-empty strings, each cut to `maxRuleChars`: an over-long rule is noise,
 * not a reason to drop the whole policy.
 */
function normalizeRuleList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const rules: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string") continue;
    const trimmed = entry.trim();
    if (trimmed === "") continue;
    rules.push(trimmed.slice(0, AI_REVIEW_POLICY_LIMITS.maxRuleChars));
    if (rules.length >= AI_REVIEW_POLICY_LIMITS.maxRules) break;
  }
  return rules;
}

/** Only a real number is clamped; a numeric string is a different intention and falls back. */
function normalizeProbability(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return AI_REVIEW_POLICY_LIMITS.defaultProbability;
  return Math.min(AI_REVIEW_POLICY_LIMITS.maxProbability, Math.max(AI_REVIEW_POLICY_LIMITS.minProbability, raw));
}

function normalizeMaxRisk(raw: unknown): AiReviewMaxRisk {
  // Legacy rows storing "high" (removed in v1.6.0, AUD-V15-L05) degrade safely to "medium".
  return raw === "low" || raw === "medium" ? raw : "medium";
}

function normalizeConcernAction(raw: unknown, fallback: AiReviewConcernAction): AiReviewConcernAction {
  // Legacy rows storing "allow" (removed in v1.6.0, AUD-V15-L05) degrade safely to the concern's default.
  return raw === "reject" || raw === "escalate" ? raw : fallback;
}

/** Cut, never trim: the console sends multiline text, and leading blank lines are the operator's. */
function normalizeCustomInstructions(raw: unknown): string {
  return typeof raw === "string" ? raw.slice(0, AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars) : "";
}

/**
 * Trust boundary for the stored `aiReview.policy`. It runs on every stored settings row — the admin
 * server's save and the relay's 5 s settings cache — so garbage has to degrade to the safe default
 * instead of throwing inside an approval path.
 *
 * It never throws and never mutates `raw`, and every call returns a fresh object with fresh arrays: the
 * defaults are shared module state, and handing them out by reference once would let a caller's edit
 * rewrite the default for every later request.
 */
export function normalizeAiReviewPolicy(raw: unknown): AiReviewPolicy {
  const record = asRecord(raw);
  const rawActions = asRecord(record?.concernActions);
  // Spread first, so an unknown key in `raw` has no route into the result: the object starts from
  // exactly the known concerns and only their values are replaced.
  const concernActions: Record<AiReviewConcern, AiReviewConcernAction> = {
    ...DEFAULT_AI_REVIEW_POLICY.concernActions,
  };
  for (const concern of Object.keys(DEFAULT_AI_REVIEW_POLICY.concernActions) as AiReviewConcern[]) {
    concernActions[concern] = normalizeConcernAction(
      rawActions?.[concern],
      DEFAULT_AI_REVIEW_POLICY.concernActions[concern],
    );
  }
  return {
    allowedRules: normalizeRuleList(record?.allowedRules),
    deniedRules: normalizeRuleList(record?.deniedRules),
    escalateRules: normalizeRuleList(record?.escalateRules),
    maxAutoApproveRisk: normalizeMaxRisk(record?.maxAutoApproveRisk),
    minApproveProbability: normalizeProbability(record?.minApproveProbability),
    customInstructions: normalizeCustomInstructions(record?.customInstructions),
    concernActions,
  };
}

/**
 * Parses `AI_REVIEW_ALLOWED_HTTP_ORIGINS` (comma- and/or whitespace-separated opt-in origins for
 * local development/testing) into a normalized `Set<string>` (AUD-V20-L06). Only unambiguous
 * `http:`/`https:` origins without embedded credentials survive.
 */
export function parseAllowedHttpOrigins(
  raw: string | undefined = process.env.AI_REVIEW_ALLOWED_HTTP_ORIGINS,
): Set<string> {
  const origins = new Set<string>();
  if (!raw) return origins;
  for (const part of raw.split(/[,\s]+/)) {
    const trimmed = part.trim();
    if (trimmed === "") continue;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      continue;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") continue;
    if (parsed.username !== "" || parsed.password !== "") continue;
    if (parsed.origin === "null") continue;
    origins.add(parsed.origin);
  }
  return origins;
}

function unbracketSsrfHost(hostname: string): string {
  const lowered = hostname.trim().toLowerCase();
  if (lowered.startsWith("[") && lowered.endsWith("]")) return lowered.slice(1, -1);
  return lowered;
}

function parseSsrfIpv4(raw: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw);
  if (!match) return null;
  const parts = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  for (let i = 0; i < 4; i += 1) {
    if (!Number.isInteger(parts[i]) || parts[i] < 0 || parts[i] > 255) return null;
    if (String(parts[i]) !== match[i + 1]) return null;
  }
  return [parts[0], parts[1], parts[2], parts[3]];
}

function isBlockedSsrfIpv4(a: number, b: number, c: number): boolean {
  if (a === 0) return true; // 0.0.0.0/8 unspecified / "this network"
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking / inter-network
  if (a >= 224) return true; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, broadcast
  return false;
}

function parseSsrfIpv6(raw: string): number[] | null {
  let addr = unbracketSsrfHost(raw);
  if (addr === "" || addr.includes("%")) return null;
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = parseSsrfIpv4(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parseGroup = (part: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/i.test(part)) return null;
    return Number.parseInt(part, 16);
  };
  if (halves.length === 2) {
    const leftRaw = halves[0] === "" ? [] : halves[0].split(":");
    const rightRaw = halves[1] === "" ? [] : halves[1].split(":");
    const missing = 8 - (leftRaw.length + rightRaw.length);
    if (missing < 1) return null;
    const groups: number[] = [];
    for (const part of leftRaw) {
      const value = parseGroup(part);
      if (value === null) return null;
      groups.push(value);
    }
    for (let i = 0; i < missing; i += 1) groups.push(0);
    for (const part of rightRaw) {
      const value = parseGroup(part);
      if (value === null) return null;
      groups.push(value);
    }
    return groups;
  }
  const parts = addr.split(":");
  if (parts.length !== 8) return null;
  const groups: number[] = [];
  for (const part of parts) {
    const value = parseGroup(part);
    if (value === null) return null;
    groups.push(value);
  }
  return groups;
}

function isBlockedSsrfIpv6(g: number[]): boolean {
  // ::/96 covers unspecified (::), loopback (::1), and deprecated IPv4-compatible (::a.b.c.d).
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true;
  // ::ffff:0:0/96 IPv4-mapped IPv6 and ::ffff:0:0:0/96 IPv4-translated.
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) return true;
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) return true;
  // NAT64 well-known 64:ff9b::/96 (check embedded IPv4) and local-use 64:ff9b:1::/48 (always blocked).
  if (g[0] === 0x0064 && g[1] === 0xff9b) {
    if (g[2] === 0x0001) return true;
    if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      if (isBlockedSsrfIpv4((g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff)) return true;
    }
  }
  // Teredo tunneling (2001:0000::/32) and deprecated 6to4 tunneling (2002::/16).
  if (g[0] === 0x2001 && g[1] === 0x0000) return true;
  if (g[0] === 0x2002) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA (incl. fd00:ec2::254)
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

/**
 * Shared SSRF IP blocklist used by both `mcp-relay` and `admin-server` (AUD-V20-L06).
 * Fails closed on any loopback, private, link-local, CGNAT, IETF/benchmark, ULA, site-local,
 * IPv4-mapped/translated, NAT64, Teredo, 6to4, multicast, zone-scoped, or unparseable IP string.
 */
export function isBlockedSsrfIp(raw: string): boolean {
  const host = unbracketSsrfHost(raw);
  if (host === "" || host.includes("%")) return true;
  const v4 = parseSsrfIpv4(host);
  if (v4) return isBlockedSsrfIpv4(v4[0], v4[1], v4[2]);
  const v6 = parseSsrfIpv6(host);
  if (v6) return isBlockedSsrfIpv6(v6);
  return true;
}

function isIpLiteralHost(unbracketedHost: string): boolean {
  return unbracketedHost.includes(":") || parseSsrfIpv4(unbracketedHost) !== null || isIP(unbracketedHost) !== 0;
}

/**
 * True when `hostname` is a forbidden SSRF target: localhost/loopback names, cloud metadata
 * hostnames, empty hostnames, or any IP literal rejected by `isBlockedSsrfIp` (AUD-V20-L06).
 */
export function isBlockedSsrfHost(hostname: string): boolean {
  const isBracketed = hostname.trim().startsWith("[") && hostname.trim().endsWith("]");
  const unwrapped = unbracketSsrfHost(hostname);
  const bare = unwrapped.replace(/\.+$/, "");
  if (bare === "") return true;
  if (bare === "localhost" || bare.endsWith(".localhost")) return true;
  if (bare === "ip6-localhost" || bare === "ip6-loopback") return true;
  if (
    bare === "metadata" ||
    bare === "metadata.google.internal" ||
    bare.endsWith(".metadata.google.internal") ||
    bare === "metadata.goog"
  ) {
    return true;
  }
  if (isBracketed || isIpLiteralHost(bare)) {
    return isBlockedSsrfIp(bare);
  }
  return false;
}

export type SafeAiReviewUrlValidation =
  | { ok: true; url: URL; allowlisted: boolean }
  | { ok: false; reason: string };

/**
 * Synchronous structural and static-host SSRF validator for `aiReview.baseUrl` shared by
 * `mcp-relay` and `admin-server` (AUD-V15-H02, AUD-V20-L06).
 */
export function validateSafeAiReviewUrl(
  rawUrl: string,
  allowedHttpOrigins: ReadonlySet<string> = parseAllowedHttpOrigins(),
): SafeAiReviewUrlValidation {
  const trimmed = rawUrl.trim();
  if (trimmed === "") return { ok: false, reason: "AI review base URL is empty" };
  // Check raw string too: WHATWG `new URL("https://host/path#").hash` is "" for an empty fragment/query.
  if (trimmed.includes("?") || trimmed.includes("#")) {
    return { ok: false, reason: "AI review base URL must not contain a query string or fragment" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: "AI review base URL is not a valid URL" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: "AI review base URL must use https" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "AI review base URL must not contain embedded credentials" };
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return { ok: false, reason: "AI review base URL must not contain a query string or fragment" };
  }
  if (parsed.origin === "null") {
    return { ok: false, reason: "AI review base URL has an opaque origin" };
  }

  const allowlisted = allowedHttpOrigins.has(parsed.origin);
  if (!allowlisted) {
    if (parsed.protocol !== "https:") {
      return { ok: false, reason: "AI review base URL must use https" };
    }
    if (isBlockedSsrfHost(parsed.hostname)) {
      return {
        ok: false,
        reason: "AI review base URL must not target localhost, metadata, or private network addresses",
      };
    }
  }
  return { ok: true, url: parsed, allowlisted };
}

export interface SsrfLookupAddress {
  address: string;
  family: number;
}

export type SsrfLookupFn = (hostname: string) => Promise<SsrfLookupAddress[]>;

export interface AssertSafeAiReviewUrlOptions {
  allowedHttpOrigins?: ReadonlySet<string>;
  lookup?: SsrfLookupFn;
  /** Skip DNS lookup (e.g. when a deterministic fetch stub is injected in unit tests). */
  skipDns?: boolean;
}

const defaultSsrfLookup: SsrfLookupFn = async (hostname) => {
  const rows = await dnsLookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => ({ address: row.address, family: row.family }));
};

/**
 * Full pre-fetch SSRF guard combining `validateSafeAiReviewUrl` with DNS resolution verification
 * so a public hostname resolving to any blocked IP range fails closed (AUD-V15-H02, AUD-V20-L06).
 */
export async function assertSafeAiReviewUrl(
  rawUrl: string,
  opts?: AssertSafeAiReviewUrlOptions,
): Promise<URL> {
  const checked = validateSafeAiReviewUrl(rawUrl, opts?.allowedHttpOrigins);
  if (!checked.ok) throw new Error(checked.reason);
  if (checked.allowlisted || opts?.skipDns) return checked.url;

  const host = unbracketSsrfHost(checked.url.hostname);
  if (isIpLiteralHost(host)) return checked.url;

  const lookupFn = opts?.lookup ?? defaultSsrfLookup;
  let addresses: SsrfLookupAddress[];
  try {
    addresses = await lookupFn(host);
  } catch {
    throw new Error("AI review host DNS resolution failed");
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new Error("AI review host DNS resolution returned no addresses");
  }
  for (const entry of addresses) {
    if (!entry || typeof entry.address !== "string" || isBlockedSsrfIp(entry.address)) {
      throw new Error("AI review host resolved to a blocked or private IP address");
    }
  }
  return checked.url;
}
