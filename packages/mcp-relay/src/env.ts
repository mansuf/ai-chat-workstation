/** Relay process configuration. Resolved once at import; touches no network or database. */
import {
  DEFAULTS,
  env,
  envInt,
  normalizeAiReviewEndpointPath,
  STORAGE_LIMIT_BOUNDS,
  type StorageLimitsHostCaps,
} from "@ai-chat-workstation/shared";
import { parseTrustedProxies } from "./oauth/client-ip.ts";

const trimBase = (raw: string): string => raw.replace(/\/+$/, "");

export const PORT = envInt("PORT", 8120);
export const HOST = env("HOST", "127.0.0.1");
export const PUBLIC_BASE_URL = trimBase(env("PUBLIC_BASE_URL", `http://127.0.0.1:${PORT}`).trim());
/** Read by @ai-chat-workstation/shared's pool at first use; kept here so the whole config lives in one place. */
export const DATABASE_URL = process.env.DATABASE_URL ?? "";
/** Trimmed to match assertSecret in secrets.ts so trailing whitespace cannot desync boot checks from HMAC signing (AUD-V15-L12). */
export const INTERNAL_API_SECRET = (process.env.INTERNAL_API_SECRET ?? "").trim();
/**
 * Hops whose X-Forwarded-For may be believed (comma separated). Empty, the default, trusts
 * nothing: the rate limiter then keys on the socket peer, which the client cannot choose.
 */
export const TRUSTED_PROXIES = parseTrustedProxies(process.env.TRUSTED_PROXIES ?? "");
export const ADMIN_SERVER_INTERNAL_URL = trimBase(env("ADMIN_SERVER_INTERNAL_URL", "http://127.0.0.1:8121").trim());
export const AI_REVIEW_API_KEY = (process.env.AI_REVIEW_API_KEY ?? "").trim();
export const ACCESS_TOKEN_TTL_SECONDS = envInt("ACCESS_TOKEN_TTL_SECONDS", DEFAULTS.accessTokenTtlSeconds);
export const REFRESH_TOKEN_TTL_SECONDS = envInt("REFRESH_TOKEN_TTL_SECONDS", DEFAULTS.refreshTokenTtlSeconds);
export const APPROVAL_TIMEOUT_MS = envInt("APPROVAL_TIMEOUT_MS", DEFAULTS.approvalTimeoutMs);
export const MAX_OUTPUT_BYTES = envInt("MAX_OUTPUT_BYTES", DEFAULTS.maxOutputBytes);
function resolveEnvEndpointPath(raw: string | undefined): string {
  const checked = normalizeAiReviewEndpointPath(raw, DEFAULTS.aiReviewEndpointPath);
  return checked.ok ? checked.value : DEFAULTS.aiReviewEndpointPath;
}

function parseStorageCapEnv(
  primaryName: string,
  fallbackName: string,
  bounds: { readonly min: number; readonly max: number; readonly default: number },
): number {
  const fallbackValue = envInt(fallbackName, bounds.default, { min: 1 });
  const rawValue = envInt(primaryName, fallbackValue, { min: 1 });
  return Math.min(bounds.max, Math.max(bounds.min, rawValue));
}

export const AI_REVIEW_BASE_URL = trimBase(env("AI_REVIEW_BASE_URL", DEFAULTS.aiReviewBaseUrl));
export const AI_REVIEW_ENDPOINT_PATH = resolveEnvEndpointPath(process.env.AI_REVIEW_ENDPOINT_PATH);
export const AI_REVIEW_MODEL = env("AI_REVIEW_MODEL", DEFAULTS.aiReviewModel);
export const AI_REVIEW_TIMEOUT_MS = envInt("AI_REVIEW_TIMEOUT_MS", DEFAULTS.aiReviewTimeoutMs);

/**
 * Resolves the host-level ceilings for per-user global skills and global MCPs quotas from the
 * environment, strictly clamped to `STORAGE_LIMIT_BOUNDS`. Reading via this helper keeps unit
 * tests clean when toggling env caps in-process.
 */
export function getStorageLimitsHostCaps(): StorageLimitsHostCaps {
  return {
    globalSkills: {
      maxFolders: parseStorageCapEnv(
        "GLOBAL_SKILLS_MAX_FOLDERS",
        "MAX_GLOBAL_SKILLS",
        STORAGE_LIMIT_BOUNDS.globalSkillsMaxFolders,
      ),
      maxBytes: parseStorageCapEnv(
        "GLOBAL_SKILLS_MAX_TOTAL_BYTES",
        "MAX_GLOBAL_SKILLS_TOTAL_BYTES",
        STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes,
      ),
    },
    globalMcps: {
      maxFolders: parseStorageCapEnv(
        "GLOBAL_MCPS_MAX_FOLDERS",
        "MAX_GLOBAL_MCPS",
        STORAGE_LIMIT_BOUNDS.globalMcpsMaxFolders,
      ),
      maxBytes: parseStorageCapEnv(
        "GLOBAL_MCPS_MAX_TOTAL_BYTES",
        "MAX_GLOBAL_MCPS_TOTAL_BYTES",
        STORAGE_LIMIT_BOUNDS.globalMcpsMaxBytes,
      ),
    },
  };
}

export const GLOBAL_STORAGE_LIMITS_HOST_CAPS: StorageLimitsHostCaps = getStorageLimitsHostCaps();
export const GLOBAL_SKILLS_MAX_FOLDERS = GLOBAL_STORAGE_LIMITS_HOST_CAPS.globalSkills.maxFolders;
export const GLOBAL_SKILLS_MAX_TOTAL_BYTES = GLOBAL_STORAGE_LIMITS_HOST_CAPS.globalSkills.maxBytes;
export const GLOBAL_MCPS_MAX_FOLDERS = GLOBAL_STORAGE_LIMITS_HOST_CAPS.globalMcps.maxFolders;
export const GLOBAL_MCPS_MAX_TOTAL_BYTES = GLOBAL_STORAGE_LIMITS_HOST_CAPS.globalMcps.maxBytes;

/** Global skills live on the relay host. The store creates it lazily on first write, so a missing directory cannot crash boot. */
export const GLOBAL_SKILLS_DIR = env("GLOBAL_SKILLS_DIR", "./data/skills");

/** Global MCP bundles live on the relay host (executed strictly on PC-Agent, never on the relay). */
export const GLOBAL_MCPS_DIR = env("GLOBAL_MCPS_DIR", "./data/mcps");

/** RFC 8707 resource identifier this relay serves; tokens are bound to it. */
export const MCP_RESOURCE_URL = `${PUBLIC_BASE_URL}/mcp`;
export const PROTECTED_RESOURCE_METADATA_URL = `${PUBLIC_BASE_URL}/.well-known/oauth-protected-resource`;

/** Code lifetime is deliberately short: the browser hands it to the client immediately. */
export const AUTH_CODE_TTL_SECONDS = 300;

// ---------------------------------------------------------------- OAuth error return

/**
 * Origins an authorization *error* page may bounce the browser back to: HTTPS only, plus the
 * plain-HTTP loopback fallbacks a local MCP client legitimately uses.
 */
export const DEFAULT_OAUTH_ERROR_REDIRECT_ORIGINS =
  "https://gemini.google.com,https://oauth-redirect.googleusercontent.com,https://claude.ai,https://chatgpt.com,http://localhost,http://127.0.0.1,http://[::1]";

/**
 * True only for a loopback hostname over plain HTTP. Never throws: this runs on a request path,
 * and a malformed string is simply not loopback.
 *
 * new URL("http://[::1]:3000").hostname keeps the brackets ([::1]) on current runtimes, but the
 * unbracketed form is accepted too, so a runtime change cannot silently drop the IPv6 case.
 */
export function isLoopbackOrigin(origin: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:") return false;
  const host = parsed.hostname;
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

/**
 * The trust boundary for the error-page return redirect: an operator typo, a hostile
 * "http://evil.com" entry or a javascript:/data:/file: URL can never become a trusted origin,
 * because only HTTPS or genuine loopback survives. Pure, so it is directly testable.
 */
export function parseTrustedErrorOrigins(spec: string): ReadonlySet<string> {
  const trusted = new Set<string>();
  for (const entry of spec.split(",")) {
    const trimmed = entry.trim();
    if (trimmed === "") continue;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      continue;
    }
    const origin = parsed.origin;
    // "null" is the opaque origin of data:/file:/javascript:, never a navigable target.
    if (origin === "null") continue;
    if (parsed.protocol === "https:" || isLoopbackOrigin(origin)) trusted.add(origin);
  }
  return trusted;
}

/** The env var REPLACES the default rather than extending it: an operator who names origins means those. */
export const OAUTH_ERROR_REDIRECT_ORIGINS: ReadonlySet<string> = parseTrustedErrorOrigins(
  process.env.OAUTH_ERROR_REDIRECT_ORIGINS ?? DEFAULT_OAUTH_ERROR_REDIRECT_ORIGINS,
);
