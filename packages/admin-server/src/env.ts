/** Environment for the admin server. Read lazily so tests can import modules without a full env. */
import { env, envBool, envInt, parseTrustedProxies } from "@ai-chat-workstation/shared";

export const FALLBACK_RELAY_MCP_URL = "https://relay.example.com/mcp";
export const FALLBACK_RELAY_WS_URL = "wss://relay.example.com/ws/agent";

export interface AdminEnv {
  port: number;
  host: string;
  adminBaseUrl: string;
  relayInternalUrl: string;
  internalSecret: string;
  cookieSecure: boolean;
  bootstrapUser: string | null;
  bootstrapPassword: string | null;
  sessionTtlHours: number;
  relayAgentUrl: string;
  relayMcpUrl: string;
  relayWsUrl: string;
  allowRegistration: boolean;
  trustedProxies: Set<string>;
}

/** Agent enrollment URL shown in the admin UI, derived from the relay's public base URL when unset. */
function deriveRelayAgentUrl(): string {
  const explicit = process.env.RELAY_URL?.trim();
  if (explicit) return explicit;
  const base = process.env.PUBLIC_BASE_URL?.trim();
  if (!base) return "";
  const trimmed = base.replace(/\/+$/, "");
  if (/^https:\/\//i.test(trimmed)) return `wss://${trimmed.slice("https://".length)}/ws/agent`;
  if (/^http:\/\//i.test(trimmed)) return `ws://${trimmed.slice("http://".length)}/ws/agent`;
  return `${trimmed.replace(/^http/, "ws")}/ws/agent`;
}

/** Public MCP endpoint URL derived from PUBLIC_BASE_URL with a generic non-personal fallback. */
function deriveRelayMcpUrl(): string {
  const base = process.env.PUBLIC_BASE_URL?.trim();
  if (!base) return FALLBACK_RELAY_MCP_URL;
  return `${base.replace(/\/+$/, "")}/mcp`;
}

function readEnv(): AdminEnv {
  // Trim whitespace-only bootstrap passwords to null so spaces are never treated as a real password (AUD-V20-L10).
  const rawBootstrapPassword = process.env.BOOTSTRAP_ADMIN_PASSWORD?.trim() ?? "";
  const agentUrl = deriveRelayAgentUrl();
  return {
    port: envInt("ADMIN_PORT", 8121),
    host: env("HOST", "127.0.0.1"),
    adminBaseUrl: env("ADMIN_BASE_URL", "http://127.0.0.1:8121"),
    relayInternalUrl: env("RELAY_INTERNAL_URL", "http://127.0.0.1:8120").replace(/\/+$/, ""),
    internalSecret: env("INTERNAL_API_SECRET", ""),
    cookieSecure: envBool("COOKIE_SECURE", false),
    bootstrapUser: process.env.BOOTSTRAP_ADMIN_USER?.trim() || null,
    bootstrapPassword: rawBootstrapPassword === "" ? null : rawBootstrapPassword,
    sessionTtlHours: Math.max(1, envInt("SESSION_TTL_HOURS", 8)),
    relayAgentUrl: agentUrl,
    relayMcpUrl: deriveRelayMcpUrl(),
    relayWsUrl: agentUrl || FALLBACK_RELAY_WS_URL,
    allowRegistration: envBool("ALLOW_REGISTRATION", true),
    trustedProxies: parseTrustedProxies(env("TRUSTED_PROXIES", "")),
  };
}

let cached: AdminEnv | null = null;

export function adminEnv(): AdminEnv {
  cached ??= readEnv();
  return cached;
}

/** Test hook: forget the memoised environment. */
export function resetEnvCache(): void {
  cached = null;
}
