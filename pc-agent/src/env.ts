/** PC agent runtime configuration, validated before anything touches the relay. */
import { DEFAULT_SANDBOX_TIMEOUT_MS, MAX_SANDBOX_TIMEOUT_MS } from "@ai-chat-workstation/shared";

export interface AgentEnv {
  relayUrl: string;
  workstationId: string;
  agentToken: string;
  sandboxMemoryMb: number;
  sandboxTimeoutMs: number;
}

export const SANDBOX_TIMEOUT_CAP_MS = MAX_SANDBOX_TIMEOUT_MS;
const REQUIRED_VARS = ["RELAY_URL", "WORKSTATION_ID", "AGENT_TOKEN"] as const;

export class EnvError extends Error {}

function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return bare === "localhost" || bare === "::1" || /^127(?:\.\d{1,3}){3}$/.test(bare);
}

/**
 * The relay URL is the agent's only outbound address, so a typo must fail here instead of inside
 * the reconnect loop. ws:// is allowed for a relay reached over WireGuard or loopback, with an
 * explicit warning whenever ws:// targets a non-loopback host (AUD-V20-L13).
 */
function relayUrl(raw: string): string {
  const value = raw.trim();
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new EnvError(`RELAY_URL is not a valid URL: ${value === "" ? "(empty)" : value}`);
  }
  if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new EnvError(`RELAY_URL must use ws:// or wss://, not ${parsed.protocol}`);
  }
  if (parsed.protocol === "ws:" && !isLoopbackHost(parsed.hostname)) {
    console.warn(
      `[pc-agent] WARNING: RELAY_URL uses unencrypted ws:// against non-loopback host "${parsed.hostname}". Use wss:// unless traffic runs over a trusted private tunnel.`,
    );
  }
  return value;
}

function positiveInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return Math.floor(parsed);
}

export function loadEnv(source: Record<string, string | undefined> = process.env): AgentEnv {
  const missing = REQUIRED_VARS.filter((name) => (source[name] ?? "").trim() === "");
  if (missing.length > 0) {
    throw new EnvError(`missing required environment variable(s): ${missing.join(", ")}`);
  }

  const sandboxMemoryMb = positiveInt(source.SANDBOX_MEMORY_MB, 64);
  if (sandboxMemoryMb < 8 || sandboxMemoryMb > 1024) {
    throw new EnvError("SANDBOX_MEMORY_MB must be between 8 and 1024");
  }

  return {
    relayUrl: relayUrl(source.RELAY_URL!),
    workstationId: source.WORKSTATION_ID!.trim(),
    agentToken: source.AGENT_TOKEN!.trim(),
    sandboxMemoryMb,
    sandboxTimeoutMs: Math.min(positiveInt(source.SANDBOX_TIMEOUT_MS, DEFAULT_SANDBOX_TIMEOUT_MS), SANDBOX_TIMEOUT_CAP_MS),
  };
}

export function loadEnvOrExit(): AgentEnv {
  try {
    return loadEnv();
  } catch (err) {
    console.error(`pc-agent: ${err instanceof Error ? err.message : String(err)}`);
    console.error("Set RELAY_URL, WORKSTATION_ID and AGENT_TOKEN (see .env.example), then run the agent again.");
    process.exit(1);
  }
}
