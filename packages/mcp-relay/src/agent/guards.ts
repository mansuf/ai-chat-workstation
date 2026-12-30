/**
 * Untrusted-input guards for /ws/agent: the authentication attempt limiter (AUD-M16, AUD-V15-L06),
 * the log field sanitiser (AUD-L04), the hello metadata sanitiser (AUD-V15-M11) and the hello
 * frame's resolvedShell parser (AUD-NEW-M06). All are pure — no clock of their own, no DB, no
 * socket — so the policy is unit-tested without MySQL or a server.
 */
import {
  MAX_SANDBOX_TIMEOUT_MS,
  MIN_SANDBOX_TIMEOUT_MS,
  type ResolvedShell,
  type ShellKind,
} from "@ai-chat-workstation/shared";

/** Maximum accepted length for the X-Workstation-Id upgrade header (UUID = 36 chars, AUD-V15-L06). */
export const MAX_WORKSTATION_ID_LEN = 36;
/** Maximum accepted length for the Bearer agent token before Argon2id verification (AUD-V15-L06). */
export const MAX_AGENT_TOKEN_LEN = 256;

/** Window a failed attempt counts against. */
export const AUTH_WINDOW_MS = 60_000;
/** Failed attempts allowed from one peer address inside one window. */
export const AUTH_MAX_PER_ADDRESS = 20;
/** Failed attempts allowed against one claimed workstation id inside one window. */
export const AUTH_MAX_PER_WORKSTATION = 10;
/** Hard cap on the bucket table: an unauthenticated caller cannot grow it. */
export const AUTH_MAX_ENTRIES = 4096;

export interface AgentAuthLimiterOptions {
  windowMs?: number;
  maxPerAddress?: number;
  maxPerWorkstation?: number;
  maxEntries?: number;
}

export interface AgentAuthLimiter {
  /** True when this attempt must be refused before any DB read or Argon2id verification. */
  blocked(address: string, workstationId: string, now?: number): boolean;
  /** Records one failed authentication against both keys. */
  recordFailure(address: string, workstationId: string, now?: number): void;
  /** Refunds one pre-reserved slot (e.g. on transient 503 busy or DB error, AUD-V15-H04). */
  refundFailure(address: string, workstationId: string, now?: number): void;
  /** Clears the workstation bucket and refunds only this attempt's IP slot (AUD-V20-M02). */
  reset(address: string, workstationId: string, now?: number): void;
  /** Test hook: the bucket table size, which never exceeds maxEntries. */
  size(): number;
}

interface Bucket {
  count: number;
  resetAt: number;
}

export function createAgentAuthLimiter(options: AgentAuthLimiterOptions = {}): AgentAuthLimiter {
  const windowMs = options.windowMs ?? AUTH_WINDOW_MS;
  const maxPerAddress = options.maxPerAddress ?? AUTH_MAX_PER_ADDRESS;
  const maxPerWorkstation = options.maxPerWorkstation ?? AUTH_MAX_PER_WORKSTATION;
  const maxEntries = options.maxEntries ?? AUTH_MAX_ENTRIES;
  const buckets = new Map<string, Bucket>();

  // Prefixed, so a peer address and a (peer, workstation) pair never share a bucket. Keying the
  // workstation counter on both peer and workstationId (AUD-V15-L06) ensures an attacker from
  // another IP cannot exhaust the legitimate agent's workstation bucket; NUL separates them so
  // IPv6 colons cannot collide across boundaries.
  const addressKey = (address: string): string => `ip:${address}`;
  const workstationKey = (address: string, workstationId: string): string =>
    `ws:${address}\0${workstationId.trim().toLowerCase()}`;

  /** Reads a bucket, dropping it first when its window has passed: pruning is lazy, never periodic. */
  function live(key: string, now: number): Bucket | null {
    const bucket = buckets.get(key);
    if (!bucket) return null;
    if (bucket.resetAt <= now) {
      buckets.delete(key);
      return null;
    }
    return bucket;
  }

  /** Evicts expired buckets, then the oldest insertion, so the table can never grow past maxEntries. */
  function makeRoom(now: number): void {
    for (const [key, bucket] of buckets) {
      if (buckets.size < maxEntries) return;
      // Map iteration is insertion order, so stop at the first bucket that is still live.
      if (bucket.resetAt > now) break;
      buckets.delete(key);
    }
    while (buckets.size >= maxEntries) {
      const oldest = buckets.keys().next();
      if (oldest.done) return;
      buckets.delete(oldest.value);
    }
  }

  function bump(key: string, now: number): void {
    if (buckets.size >= maxEntries) makeRoom(now);
    const bucket = live(key, now);
    if (!bucket) {
      buckets.delete(key);
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return;
    }
    bucket.count += 1;
  }

  function unbump(key: string, now: number): void {
    const bucket = live(key, now);
    if (!bucket) return;
    if (bucket.count <= 1) {
      buckets.delete(key);
    } else {
      bucket.count -= 1;
    }
  }

  return {
    blocked(address, workstationId, now = Date.now()) {
      if ((live(addressKey(address), now)?.count ?? 0) >= maxPerAddress) return true;
      return (live(workstationKey(address, workstationId), now)?.count ?? 0) >= maxPerWorkstation;
    },
    recordFailure(address, workstationId, now = Date.now()) {
      bump(addressKey(address), now);
      bump(workstationKey(address, workstationId), now);
    },
    refundFailure(address, workstationId, now = Date.now()) {
      unbump(addressKey(address), now);
      unbump(workstationKey(address, workstationId), now);
    },
    reset(address, workstationId, now = Date.now()) {
      // AUD-V20-M02: decrement only the 1 pre-reserved slot on the IP bucket instead of deleting
      // the whole IP counter, so an attacker holding one valid workstation credential cannot wipe
      // accumulated failures from probing other workstations on the same IP.
      unbump(addressKey(address), now);
      buckets.delete(workstationKey(address, workstationId));
    },
    size() {
      return buckets.size;
    },
  };
}

/** Longest log field kept; the rest is dropped rather than split across lines. */
export const LOG_FIELD_MAX = 200;

/**
 * A compromised agent must not be able to forge log lines or drive the operator's terminal: every
 * control character (newline, carriage return, ESC, NUL) collapses to one space, and the field is
 * capped. A non-string (a frame is untrusted JSON) logs as an empty field.
 */
export function sanitiseLogField(value: unknown, maxLength = LOG_FIELD_MAX): string {
  if (typeof value !== "string") return "";
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return cleaned.length > maxLength ? `${cleaned.slice(0, maxLength)}…` : cleaned;
}

/** Max lengths matching workstations.{hostname,os_platform,arch,agent_version} columns (AUD-V15-M11). */
export const HELLO_META_MAX = {
  hostname: 255,
  osPlatform: 64,
  arch: 32,
  agentVersion: 32,
} as const;

/**
 * Sanitises an untrusted hello metadata field before storing it in hub memory or the database
 * (AUD-V15-M11). Strips control characters (C0, DEL, C1, Unicode line/paragraph separators) and
 * `<`/`>` fence delimiters so a compromised agent cannot break out of AI-review prompt fences or
 * inject multi-line content, then clamps to the column width. Returns undefined when empty.
 */
export function sanitiseHelloField(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const cleaned = value.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029<>]+/g, "").trim();
  if (cleaned === "") return undefined;
  return cleaned.length > maxLength ? cleaned.slice(0, maxLength) : cleaned;
}

/** Longest executable a hello may report: it is a filesystem path, not a document. */
export const RESOLVED_SHELL_EXECUTABLE_MAX = 1024;

/** The seven members of the shared `ShellKind` union, kept in step with internal/routes.ts SHELL_KINDS. */
const SHELL_KINDS: ReadonlySet<string> = new Set(["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh", "custom"]);

/** C0 and DEL: the executable ends up in logs and the console, so it is held to the log-field rule. */
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/**
 * The shell an agent actually resolved, parsed from an untrusted hello frame (AUD-NEW-M06). Anything
 * that does not validate is undefined, and absent means "unknown", never a guessed fallback: the
 * console must keep showing the stored preference rather than a shell the agent may not have used.
 */
export function parseResolvedShell(value: unknown): ResolvedShell | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const record = value as Record<string, unknown>;
  if (typeof record.kind !== "string" || !SHELL_KINDS.has(record.kind)) return undefined;
  if (typeof record.fallback !== "boolean") return undefined;
  if (typeof record.executable !== "string") return undefined;
  const executable = record.executable.trim();
  if (executable === "" || executable.length > RESOLVED_SHELL_EXECUTABLE_MAX) return undefined;
  if (CONTROL_CHARS.test(executable)) return undefined;
  return { kind: record.kind as ShellKind, executable, fallback: record.fallback };
}

/**
 * The agent's configured SANDBOX_TIMEOUT_MS advertised in `hello`. Anything non-numeric,
 * non-finite, or non-positive returns undefined so older/broken frames fall back to the relay's
 * default (60 s). Valid values are clamped strictly to `[MIN_SANDBOX_TIMEOUT_MS, MAX_SANDBOX_TIMEOUT_MS]`.
 */
export function parseSandboxTimeoutMs(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return undefined;
  return Math.min(Math.max(Math.floor(value), MIN_SANDBOX_TIMEOUT_MS), MAX_SANDBOX_TIMEOUT_MS);
}
