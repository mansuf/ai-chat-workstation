/** Wire protocol for the relay <-> PC agent WebSocket (`/ws/agent`). */
import type {
  AgentConfig,
  ApprovalPopupPayload,
  McpBundle,
  McpFileMap,
  McpScope,
  ResolvedShell,
  SkillFileMap,
  ToolCallRecord,
} from "./types.ts";

/** Bumped whenever a frame's shape changes: 2 added the sandbox return value, 3 the background-process owner, 4 the owner filter on proc.list, 5 the blockedCommandsEnabled toggle on AgentConfig, 6 the skills.* RPC methods and `localSkillsDirs` on AgentConfig, 7 the optional resolvedShell on hello (additive: ws.ts only warns on a mismatch, so a deployed v1.3.0 agent keeps connecting), 8 the additive admin RPCs proc.status / proc.stop / proc.kill / config.apply (same rule as 7: ws.ts warns on a mismatch and never refuses the socket, so a v1.4.0 agent still connects and simply fails those four methods), 9 the additive mcp.* RPC methods (local MCP CRUD plus PC-Agent-only mcp.tools.list / mcp.tools.call) and `localMcpsDirs` on AgentConfig / ConfigApplyResult (same warning-only compatibility rule), 10 the optional `expectedContentHash` TOCTOU pin on `McpToolsListParams` / `McpToolsCallParams` (same warning-only compatibility rule), 11 the additive per-workstation security built-in toggles (`directoryScopeEnabled`, `symlinkGuardEnabled`, `secretFileFilterEnabled`, `childEnvSanitizationEnabled`) on `AgentConfig` (warning-only compatibility rule; omitted flags default to `true` fail-closed), 12 the optional `sandboxTimeoutMs` on hello (warning-only compatibility rule; omitted value falls back to DEFAULT_SANDBOX_TIMEOUT_MS). */
export const RELAY_PROTOCOL_VERSION = 12;

/** Single source of truth for sandbox execution timeout bounds across relay and pc-agent. */
export const MIN_SANDBOX_TIMEOUT_MS = 1_000;
export const DEFAULT_SANDBOX_TIMEOUT_MS = 60_000;
/** 30 minutes: fits comfortably under the 3600s /ws/agent timeout and 2460s /mcp proxy timeout. */
export const MAX_SANDBOX_TIMEOUT_MS = 1_800_000;

export type AgentToRelay =
  | {
      type: "hello";
      protocolVersion: number;
      workstationId: string;
      hostname: string;
      osPlatform: string;
      arch: string;
      agentVersion: string;
      /** Optional on purpose: a v1.3.0 agent omits it and the relay reports no shell instead of refusing the hello. */
      resolvedShell?: ResolvedShell;
      /** Optional on purpose: the agent's configured SANDBOX_TIMEOUT_MS default (clamped 1_000..1_800_000); older agents omit it. */
      sandboxTimeoutMs?: number;
    }
  | { type: "heartbeat"; ts: number }
  | { type: "rpc.result"; id: string; ok: boolean; result?: unknown; error?: { code: string; message: string } }
  | { type: "approval.decision"; id: string; status: "approved" | "rejected"; reason?: string }
  | { type: "log"; level: "info" | "warn" | "error"; message: string };

export type RelayToAgent =
  | { type: "hello.ack"; workstationId: string; serverTime: string; config: AgentConfig }
  | { type: "config.sync"; config: AgentConfig }
  | { type: "rpc"; id: string; method: AgentRpcMethod; params: unknown; timeoutMs?: number }
  | { type: "approval.popup"; request: ApprovalPopupPayload }
  | { type: "approval.dismiss"; id: string }
  | { type: "shutdown" };

export type AgentRpcMethod =
  | "code.execute"
  | "fs.browse"
  | "proc.list"
  | "proc.status"
  | "proc.stop"
  | "proc.kill"
  | "config.apply"
  | "skills.list"
  | "skills.read"
  | "skills.add"
  | "skills.update"
  | "skills.remove"
  | "mcp.list"
  | "mcp.read"
  | "mcp.add"
  | "mcp.update"
  | "mcp.remove"
  | "mcp.tools.list"
  | "mcp.tools.call";

export interface CodeExecuteParams {
  executionId: string;
  /**
   * Ownership key for background processes. The relay sends the OAuth client id, so every execution of
   * one connector shares one process table and its jobs survive between turns. Derived only from the
   * authenticated client, never from caller input.
   */
  ownerId: string;
  code: string;
  description: string;
  timeoutMs: number;
  memoryLimitBytes: number;
  config: AgentConfig;
}

/** Result payload of the `code.execute` RPC, produced by the PC agent, parsed by the relay. */
export interface CodeExecuteResult {
  executionId: string;
  exitStatus: "ok" | "error" | "timeout";
  stdoutText: string;
  /** JSON text of the sandbox's top-level `return` value (AUD-C03); null when it returned nothing. */
  returnValueJson: string | null;
  stderrText: string;
  durationMs: number;
  toolCalls: ToolCallRecord[];
}

export interface FsBrowseParams {
  path?: string;
}

export interface ProcListParams {
  /** OAuth client whose background jobs to list; absent means nothing is listed (fail closed). */
  ownerId?: string;
  /**
   * Relay internal admin routes only. MCP tools always send `ownerId` and never set this, so a
   * sandbox call can only ever observe its own connector's jobs.
   */
  includeAll?: boolean;
}

/**
 * `admin` is what widens a lookup past one owner, and it is the one field the sandbox can never reach:
 * only the relay's loopback admin routes set it, and they set it from the route, never from the MCP tool
 * params. An ordinary tool call carries `ownerId` and is filtered to it, which is what keeps sandbox and
 * MCP isolation intact while the console still manages every connector's jobs.
 */
export interface ProcStatusParams {
  procId: string;
  /** Tail of each captured stream to return; the agent clamps it. */
  tailLines?: number;
  admin?: boolean;
  ownerId?: string;
}

export interface ProcStopParams {
  procId: string;
  /** The soft stop's budget; proc.stop never escalates to a kill. */
  graceMs?: number;
  admin?: boolean;
  ownerId?: string;
}

export interface ProcKillParams {
  procId: string;
  /** `NodeJS.Signals` on purpose: it is exactly what the agent's `killProcess({ signal })` takes. */
  signal?: NodeJS.Signals;
  admin?: boolean;
  ownerId?: string;
}

/** Deterministic config push: the agent applies the config and answers with what it took. */
export interface ConfigApplyParams {
  config: AgentConfig;
}

export interface ConfigApplyResult {
  applied: true;
  activeFolder: string | null;
  localSkillsDirs: string[];
  localMcpsDirs: string[];
  /** Absent when the agent could not resolve a shell (no preference and no platform fallback). */
  resolvedShell?: ResolvedShell;
}

/**
 * Every skills.* call carries the whole AgentConfig it must be validated against. The agent then checks
 * directories against the scope in the frame it just received, so a config.sync landing between two calls
 * can never leave it writing through a revoked directory: no stale-scope window, exactly like
 * CodeExecuteParams. The relay always sends the freshly read row, never a cached copy.
 */
export interface SkillsListParams {
  config: AgentConfig;
  /** Explicit skills root; omitted scans localSkillsDirs, then <activeFolder>/.skills. */
  directory?: string;
}

export interface SkillsReadParams {
  config: AgentConfig;
  name: string;
  directory?: string;
  /** Relative path inside the skill folder; defaults to SKILL.md. */
  filePath?: string;
}

export interface SkillsAddParams {
  config: AgentConfig;
  name: string;
  content: string;
  files?: SkillFileMap;
  directory?: string;
}

export interface SkillsUpdateParams {
  config: AgentConfig;
  name: string;
  /** Omitted leaves SKILL.md unchanged; at least one of content, files or deleteFiles must be present. */
  content?: string;
  files?: SkillFileMap;
  deleteFiles?: string[];
  directory?: string;
}

export interface SkillsRemoveParams {
  config: AgentConfig;
  name: string;
  directory?: string;
}

/**
 * Every mcp.* call carries the whole AgentConfig it must be validated against (no stale-scope window,
 * mirroring Skills*Params and CodeExecuteParams). Runtime calls (`mcp.tools.list` / `mcp.tools.call`)
 * execute strictly on PC-Agent, never on the relay; for global MCPs the relay packages `bundle` and
 * streams it here for isolated local execution.
 */
export interface McpsListParams {
  config: AgentConfig;
  /** Explicit MCP root; omitted scans localMcpsDirs, then <activeFolder>/.mcps. */
  directory?: string;
}

export interface McpsReadParams {
  config: AgentConfig;
  name: string;
  directory?: string;
  /** Relative path inside the MCP folder; defaults to mcp.json. */
  filePath?: string;
}

export interface McpsAddParams {
  config: AgentConfig;
  name: string;
  /** Raw JSON string for mcp.json (validated via parseMcpManifest). */
  manifest: string;
  files?: McpFileMap;
  directory?: string;
}

export interface McpsUpdateParams {
  config: AgentConfig;
  name: string;
  /** Omitted leaves mcp.json unchanged; at least one of manifest, files or deleteFiles must be present. */
  manifest?: string;
  files?: McpFileMap;
  deleteFiles?: string[];
  directory?: string;
}

export interface McpsRemoveParams {
  config: AgentConfig;
  name: string;
  directory?: string;
}

export interface McpToolsListParams {
  config: AgentConfig;
  /** Ownership key for live MCP server pooling on PC-Agent. */
  ownerId: string;
  scope: McpScope;
  name: string;
  directory?: string;
  /** Present when scope === "global": packaged by the relay for PC-Agent-only execution. */
  bundle?: McpBundle;
  /** SHA-256 content hash pinned prior to permission gate (AUD-V20-M01); PC-Agent fails closed on drift. */
  expectedContentHash?: string;
  timeoutMs?: number;
}

export interface McpToolsCallParams {
  config: AgentConfig;
  /** Ownership key for live MCP server pooling on PC-Agent. */
  ownerId: string;
  scope: McpScope;
  name: string;
  toolName: string;
  arguments: Record<string, unknown>;
  directory?: string;
  /** Present when scope === "global": packaged by the relay for PC-Agent-only execution. */
  bundle?: McpBundle;
  /** SHA-256 content hash pinned prior to permission gate (AUD-V20-M01); PC-Agent fails closed on drift. */
  expectedContentHash?: string;
  timeoutMs?: number;
}

export function isAgentToRelay(msg: unknown): msg is AgentToRelay {
  return typeof msg === "object" && msg !== null && typeof (msg as { type?: unknown }).type === "string";
}
