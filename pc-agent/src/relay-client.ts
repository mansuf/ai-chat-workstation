/**
 * Outbound WSS client for `/ws/agent`. The relay never dials in, so the PC agent can sit
 * behind NAT; auth travels as headers because browsers cannot set them, but Bun can.
 */
import { arch, hostname, platform } from "node:os";
import {
  McpValidationError,
  RELAY_PROTOCOL_VERSION,
  type AdminProcInfo,
  type AgentConfig,
  type AgentRpcMethod,
  type AgentToRelay,
  type ApprovalPopupPayload,
  type CodeExecuteParams,
  type CodeExecuteResult,
  type ConfigApplyParams,
  type ConfigApplyResult,
  type FsBrowseParams,
  type McpToolsCallParams,
  type McpToolsListParams,
  type McpsAddParams,
  type McpsListParams,
  type McpsReadParams,
  type McpsRemoveParams,
  type McpsUpdateParams,
  PathScopeError,
  type ProcKillParams,
  type ProcListParams,
  type ProcStatusParams,
  type ProcStopParams,
  type RelayToAgent,
  type ResolvedShell,
  type ShellPreference,
  type SkillsAddParams,
  type SkillsListParams,
  type SkillsReadParams,
  type SkillsRemoveParams,
  type SkillsUpdateParams,
} from "@ai-chat-workstation/shared";
import pkg from "../package.json";
import type { AgentEnv } from "./env.ts";
import { SANDBOX_TIMEOUT_CAP_MS } from "./env.ts";
import { runSandbox, type SandboxResult } from "./sandbox/runner.ts";
import { buildSandboxTools } from "./sandbox/tools.ts";
import type { Scope } from "./tools/scope.ts";
import { browseDir } from "./tools/fs.ts";
import {
  getProcessStatus,
  getProcessStatusAdmin,
  killAllProcesses,
  killProcess,
  killProcessAdmin,
  listProcesses,
  listProcessesWithOwner,
  stopProcess,
  stopProcessAdmin,
} from "./tools/proc.ts";
import { addLocalSkill, listLocalSkills, readLocalSkill, removeLocalSkill, updateLocalSkill } from "./tools/skills.ts";
import {
  addLocalMcp,
  listLocalMcps,
  readLocalMcp,
  removeLocalMcp,
  updateLocalMcpDetailed,
} from "./tools/mcps.ts";
import { callMcpTool, evictAllMcpServers, killAllMcpServers, listMcpTools } from "./tools/mcp-runtime.ts";
import { showApprovalPopup, type PopupHandle } from "./popup/index.ts";
import { resolveShell } from "./security/shell.ts";

/**
 * `lib.dom` also declares WebSocket, so TypeScript picks its `(url, protocols)` overload and
 * hides Bun's header-capable one. The runtime is always Bun here.
 */
type BunWebSocketCtor = new (url: string, options: Bun.WebSocketOptions) => WebSocket;
const BunWebSocket = WebSocket as unknown as BunWebSocketCtor;

// One source of truth: the release version lives in package.json and the standalone build inlines it.
const AGENT_VERSION: string = pkg.version;
const HEARTBEAT_INTERVAL_MS = 20_000;
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;
const CLOSE_FLUSH_MS = 100;

/**
 * Close codes that mean "stop", not "try again": reconnecting only turns them into a loop that
 * fires about once per second forever (AUD-H08, AUD-V15-L06). 4000 is the relay replacing this
 * connection with a newer agent for the same WORKSTATION_ID; 4001 is an explicit admin disconnect.
 */
const TERMINAL_CLOSE_CODES: ReadonlySet<number> = new Set([4000, 4001]);

/**
 * The agent produces exactly the relay-facing half of the shared `CodeExecuteResult`; review
 * status is the relay's decision. Deriving the type keeps this file in step with
 * packages/shared/src/protocol.ts instead of hand-copying its fields (AUD-C03).
 */
export type CodeExecuteRpcResult = Pick<
  CodeExecuteResult,
  "executionId" | "exitStatus" | "stdoutText" | "returnValueJson" | "stderrText" | "durationMs" | "toolCalls"
>;

/** Retrying a terminal close code cannot succeed, and two agents on one id would kick each other forever. */
export function isTerminalCloseCode(code: number): boolean {
  return TERMINAL_CLOSE_CODES.has(code);
}

export function terminalCloseMessage(code: number, reason: string): string {
  const detail = reason.trim() === "" ? String(code) : `${code} ${reason}`;
  if (code === 4000) {
    return `another agent is already connected with this WORKSTATION_ID: the relay moved the session to it and closed this one (${detail}). Close the other agent window, or give this machine its own WORKSTATION_ID, then start this agent again. NOT reconnecting.`;
  }
  if (code === 4001) {
    return `this workstation was disconnected by an administrator (${detail}). Start the agent manually again when ready. NOT reconnecting.`;
  }
  return `the relay closed this connection with a terminal code (${detail}); NOT reconnecting`;
}

/**
 * Protocol 3 sends the OAuth client id as the background-process owner; a stale relay sends nothing,
 * so fall back to today's per-run scope. Derived only from the authenticated client, never from
 * caller input (design 1.3).
 */
export function ownerIdOf(params: Pick<CodeExecuteParams, "ownerId" | "executionId">): string {
  const ownerId = typeof params.ownerId === "string" ? params.ownerId.trim() : "";
  return ownerId === "" ? params.executionId : ownerId;
}

/**
 * An owner no connector holds: the sandbox always captures a client id or a fresh UUID, so listing
 * this owner answers nothing. A proc.list frame without a usable owner must fail closed.
 */
const NO_OWNER = "";

/**
 * proc.list answers for the authenticated client only. The relay sends its OAuth client id as
 * params.ownerId; a frame without one (a stale relay, or a caller that filled the field itself) must
 * not turn into "list every job on this machine", so it resolves to an owner that matches nothing.
 */
export function procListOwnerOf(params: unknown): string {
  const ownerId = typeof params === "object" && params !== null ? (params as ProcListParams).ownerId : undefined;
  return typeof ownerId === "string" && ownerId.trim() !== "" ? ownerId.trim() : NO_OWNER;
}

/**
 * proc.list's answer. `includeAll` is set by the relay's loopback admin routes only, so the unfiltered
 * branch is unreachable from an MCP tool or a sandbox run; without it the frame stays fail-closed on
 * the same owner `procListOwnerOf` resolves (nothing, for a frame that carried no owner).
 */
export function procListAnswerOf(params: unknown): { procs: AdminProcInfo[] } {
  const includeAll = typeof params === "object" && params !== null ? (params as ProcListParams).includeAll : undefined;
  if (includeAll === true) return { procs: listProcessesWithOwner(undefined) };
  // The owner-scoped answer carries no owner field by design; AdminProcInfo is only its wider name.
  return { procs: listProcesses(procListOwnerOf(params)) as AdminProcInfo[] };
}

/**
 * Which owner a proc.status / proc.stop / proc.kill frame is allowed to touch. An explicit ownerId
 * wins even for an admin caller, so the owner-scoped path is always the narrow one. `admin` must be
 * the boolean true: a wire value of "true" is junk, and answering it as admin would let one caller
 * reach another connector's jobs.
 */
export function procAdminOwnerOf(params: unknown, method: string): string | undefined {
  const source = typeof params === "object" && params !== null ? (params as { ownerId?: unknown; admin?: unknown }) : {};
  const ownerId = typeof source.ownerId === "string" ? source.ownerId.trim() : "";
  if (ownerId !== "") return ownerId;
  if (source.admin === true) return undefined;
  throw new Error(method + " requires admin: true or an explicit ownerId");
}

/** proc.status / proc.stop / proc.kill each name exactly one job; a frame without an id is an error result. */
function procIdOf(params: { procId?: unknown }, method: string): string {
  const procId = typeof params.procId === "string" ? params.procId.trim() : "";
  if (procId === "") throw new Error(`${method} requires a non-empty procId`);
  return procId;
}

/**
 * Cap on the JSON text of a sandbox return value, in bytes. The relay keeps it in one bounded history
 * column, so a larger value silently loses its whole audit row. Above the cap the value is replaced,
 * never cut: a truncated fragment would not parse.
 */
export const RETURN_VALUE_JSON_MAX_BYTES = 256 * 1024;

/**
 * A run that returned nothing is reported by the runner as the JSON text "null"; the wire contract
 * wants null there, never "" (AUD-C03).
 */
export function returnValueJsonOf(result: Pick<SandboxResult, "valueJson">): string | null {
  const json = result.valueJson;
  if (json === null || json === "null") return null;
  const bytes = Buffer.byteLength(json, "utf8");
  if (bytes <= RETURN_VALUE_JSON_MAX_BYTES) return json;
  return JSON.stringify({ truncated: true, bytes });
}

/**
 * The shell the agent will actually spawn, as the hello frame reports it (AUD-NEW-M06). The agent
 * cannot know the workstation preference before hello.ack, so the first hello reports the platform
 * default as an automatic choice (fallback: false — nothing was substituted) and a reconnect reports
 * the resolved preference, with fallback set only when that preference could not be honoured. Either
 * way it is what will be spawned, never a configured-but-unavailable preference.
 *
 * The wire type is the shared ResolvedShell ({ kind, executable, fallback }); the local one also
 * carries args, so the object is built field by field. A failed resolution returns an empty object,
 * leaving the optional field off a hello that is still valid.
 */
export function helloResolvedShell(pref: ShellPreference | null | undefined): { resolvedShell?: ResolvedShell } {
  try {
    const shell = resolveShell(pref);
    return { resolvedShell: { kind: shell.kind, executable: shell.executable, fallback: shell.fallback } };
  } catch {
    return {};
  }
}

/**
 * Every config array arrives off the wire, so each one is re-narrowed from `unknown` before anything
 * iterates it. Kept values stay verbatim: trimming a path would silently point it somewhere else, so
 * only unusable entries (non-strings, blank strings) and exact duplicates are dropped, in first-
 * occurrence order. There is no size cap because the AgentConfig contract has none.
 *
 * Containment is deliberately not checked here: resolveAllowedPath in the local skills store is that
 * gate (invariant 3). Filtering an out-of-scope root out here would hide the refusal instead of
 * reporting it, and loosening containment is never this function's business.
 */
export function normalizeAgentConfig(raw: AgentConfig): AgentConfig {
  // A non-object (or null) raw is runtime junk, not a crash: it passes through as an empty config.
  const source: Partial<AgentConfig> = typeof raw === "object" && raw !== null ? raw : {};
  return {
    ...source,
    allowedDirectories: cleanStringArray(source.allowedDirectories),
    localSkillsDirs: cleanStringArray(source.localSkillsDirs),
    localMcpsDirs: cleanStringArray(source.localMcpsDirs),
    blockedCommands: cleanStringArray(source.blockedCommands),
  } as AgentConfig;
}

function cleanStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const kept: string[] = [];
  const seen = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== "string" || entry.trim() === "" || seen.has(entry)) continue;
    seen.add(entry);
    kept.push(entry);
  }
  return kept;
}

/**
 * The acknowledgement `config.apply` answers with: the state this agent now holds, not the state that
 * was requested. The shell half is reused from the hello frame so a config push can never report a
 * different resolved shell than the socket announced.
 */
export function configApplyResultOf(config: AgentConfig): ConfigApplyResult {
  return {
    applied: true,
    activeFolder: config.activeFolder ?? null,
    localSkillsDirs: Array.isArray(config.localSkillsDirs) ? config.localSkillsDirs : [],
    localMcpsDirs: Array.isArray(config.localMcpsDirs) ? config.localMcpsDirs : [],
    ...helloResolvedShell(config.shellPreference),
  };
}

function sameStringArray(a: readonly string[] | null | undefined, b: readonly string[] | null | undefined): boolean {
  const left = Array.isArray(a) ? a : [];
  const right = Array.isArray(b) ? b : [];
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

/**
 * True when security-sensitive workstation scope or command-policy fields changed, requiring
 * immediate eviction of pooled stdio MCP servers so revoked directories/policies take effect
 * immediately (AUD-V20-M12).
 */
export function hasSecurityConfigChanged(prev: AgentConfig | null, next: AgentConfig): boolean {
  if (prev === null) return false;
  if ((prev.activeFolder ?? null) !== (next.activeFolder ?? null)) return true;
  if ((prev.blockedCommandsEnabled !== false) !== (next.blockedCommandsEnabled !== false)) return true;
  if (!sameStringArray(prev.allowedDirectories, next.allowedDirectories)) return true;
  if (!sameStringArray(prev.blockedCommands, next.blockedCommands)) return true;
  if (!sameStringArray(prev.localMcpsDirs, next.localMcpsDirs)) return true;
  return false;
}

export class RelayClient {
  private readonly env: AgentEnv;
  private socket: WebSocket | null = null;
  private connectionAbort: AbortController | null = null;
  private config: AgentConfig | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private attempt = 0;
  private readonly popups = new Map<string, PopupHandle>();

  constructor(env: AgentEnv) {
    this.env = env;
  }

  connect(): void {
    if (this.socket) return;
    this.stopped = false;
    this.openSocket();
  }

  async stop(reason = "agent shutdown"): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    // Abort in-flight code.execute and mcp.tools.* BEFORE tearing down children so no in-flight
    // handler can spawn a fresh child process or MCP server after cleanup runs (AUD-V20-M12).
    this.connectionAbort?.abort();
    this.connectionAbort = null;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.stopHeartbeat();
    this.dismissAllPopups();
    killAllProcesses();
    await killAllMcpServers();

    const socket = this.socket;
    this.socket = null;
    if (socket) {
      try {
        socket.close(1000, reason);
      } catch {
        // already closed
      }
      await Bun.sleep(CLOSE_FLUSH_MS);
    }
  }

  configSnapshot(): AgentConfig | null {
    return this.config;
  }

  private openSocket(): void {
    if (this.stopped) return;
    let socket: WebSocket;
    try {
      socket = new BunWebSocket(this.env.relayUrl, {
        headers: {
          Authorization: `Bearer ${this.env.agentToken}`,
          "X-Workstation-Id": this.env.workstationId,
        },
      });
    } catch (err) {
      this.log("error", `cannot open websocket: ${err instanceof Error ? err.message : String(err)}`);
      this.scheduleReconnect();
      return;
    }

    const connAbort = new AbortController();
    this.connectionAbort?.abort();
    this.connectionAbort = connAbort;
    this.socket = socket;
    socket.onopen = () => {
      this.attempt = 0;
      this.startHeartbeat();
      this.sendHello();
      this.log("info", `connected to relay ${this.env.relayUrl}`);
    };
    socket.onmessage = (event) => {
      void this.handleMessage(typeof event.data === "string" ? event.data : "", connAbort.signal);
    };
    socket.onerror = () => {
      this.log("error", "websocket transport error");
    };
    socket.onclose = (event) => {
      connAbort.abort();
      if (this.connectionAbort === connAbort) this.connectionAbort = null;
      this.stopHeartbeat();
      if (this.socket === socket) this.socket = null;
      // Dismiss any detached approval dialogs on every disconnect (including terminal 4000/4001)
      // so native popups are never orphaned on screen (AUD-V15-M14).
      this.dismissAllPopups();
      // A deliberate stop() has already killed everything; anything else was a real disconnect.
      if (this.stopped) return;
      // No child outlives the socket: while it is down the relay can neither observe nor control
      // these children, and the MCP session that spawned them is unreachable (design 1.4.10).
      killAllProcesses();
      if (isTerminalCloseCode(event.code)) {
        this.stopped = true;
        this.log("error", terminalCloseMessage(event.code, event.reason));
        void killAllMcpServers().finally(() => process.exit(1));
        return;
      }
      void killAllMcpServers();
      const detail = event.reason ? `${event.code} ${event.reason}` : String(event.code);
      this.log("warn", `relay disconnected (${detail}); reconnecting`);
      this.scheduleReconnect();
    };
  }

  private dismissAllPopups(): void {
    for (const handle of this.popups.values()) {
      try {
        handle.dismiss();
      } catch {
        // already dismissed
      }
    }
    this.popups.clear();
  }

  private scheduleReconnect(): void {
    if (this.stopped || this.reconnectTimer !== null) return;
    const backoff = Math.min(RECONNECT_BASE_MS * 2 ** this.attempt, RECONNECT_MAX_MS);
    const delay = backoff + Math.floor(Math.random() * 250);
    this.attempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.openSocket();
    }, delay);
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => this.send({ type: "heartbeat", ts: Date.now() }), HEARTBEAT_INTERVAL_MS);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private send(message: AgentToRelay): void {
    const socket = this.socket;
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    try {
      socket.send(JSON.stringify(message));
    } catch {
      // The close handler owns reconnection.
    }
  }

  private sendHello(): void {
    this.send({
      type: "hello",
      protocolVersion: RELAY_PROTOCOL_VERSION,
      workstationId: this.env.workstationId,
      hostname: hostname(),
      osPlatform: platform(),
      arch: arch(),
      agentVersion: AGENT_VERSION,
      sandboxTimeoutMs: this.env.sandboxTimeoutMs,
      ...helloResolvedShell(this.config?.shellPreference ?? null),
    });
  }

  private log(level: "info" | "warn" | "error", message: string): void {
    const line = `[pc-agent] ${message}`;
    if (level === "error") console.error(line);
    else if (level === "warn") console.warn(line);
    else console.log(line);
    this.send({ type: "log", level, message });
  }

  /** Both push paths report the same applied state, so the log says which config is live on this agent. */
  private logAppliedConfig(): void {
    const config = this.config;
    if (!config) return;
    this.log(
      "info",
      `configuration applied for ${this.env.workstationId}: activeFolder ${config.activeFolder ?? "(none)"}, ${config.localSkillsDirs.length} local skills dir(s), ${config.localMcpsDirs.length} local MCP dir(s)`,
    );
  }

  /**
   * Phase 0 finding: a local skills or MCP root that normalization drops used to vanish without a
   * word, which is how a workstation silently stopped seeing a folder. Every drop is now named with
   * its value.
   */
  private warnDroppedDirs(raw: AgentConfig, applied: AgentConfig, field: "localSkillsDirs" | "localMcpsDirs"): void {
    const value: unknown =
      typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>)[field] : undefined;
    const rawDirs: unknown[] = Array.isArray(value) ? value : [];
    // A kept value absorbs one raw occurrence in order, so a repeated root counts as dropped too.
    const remaining = new Map<string, number>();
    for (const entry of applied[field]) remaining.set(entry, (remaining.get(entry) ?? 0) + 1);
    const dropped = rawDirs.filter((entry) => {
      if (typeof entry !== "string") return true;
      const left = remaining.get(entry) ?? 0;
      if (left === 0) return true;
      remaining.set(entry, left - 1);
      return false;
    });
    if (dropped.length === 0) return;
    const shown = dropped.map((entry) => (typeof entry === "string" ? JSON.stringify(entry) : String(entry))).join(", ");
    this.log(
      "warn",
      `configuration for ${this.env.workstationId} dropped ${dropped.length} ${field} entr${dropped.length === 1 ? "y" : "ies"}: ${shown}`,
    );
  }

  private warnDroppedConfiguredDirs(raw: AgentConfig, applied: AgentConfig): void {
    this.warnDroppedDirs(raw, applied, "localSkillsDirs");
    this.warnDroppedDirs(raw, applied, "localMcpsDirs");
  }

  private async handleMessage(raw: string, signal?: AbortSignal): Promise<void> {
    if (raw === "") return;
    let message: RelayToAgent;
    try {
      message = JSON.parse(raw) as RelayToAgent;
    } catch {
      this.log("warn", "ignoring unparsable relay message");
      return;
    }
    if (typeof message !== "object" || message === null || typeof message.type !== "string") return;

    switch (message.type) {
      case "hello.ack": {
        const pushed = message.config;
        const prev = this.config;
        const next = normalizeAgentConfig(pushed);
        this.config = next;
        if (hasSecurityConfigChanged(prev, next)) {
          await evictAllMcpServers();
        }
        this.log("info", `registered as ${message.workstationId} (server time ${message.serverTime})`);
        this.warnDroppedConfiguredDirs(pushed, this.config);
        return;
      }
      case "config.sync": {
        const pushed = message.config;
        const prev = this.config;
        const next = normalizeAgentConfig(pushed);
        this.config = next;
        if (hasSecurityConfigChanged(prev, next)) {
          await evictAllMcpServers();
        }
        this.log("info", "configuration synchronised");
        this.logAppliedConfig();
        // Same Phase 0 rule as config.apply: a root this push could not keep is named, never silent.
        this.warnDroppedConfiguredDirs(pushed, this.config);
        return;
      }
      case "rpc":
        await this.handleRpc(message, signal);
        return;
      case "approval.popup":
        this.handleApprovalPopup(message.request);
        return;
      case "approval.dismiss": {
        const handle = this.popups.get(message.id);
        if (handle) {
          this.popups.delete(message.id);
          handle.dismiss();
        }
        return;
      }
      case "shutdown":
        this.log("info", "relay requested shutdown");
        await this.stop("relay shutdown");
        process.exit(0);
        return;
      default:
        return;
    }
  }

  private async handleRpc(message: Extract<RelayToAgent, { type: "rpc" }>, signal?: AbortSignal): Promise<void> {
    try {
      const result = await this.dispatchRpc(message.method, message.params, signal);
      this.send({ type: "rpc.result", id: message.id, ok: true, result });
    } catch (err) {
      this.send({
        type: "rpc.result",
        id: message.id,
        ok: false,
        error: { code: "agent_error", message: err instanceof Error ? err.message : String(err) },
      });
    }
  }

  private async dispatchRpc(method: AgentRpcMethod, params: unknown, signal?: AbortSignal): Promise<unknown> {
    if (this.stopped || signal?.aborted) {
      throw new Error("relay connection closed");
    }
    switch (method) {
      case "code.execute":
        return this.runCodeExecute(params as CodeExecuteParams, signal);
      // A push takes effect on this running agent, immediately: no restart, no new hello.ack.
      case "config.apply": {
        const raw = configParamOf(params);
        const prev = this.config;
        const config = normalizeAgentConfig(raw);
        this.config = config;
        if (hasSecurityConfigChanged(prev, config)) {
          await evictAllMcpServers();
        }
        this.logAppliedConfig();
        this.warnDroppedConfiguredDirs(raw, config);
        return configApplyResultOf(config);
      }
      case "fs.browse": {
        const config = this.requireConfig();
        const browse = (params ?? {}) as FsBrowseParams;
        return browseDir(scopeOf(config), browse.path);
      }
      case "proc.list":
        return procListAnswerOf(params);
      // Admin variants of the three lifecycle calls. `admin: true` comes from the relay's /internal
      // routes and from nowhere else, so a sandbox run can only ever name an owner it already owns.
      case "proc.status": {
        const frame = (params ?? {}) as ProcStatusParams;
        const procId = procIdOf(frame, "proc.status");
        const owner = procAdminOwnerOf(frame, "proc.status");
        return owner === undefined
          ? getProcessStatusAdmin(procId, frame.tailLines)
          : getProcessStatus({ procId, owner, tailLines: frame.tailLines });
      }
      case "proc.stop": {
        const frame = (params ?? {}) as ProcStopParams;
        const procId = procIdOf(frame, "proc.stop");
        const owner = procAdminOwnerOf(frame, "proc.stop");
        return owner === undefined
          ? stopProcessAdmin(procId, frame.graceMs)
          : stopProcess({ procId, owner, graceMs: frame.graceMs });
      }
      case "proc.kill": {
        const frame = (params ?? {}) as ProcKillParams;
        const procId = procIdOf(frame, "proc.kill");
        const owner = procAdminOwnerOf(frame, "proc.kill");
        return owner === undefined
          ? killProcessAdmin(procId, frame.signal)
          : killProcess({ procId, owner, signal: frame.signal });
      }
      // Local skills live on this machine, so the relay forwards the frame and the agent does the
      // scope work. Each frame carries the AgentConfig the relay just read, which is the only config
      // these calls may be trusted against (a config.sync in between must not widen a directory).
      case "skills.list": {
        const frame = (params ?? {}) as SkillsListParams;
        return { skills: skillsResult(() => listLocalSkills(skillsConfigOf(frame), frame)) };
      }
      case "skills.read": {
        const frame = (params ?? {}) as SkillsReadParams;
        return skillsResult(() => readLocalSkill(skillsConfigOf(frame), frame));
      }
      case "skills.add": {
        const frame = (params ?? {}) as SkillsAddParams;
        return skillsResult(() => addLocalSkill(skillsConfigOf(frame), frame));
      }
      case "skills.update": {
        const frame = (params ?? {}) as SkillsUpdateParams;
        return skillsResult(() => updateLocalSkill(skillsConfigOf(frame), frame));
      }
      case "skills.remove": {
        const frame = (params ?? {}) as SkillsRemoveParams;
        return skillsResult(() => removeLocalSkill(skillsConfigOf(frame), frame));
      }
      // Local MCP CRUD plus PC-Agent-only MCP execution (Invariant 15). Each frame carries the
      // AgentConfig the relay just read, so scope and blockedCommands cannot race a config push.
      case "mcp.list": {
        const frame = (params ?? {}) as McpsListParams;
        return { mcps: await mcpResult(() => listLocalMcps({ ...frame, config: mcpConfigOf(frame) })) };
      }
      case "mcp.read": {
        const frame = (params ?? {}) as McpsReadParams;
        return mcpResult(() => readLocalMcp({ ...frame, config: mcpConfigOf(frame) }));
      }
      case "mcp.add": {
        const frame = (params ?? {}) as McpsAddParams;
        return mcpResult(async () => ({
          created: true as const,
          mcp: await addLocalMcp({ ...frame, config: mcpConfigOf(frame) }),
        }));
      }
      case "mcp.update": {
        const frame = (params ?? {}) as McpsUpdateParams;
        return mcpResult(async () => {
          const result = await updateLocalMcpDetailed({ ...frame, config: mcpConfigOf(frame) });
          return {
            updated: true as const,
            mcp: result.mcp,
            writtenFiles: result.writtenFiles,
            deletedFiles: result.deletedFiles,
          };
        });
      }
      case "mcp.remove": {
        const frame = (params ?? {}) as McpsRemoveParams;
        return mcpResult(() => removeLocalMcp({ ...frame, config: mcpConfigOf(frame) }));
      }
      case "mcp.tools.list": {
        const frame = (params ?? {}) as McpToolsListParams;
        return mcpResult(() => listMcpTools({ ...frame, config: mcpConfigOf(frame) }, signal));
      }
      case "mcp.tools.call": {
        const frame = (params ?? {}) as McpToolsCallParams;
        return mcpResult(() => callMcpTool({ ...frame, config: mcpConfigOf(frame) }, signal));
      }
      default:
        throw new Error(`unsupported rpc method: ${String(method)}`);
    }
  }

  private requireConfig(): AgentConfig {
    if (!this.config) throw new Error("agent has not received a configuration from the relay yet");
    return this.config;
  }

  private async runCodeExecute(params: CodeExecuteParams, signal?: AbortSignal): Promise<CodeExecuteRpcResult> {
    if (this.stopped || signal?.aborted) {
      throw new Error("execution aborted: relay connection closed");
    }
    // Use the normalized config carried by this frame for this execution only so an older
    // in-flight code.execute can never overwrite a newer config pushed via config.apply /
    // config.sync (AUD-V15-L04).
    const config =
      params && typeof params.config === "object" && params.config !== null
        ? normalizeAgentConfig(params.config)
        : this.requireConfig();
    if (!config.activeFolder) throw new Error("workstation has no active folder configured");

    const startedAt = performance.now();
    const memoryCap = this.env.sandboxMemoryMb * 1024 * 1024;
    const requestedMemory = Number.isFinite(params.memoryLimitBytes) && params.memoryLimitBytes > 0 ? params.memoryLimitBytes : memoryCap;
    const requestedTimeout = Number.isFinite(params.timeoutMs) && params.timeoutMs > 0 ? params.timeoutMs : this.env.sandboxTimeoutMs;
    const effectiveTimeoutMs = Math.min(Math.floor(requestedTimeout), SANDBOX_TIMEOUT_CAP_MS);
    // Ownership is the OAuth client, not this run: jobs survive between turns (design 1.4.1).
    const toolSet = buildSandboxTools(config, ownerIdOf(params), { defaultBashTimeoutMs: effectiveTimeoutMs });

    // Nothing is killed when the run ends: normal completion, an error status and a thrown
    // exception all leave the owner's background jobs alive (AUD-C07). Only the run's own deadline
    // or a relay disconnect (signal) touches them, through the AbortSignal runSandbox hands every handler.
    const sandbox = await runSandbox({
      code: params.code,
      handlers: toolSet.handlers,
      timeoutMs: effectiveTimeoutMs,
      memoryLimitBytes: Math.min(requestedMemory, memoryCap),
      signal,
    });

    return {
      executionId: params.executionId,
      exitStatus: sandbox.status,
      stdoutText: sandbox.logs.join("\n"),
      returnValueJson: returnValueJsonOf(sandbox),
      stderrText: sandbox.errorText ?? "",
      durationMs: Math.round(performance.now() - startedAt),
      toolCalls: toolSet.records,
    };
  }

  private handleApprovalPopup(request: ApprovalPopupPayload): void {
    if (!request || typeof request.id !== "string" || this.popups.has(request.id)) return;
    const handle = showApprovalPopup(request);
    this.popups.set(request.id, handle);
    void handle.decision.then((decision) => {
      this.popups.delete(request.id);
      if (!decision) return;
      this.log("info", `local decision for ${request.id}: ${decision.status}`);
      this.send({
        type: "approval.decision",
        id: request.id,
        status: decision.status,
        ...(decision.status === "rejected" && decision.reason ? { reason: decision.reason } : {}),
      });
    });
  }
}

/**
 * A scope rejection must survive the RPC envelope as a stable code: the relay maps it to the
 * `path_out_of_scope` error of the skills contract, and `hub.rpc` only ever sees the message text.
 */
function skillsResult<T>(run: () => T): T {
  try {
    return run();
  } catch (err) {
    if (err instanceof PathScopeError) throw new Error(`path_out_of_scope: ${err.message}`);
    throw err;
  }
}

async function mcpResult<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof PathScopeError) throw new Error(`path_out_of_scope: ${err.message}`);
    if (err instanceof McpValidationError) throw new Error(`${err.code}: ${err.message}`);
    throw err;
  }
}

/** config.apply carries the whole AgentConfig; a frame without an object config is an error result. */
function configParamOf(params: unknown): AgentConfig {
  const config = typeof params === "object" && params !== null ? (params as ConfigApplyParams).config : undefined;
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new Error("config.apply requires the workstation AgentConfig");
  }
  return config;
}

/**
 * The config slice a skills.* frame is validated against. It arrives from the wire, so neither
 * directory list is trusted to be an array: an unvalidated `localSkillsDirs` must never reach
 * resolveScopedPath, exactly like `allowedDirectories`.
 */
function skillsConfigOf(frame: { config?: unknown }): AgentConfig {
  const config = frame.config;
  if (typeof config !== "object" || config === null) {
    throw new Error("skills.* frames must carry the workstation AgentConfig");
  }
  const raw = config as Partial<AgentConfig>;
  return {
    ...(raw as AgentConfig),
    allowedDirectories: Array.isArray(raw.allowedDirectories) ? raw.allowedDirectories : [],
    localSkillsDirs: Array.isArray(raw.localSkillsDirs) ? raw.localSkillsDirs : [],
    localMcpsDirs: Array.isArray(raw.localMcpsDirs) ? raw.localMcpsDirs : [],
  };
}

/** Same wire-narrowing guard as skillsConfigOf for mcp.* frames (local CRUD and runtime execution). */
function mcpConfigOf(frame: { config?: unknown }): AgentConfig {
  const config = frame.config;
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new Error("mcp.* frames must carry the workstation AgentConfig");
  }
  const raw = config as Partial<AgentConfig>;
  return {
    ...(raw as AgentConfig),
    allowedDirectories: Array.isArray(raw.allowedDirectories) ? raw.allowedDirectories : [],
    localSkillsDirs: Array.isArray(raw.localSkillsDirs) ? raw.localSkillsDirs : [],
    localMcpsDirs: Array.isArray(raw.localMcpsDirs) ? raw.localMcpsDirs : [],
    blockedCommands: Array.isArray(raw.blockedCommands) ? raw.blockedCommands : [],
  };
}

function scopeOf(config: AgentConfig): Scope {
  return {
    activeFolder: config.activeFolder,
    allowedDirectories: Array.isArray(config.allowedDirectories) ? config.allowedDirectories : [],
    directoryScopeEnabled: config.directoryScopeEnabled !== false,
    symlinkGuardEnabled: config.symlinkGuardEnabled !== false,
  };
}
