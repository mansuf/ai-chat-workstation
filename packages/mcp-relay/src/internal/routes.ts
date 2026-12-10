/**
 * HMAC-authenticated loopback API for admin-server. Every request is verified against the
 * raw body before routing; the response is always the InternalResponse envelope.
 */
import type {
  AgentConfig,
  AgentRpcMethod,
  AiReviewProbeRequest,
  ConfigApplyParams,
  ConfigSyncStatus,
  EffectiveUserSettings,
  GlobalMcpsListResponse,
  GlobalSkillsListResponse,
  InternalResponse,
  McpManifest,
  ProcKillParams,
  ProcListParams,
  ProcStatusParams,
  ProcStopParams,
  ShellKind,
  SystemSettings,
  UserRevokeResult,
  UserStorageLimits,
} from "@ai-chat-workstation/shared";
import {
  createReplayGuard,
  INTERNAL_CLOSE_CLIENT_SESSIONS_PATH,
  INTERNAL_MAX_SKEW_MS,
  INTERNAL_NONCE_HEADER,
  INTERNAL_SIGNATURE_HEADER,
  INTERNAL_TIMESTAMP_HEADER,
  internalError,
  internalOk,
  normalizeUserStorageLimits,
  RELAY_INTERNAL_PATHS,
  validateMcpDirectory,
  validateOwnerUserId,
  validateSkillsDirectory,
  verifyInternalRequest,
} from "@ai-chat-workstation/shared";
import { parseResolvedShell } from "../agent/guards.ts";
import { ADMIN_DISCONNECT_CLOSE_CODE, hub } from "../agent/hub.ts";
import { expirePendingApprovalsForUser } from "../db/approvals.repo.ts";
import {
  getAiReviewStatus,
  getEffectiveSettingsForUser,
  getSettings,
  invalidateSettings,
  invalidateUserSettingsCache,
} from "../db/settings.repo.ts";
import { getStorageLimitsHostCaps, INTERNAL_API_SECRET } from "../env.ts";
import { closeSessionsForClient, closeSessionsForUser } from "../mcp/transport.ts";
import {
  McpStoreError,
  addGlobalMcp,
  globalMcpsUsage,
  listGlobalMcps,
  purgeUserGlobalMcps,
  readGlobalMcp,
  removeGlobalMcp,
  updateGlobalMcp,
} from "../mcps/store.ts";
import { probeAiReview } from "../pipeline/ai-review.ts";
import { decideApproval } from "../pipeline/approvals.ts";
import {
  SkillStoreError,
  addGlobalSkill,
  listGlobalSkills,
  purgeUserGlobalSkills,
  readGlobalSkill,
  removeGlobalSkill,
  storeUsage,
  updateGlobalSkill,
} from "../skills/store.ts";
import { internalPeerProblem } from "./guard.ts";

/**
 * The builders percent-encode every argument, so a `:param` placeholder handed to one comes back as
 * `%3Aparam`. Decoding it again recovers the template the route is matched against, which is what keeps
 * this file derived from the shared builders instead of from a copy of their paths.
 */
function internalTemplate(path: string): string {
  return decodeURIComponent(path);
}

/**
 * Derived from a shared template, never re-typed: escaping the literal and then letting each `:param`
 * segment match exactly one path segment keeps the relay and admin-server from drifting apart on a path
 * only one of them remembers to change (AUD-NEW-M04).
 */
function routeFrom(template: string, ...params: string[]): RegExp {
  let pattern = template.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  for (const param of params) pattern = pattern.replace(`:${param}`, "([^/]+)");
  return new RegExp(`^${pattern}/?$`);
}

const WORKSTATIONS_ROUTE = /^\/internal\/workstations\/?$/;
const WORKSTATION_ROUTE = /^\/internal\/workstations\/([^/]+)(?:\/(config|browse|disconnect))?\/?$/;
const APPROVAL_DECISION_ROUTE = /^\/internal\/approvals\/([^/]+)\/decision\/?$/;
const AI_REVIEW_TEST_ROUTE = routeFrom(RELAY_INTERNAL_PATHS.aiReviewTest);
const CLOSE_CLIENT_SESSIONS_ROUTE = new RegExp(
  "^" +
    INTERNAL_CLOSE_CLIENT_SESSIONS_PATH.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(":clientId", "([^/]+)") +
    "/?$",
);
const WORKSTATION_PROCESSES_ROUTE = routeFrom(internalTemplate(RELAY_INTERNAL_PATHS.workstationProcesses(":id")), "id");
const WORKSTATION_PROCESS_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.workstationProcessStatus(":id", ":procId")),
  "id",
  "procId",
);
const WORKSTATION_PROCESS_STOP_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.workstationProcessStop(":id", ":procId")),
  "id",
  "procId",
);
const WORKSTATION_PROCESS_KILL_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.workstationProcessKill(":id", ":procId")),
  "id",
  "procId",
);
const USER_GLOBAL_SKILLS_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.userGlobalSkills(":userId")),
  "userId",
);
const USER_GLOBAL_SKILL_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.userGlobalSkill(":userId", ":name")),
  "userId",
  "name",
);
const USER_GLOBAL_MCPS_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.userGlobalMcps(":userId")),
  "userId",
);
const USER_GLOBAL_MCP_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.userGlobalMcp(":userId", ":name")),
  "userId",
  "name",
);
const USER_REVOKE_ROUTE = routeFrom(internalTemplate(RELAY_INTERNAL_PATHS.userRevoke(":userId")), "userId");
const USER_SETTINGS_INVALIDATE_ROUTE = routeFrom(
  internalTemplate(RELAY_INTERNAL_PATHS.userSettingsInvalidate(":userId")),
  "userId",
);
const SETTINGS_INVALIDATE_ROUTE = routeFrom(RELAY_INTERNAL_PATHS.settingsInvalidate);
const AI_REVIEW_STATUS_ROUTE = routeFrom(RELAY_INTERNAL_PATHS.aiReviewStatus);
const STORAGE_LIMITS_ROUTE = routeFrom(RELAY_INTERNAL_PATHS.storageLimits);

const BROWSE_TIMEOUT_MS = 15_000;
const PROC_RPC_TIMEOUT_MS = 10_000;
/** A soft stop has to wait for its grace budget on the agent side, so it gets a longer leash than a read. */
const PROC_STOP_TIMEOUT_MS = 20_000;
const CONFIG_APPLY_TIMEOUT_MS = 5_000;
/** Hard cap on general /internal/* request bodies before HMAC verification (AUD-V15-L07). */
export const MAX_INTERNAL_BODY_BYTES = 5 * 1024 * 1024;
/** Elevated cap ONLY for per-user global skill/MCP write endpoints (up to 50 files x 256 KiB, AUD-V20-I01). */
export const MAX_INTERNAL_UPLOAD_BODY_BYTES = 16 * 1024 * 1024;
const INTERNAL_NONCE_HEX = /^[0-9a-f]{16,128}$/i;
/** A captured loopback request must not be replayable for the rest of its timestamp window. */
const replayGuard = createReplayGuard();
const PERMISSION_MODES = ["request_review", "auto", "full_access"];
const SHELL_KINDS: ShellKind[] = ["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh", "custom"];
const SIGNAL_PATTERN = /^SIG[A-Z0-9]{1,15}$/;

function envelope(body: InternalResponse<unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isStringMap(value: unknown): value is Record<string, string> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.values(value).every((item) => typeof item === "string")
  );
}

function isManifestInput(value: unknown): value is string | McpManifest {
  return typeof value === "string" || (typeof value === "object" && value !== null && !Array.isArray(value));
}

/** A malformed percent-escape is the caller's mistake, so it answers 400 instead of reaching the 500 handler. */
function decodeSegment(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function parseUserId(raw: string): string | null {
  try {
    return validateOwnerUserId(raw);
  } catch {
    return null;
  }
}

function requestParameter(url: URL, body: Record<string, unknown> | null, key: string): unknown {
  const fromBody = body?.[key];
  if (fromBody !== undefined && fromBody !== null) return fromBody;
  return url.searchParams.get(key) ?? undefined;
}

function integerAtLeast(value: unknown, floor: number): number | undefined {
  const parsed = typeof value === "number" ? value : typeof value === "string" ? Number(value) : Number.NaN;
  return Number.isInteger(parsed) && parsed >= floor ? parsed : undefined;
}

function offlineResponse(): Response {
  return envelope(internalError("workstation_offline", "workstation is not connected"), 409);
}

async function forwardedRpc(
  workstationId: string,
  method: AgentRpcMethod,
  params: unknown,
  timeoutMs: number,
): Promise<Response> {
  if (!hub.isOnline(workstationId)) return offlineResponse();
  try {
    return envelope(internalOk(await hub.rpc(workstationId, method, params, timeoutMs)));
  } catch (err) {
    return envelope(internalError("rpc_failed", err instanceof Error ? err.message : "agent rpc failed"), 502);
  }
}

async function resolveUserStorageLimits(userId: string): Promise<UserStorageLimits> {
  const hostCaps = getStorageLimitsHostCaps();
  try {
    const effective = await getEffectiveSettingsForUser(userId);
    return normalizeUserStorageLimits(effective?.storageLimits, hostCaps);
  } catch {
    return normalizeUserStorageLimits(null, hostCaps);
  }
}

function skillErrorResponse(err: SkillStoreError): Response {
  const status = err.code === "not_found" ? 404 : err.code === "conflict" || err.code === "quota_exceeded" ? 409 : 422;
  return envelope(internalError(err.code, err.message), status);
}

async function skillAnswer(run: () => Promise<unknown>): Promise<Response> {
  try {
    return envelope(internalOk(await run()));
  } catch (err) {
    if (err instanceof SkillStoreError) return skillErrorResponse(err);
    throw err;
  }
}

function mcpErrorResponse(err: McpStoreError): Response {
  const status = err.code === "not_found" ? 404 : err.code === "conflict" || err.code === "quota_exceeded" ? 409 : 422;
  return envelope(internalError(err.code, err.message), status);
}

async function mcpAnswer(run: () => Promise<unknown>): Promise<Response> {
  try {
    return envelope(internalOk(await run()));
  } catch (err) {
    if (err instanceof McpStoreError) return mcpErrorResponse(err);
    throw err;
  }
}

function skillsDirectories(value: unknown, workstationId: string): string[] {
  if (!isStringArray(value)) return [];
  const kept: string[] = [];
  const dropped: string[] = [];
  for (const directory of value) {
    try {
      kept.push(validateSkillsDirectory(directory));
    } catch (err) {
      dropped.push(`${JSON.stringify(directory)} (${err instanceof Error ? err.message : String(err)})`);
    }
  }
  if (dropped.length > 0) {
    const count = dropped.length === 1 ? "1 entry" : `${dropped.length} entries`;
    console.warn(`[internal] workstation ${workstationId}: dropped ${count} from localSkillsDirs:`, dropped.join("; "));
  }
  return kept;
}

function mcpsDirectories(value: unknown, workstationId: string): string[] {
  if (!isStringArray(value)) return [];
  const kept: string[] = [];
  const dropped: string[] = [];
  for (const directory of value) {
    try {
      kept.push(validateMcpDirectory(directory));
    } catch (err) {
      dropped.push(`${JSON.stringify(directory)} (${err instanceof Error ? err.message : String(err)})`);
    }
  }
  if (dropped.length > 0) {
    const count = dropped.length === 1 ? "1 entry" : `${dropped.length} entries`;
    console.warn(`[internal] workstation ${workstationId}: dropped ${count} from localMcpsDirs:`, dropped.join("; "));
  }
  return kept;
}

/** Rejects anything that is not a complete, coherent AgentConfig for the id in the path. */
export function parseAgentConfig(value: unknown, expectedId: string): AgentConfig | null {
  const record = asRecord(value);
  if (record.id !== expectedId) return null;
  const activeFolder = record.activeFolder;
  if (activeFolder !== null && typeof activeFolder !== "string") return null;
  if (!isStringArray(record.allowedDirectories) || !isStringArray(record.blockedCommands)) return null;
  if (record.blockedCommandsEnabled !== undefined && typeof record.blockedCommandsEnabled !== "boolean") return null;
  if (record.directoryScopeEnabled !== undefined && typeof record.directoryScopeEnabled !== "boolean") return null;
  if (record.symlinkGuardEnabled !== undefined && typeof record.symlinkGuardEnabled !== "boolean") return null;
  if (record.secretFileFilterEnabled !== undefined && typeof record.secretFileFilterEnabled !== "boolean") return null;
  if (record.childEnvSanitizationEnabled !== undefined && typeof record.childEnvSanitizationEnabled !== "boolean") return null;
  if (record.localSkillsDirs !== undefined && !isStringArray(record.localSkillsDirs)) return null;
  if (record.localMcpsDirs !== undefined && !isStringArray(record.localMcpsDirs)) return null;
  if (typeof record.permissionMode !== "string" || !PERMISSION_MODES.includes(record.permissionMode)) return null;
  const shell = asRecord(record.shellPreference);
  if (typeof shell.shell !== "string" || !SHELL_KINDS.includes(shell.shell as ShellKind)) return null;
  if (shell.customPath !== undefined && typeof shell.customPath !== "string") return null;
  if (shell.args !== undefined && !isStringArray(shell.args)) return null;
  return {
    id: expectedId,
    activeFolder: activeFolder,
    allowedDirectories: record.allowedDirectories,
    localSkillsDirs: skillsDirectories(record.localSkillsDirs, expectedId),
    localMcpsDirs: mcpsDirectories(record.localMcpsDirs, expectedId),
    blockedCommands: record.blockedCommands,
    blockedCommandsEnabled: record.blockedCommandsEnabled ?? true,
    directoryScopeEnabled: record.directoryScopeEnabled ?? true,
    symlinkGuardEnabled: record.symlinkGuardEnabled ?? true,
    secretFileFilterEnabled: record.secretFileFilterEnabled ?? true,
    childEnvSanitizationEnabled: record.childEnvSanitizationEnabled ?? true,
    shellPreference: {
      shell: shell.shell as ShellKind,
      ...(typeof shell.customPath === "string" ? { customPath: shell.customPath } : {}),
      ...(isStringArray(shell.args) ? { args: shell.args } : {}),
    },
    permissionMode: record.permissionMode as AgentConfig["permissionMode"],
  };
}

/**
 * Deterministic push: `config.apply` proves the agent took the config; an older agent refusing the
 * method falls back to `config.sync`.
 */
async function pushConfig(workstationId: string, config: AgentConfig): Promise<Response> {
  const localSkillsDirs = config.localSkillsDirs;
  const localMcpsDirs = config.localMcpsDirs;
  if (!hub.isOnline(workstationId)) return offlineResponse();
  try {
    const params: ConfigApplyParams = { config };
    const applied = asRecord(await hub.rpc(workstationId, "config.apply", params, CONFIG_APPLY_TIMEOUT_MS));
    const resolvedShell = parseResolvedShell(applied.resolvedShell);
    if (resolvedShell !== undefined) {
      hub.setResolvedShell(workstationId, resolvedShell);
    }
    const payload: ConfigSyncStatus & { workstationId: string } = {
      workstationId,
      delivered: true,
      acknowledged: true,
      localSkillsDirs: isStringArray(applied.localSkillsDirs) ? applied.localSkillsDirs : localSkillsDirs,
      localMcpsDirs: isStringArray(applied.localMcpsDirs) ? applied.localMcpsDirs : localMcpsDirs,
    };
    return envelope(internalOk(payload));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (/unsupported rpc method/i.test(message)) {
      const sent = hub.send(workstationId, { type: "config.sync", config });
      if (!sent) return offlineResponse();
      const payload: ConfigSyncStatus & { workstationId: string } = {
        workstationId,
        delivered: true,
        acknowledged: false,
        reason: "agent does not support config.apply; pushed config.sync",
        localSkillsDirs,
        localMcpsDirs,
      };
      return envelope(internalOk(payload));
    }
    const payload: ConfigSyncStatus & { workstationId: string } = {
      workstationId,
      delivered: false,
      acknowledged: false,
      reason: message.slice(0, 300),
      localSkillsDirs,
      localMcpsDirs,
    };
    return envelope(internalOk(payload));
  }
}

export async function handleInternalRequest(req: Request, url: URL, peer: string): Promise<Response> {
  try {
    return await routeInternal(req, url, peer);
  } catch (err) {
    console.error("[internal] request failed:", err instanceof Error ? err.message : err);
    return envelope(internalError("internal_error", "internal request failed"), 500);
  }
}

/**
 * AUD-V15-L07: validates the required HMAC headers and timestamp skew window BEFORE reading any
 * body bytes so unauthenticated or expired requests can never buffer memory on `/internal/*`.
 */
function preflightAuthProblem(headers: Headers): string | null {
  if (!INTERNAL_API_SECRET) return "internal secret not configured";
  const timestamp = headers.get(INTERNAL_TIMESTAMP_HEADER);
  const signature = headers.get(INTERNAL_SIGNATURE_HEADER);
  const nonce = headers.get(INTERNAL_NONCE_HEADER);
  if (!timestamp || !signature) return "missing internal auth headers";
  if (!nonce || !INTERNAL_NONCE_HEX.test(nonce)) return "missing or malformed nonce";
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return "invalid timestamp";
  if (Math.abs(Date.now() - ts) > INTERNAL_MAX_SKEW_MS) return "timestamp outside replay window";
  return null;
}

type BodyReadResult =
  | { ok: true; text: string }
  | { ok: false; reason: "too_large" | "read_error" };

/** Streaming body reader capped at `maxBytes`: cancels the stream immediately on overflow (AUD-V15-L07). */
async function readBoundedBody(req: Request, maxBytes: number): Promise<BodyReadResult> {
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const parsed = Number(declared);
    if (Number.isFinite(parsed) && parsed > maxBytes) return { ok: false, reason: "too_large" };
  }
  if (!req.body) return { ok: true, text: "" };
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    await reader.cancel().catch(() => undefined);
    return { ok: false, reason: "read_error" };
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) return { ok: true, text: "" };
  const combined = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
  return { ok: true, text: new TextDecoder("utf-8").decode(combined) };
}

function bodyLimitForInternalRoute(method: string, pathname: string): number {
  if (
    (method === "POST" || method === "PUT") &&
    (USER_GLOBAL_SKILLS_ROUTE.test(pathname) ||
      USER_GLOBAL_SKILL_ROUTE.test(pathname) ||
      USER_GLOBAL_MCPS_ROUTE.test(pathname) ||
      USER_GLOBAL_MCP_ROUTE.test(pathname))
  ) {
    return MAX_INTERNAL_UPLOAD_BODY_BYTES;
  }
  return MAX_INTERNAL_BODY_BYTES;
}

async function routeInternal(req: Request, url: URL, peer: string): Promise<Response> {
  // Loopback and no proxy hop, checked before headers, body and HMAC (AUD-M14).
  const peerProblem = internalPeerProblem(req, peer);
  if (peerProblem !== null) return envelope(internalError("forbidden_peer", peerProblem), 403);

  // Check HMAC header presence/shape/skew before reading any body bytes (AUD-V15-L07).
  const headerProblem = preflightAuthProblem(req.headers);
  if (headerProblem !== null) return envelope(internalError("unauthorized", headerProblem), 401);

  const isBodyless = req.method === "GET" || req.method === "HEAD";
  const maxBodyBytes = bodyLimitForInternalRoute(req.method, url.pathname);
  let rawBody = "";
  if (!isBodyless) {
    const read = await readBoundedBody(req, maxBodyBytes);
    if (!read.ok) {
      return read.reason === "too_large"
        ? envelope(internalError("payload_too_large", `request body exceeds ${maxBodyBytes} bytes`), 413)
        : envelope(internalError("invalid_body", "could not read request body"), 400);
    }
    rawBody = read.text;
  }

  const verification = verifyInternalRequest(INTERNAL_API_SECRET, {
    method: req.method,
    pathWithQuery: `${url.pathname}${url.search}`,
    headers: req.headers,
    rawBody,
  });
  if (!verification.ok) return envelope(internalError("unauthorized", verification.reason), 401);
  if (!replayGuard(verification.nonce)) return envelope(internalError("unauthorized", "replayed request"), 401);

  const path = url.pathname;

  if (req.method === "GET" && WORKSTATIONS_ROUTE.test(path)) {
    const rawOwner = url.searchParams.get("ownerUserId");
    if (rawOwner !== null && rawOwner !== "") {
      const ownerUserId = parseUserId(rawOwner);
      if (ownerUserId === null) {
        return envelope(internalError("invalid_user_id", "ownerUserId must be a valid UUID"), 400);
      }
      return envelope(internalOk(hub.listLive(ownerUserId)));
    }
    return envelope(internalOk(hub.listLive()));
  }

  if (AI_REVIEW_TEST_ROUTE.test(path)) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const body = rawBody.trim() === "" ? {} : parseJson(rawBody);
    if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
    const probeReq = body as AiReviewProbeRequest;
    let aiReviewSettings: SystemSettings["aiReview"] | EffectiveUserSettings["aiReview"];
    if (probeReq.userId !== undefined) {
      const userId = typeof probeReq.userId === "string" ? parseUserId(probeReq.userId) : null;
      if (userId === null) {
        return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
      }
      const effective = await getEffectiveSettingsForUser(userId, true);
      aiReviewSettings = effective.aiReview;
    } else {
      const settings = await getSettings(true);
      aiReviewSettings = settings.aiReview;
    }
    return envelope(internalOk(await probeAiReview(aiReviewSettings)));
  }

  // AUD-V20-L15 / PROD-V20-05: non-secret relay env & server fallback status for Settings UI.
  if (AI_REVIEW_STATUS_ROUTE.test(path)) {
    if (req.method !== "GET") return envelope(internalError("method_not_allowed", "use GET"), 405);
    return envelope(internalOk(await getAiReviewStatus()));
  }

  // Host-configured ceilings for per-user global skills and global MCPs quotas.
  if (STORAGE_LIMITS_ROUTE.test(path)) {
    if (req.method !== "GET") return envelope(internalError("method_not_allowed", "use GET"), 405);
    return envelope(internalOk(getStorageLimitsHostCaps()));
  }

  const closeSessionsMatch = CLOSE_CLIENT_SESSIONS_ROUTE.exec(path);
  if (closeSessionsMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const clientId = decodeSegment(closeSessionsMatch[1]);
    if (clientId === null) {
      return envelope(internalError("invalid_client_id", "clientId is not valid percent-encoding"), 400);
    }
    return envelope(internalOk({ clientId, closedSessions: closeSessionsForClient(clientId) }));
  }

  const approvalMatch = APPROVAL_DECISION_ROUTE.exec(path);
  if (approvalMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const approvalId = decodeSegment(approvalMatch[1]);
    if (approvalId === null) {
      return envelope(internalError("invalid_approval_id", "approvalId is not valid percent-encoding"), 400);
    }
    const body = rawBody.trim() === "" ? null : parseJson(rawBody);
    if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
    const decision = body.decision;
    if (decision !== "approved" && decision !== "rejected") {
      return envelope(internalError("invalid_decision", "decision must be approved or rejected"), 400);
    }
    const decidedBy = typeof body.decidedBy === "string" ? body.decidedBy.trim() : "";
    if (!decidedBy) return envelope(internalError("invalid_decided_by", "decidedBy is required"), 400);
    const reason = typeof body.reason === "string" ? body.reason.slice(0, 1_000) : null;
    // AUD-V20-I02: ownerUserId is mandatory on internal approval decisions so tenant ownership is
    // always enforced atomically on the relay side as well as in admin-server.
    if (typeof body.ownerUserId !== "string" || body.ownerUserId.trim() === "") {
      return envelope(internalError("invalid_user_id", "ownerUserId is required and must be a valid UUID"), 400);
    }
    const ownerUserId = parseUserId(body.ownerUserId);
    if (ownerUserId === null) {
      return envelope(internalError("invalid_user_id", "ownerUserId must be a valid UUID"), 400);
    }

    const result = await decideApproval({
      id: approvalId,
      decision,
      reason,
      decidedBy,
      via: "admin_web",
      ownerUserId,
    });
    if (result.ok) return envelope(internalOk({ id: approvalId, status: result.status }));
    if (result.code === "not_found") return envelope(internalError("not_found", "approval request not found"), 404);
    return envelope(
      internalError("conflict", `approval request already ${result.status ?? "decided"}`),
      409,
    );
  }

  // Per-user global skills routes (collection route before :name route).
  const userGlobalSkillsMatch = USER_GLOBAL_SKILLS_ROUTE.exec(path);
  if (userGlobalSkillsMatch) {
    const decodedUser = decodeSegment(userGlobalSkillsMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    if (req.method === "GET") {
      return skillAnswer(async () => {
        const [skills, usage, storageLimits] = await Promise.all([
          listGlobalSkills(userId),
          storeUsage(userId),
          resolveUserStorageLimits(userId),
        ]);
        const listing: GlobalSkillsListResponse = {
          skills,
          usage: {
            ...usage,
            maxFolders: storageLimits.globalSkills.maxFolders,
            maxBytes: storageLimits.globalSkills.maxBytes,
          },
        };
        return listing;
      });
    }
    if (req.method === "POST") {
      const body = rawBody.trim() === "" ? null : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      const name = typeof body.name === "string" ? body.name : null;
      const content = typeof body.content === "string" ? body.content : null;
      if (name === null || content === null) {
        return envelope(internalError("invalid_body", "name and content are required strings"), 400);
      }
      if (body.files !== undefined && !isStringMap(body.files)) {
        return envelope(internalError("invalid_body", "files must be an object of string file contents"), 400);
      }
      const files = body.files;
      return skillAnswer(async () => {
        const storageLimits = await resolveUserStorageLimits(userId);
        return addGlobalSkill(
          userId,
          { name, content, ...(isStringMap(files) ? { files } : {}) },
          undefined,
          storageLimits.globalSkills,
        );
      });
    }
    return envelope(internalError("method_not_allowed", "use GET or POST"), 405);
  }

  const userGlobalSkillMatch = USER_GLOBAL_SKILL_ROUTE.exec(path);
  if (userGlobalSkillMatch) {
    const decodedUser = decodeSegment(userGlobalSkillMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    const name = decodeSegment(userGlobalSkillMatch[2]);
    if (name === null) return envelope(internalError("invalid_name", "name is not valid percent-encoding"), 400);

    if (req.method === "GET") {
      const filePath = url.searchParams.get("filePath") ?? url.searchParams.get("path");
      return skillAnswer(() => readGlobalSkill(userId, name, filePath ?? undefined));
    }
    if (req.method === "PUT") {
      const body = rawBody.trim() === "" ? null : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      if (body.content !== undefined && typeof body.content !== "string") {
        return envelope(internalError("invalid_body", "content must be a string"), 400);
      }
      if (body.files !== undefined && !isStringMap(body.files)) {
        return envelope(internalError("invalid_body", "files must be an object of string file contents"), 400);
      }
      if (body.deleteFiles !== undefined && !isStringArray(body.deleteFiles)) {
        return envelope(internalError("invalid_body", "deleteFiles must be an array of strings"), 400);
      }
      const { content, files, deleteFiles } = body;
      return skillAnswer(async () => {
        const storageLimits = await resolveUserStorageLimits(userId);
        return updateGlobalSkill(
          userId,
          {
            name,
            ...(typeof content === "string" ? { content } : {}),
            ...(isStringMap(files) ? { files } : {}),
            ...(isStringArray(deleteFiles) ? { deleteFiles } : {}),
          },
          undefined,
          storageLimits.globalSkills,
        );
      });
    }
    if (req.method === "DELETE") return skillAnswer(() => removeGlobalSkill(userId, name));
    return envelope(internalError("method_not_allowed", "use GET, PUT or DELETE"), 405);
  }

  // Per-user global MCP bundle routes (collection route before :name route).
  const userGlobalMcpsMatch = USER_GLOBAL_MCPS_ROUTE.exec(path);
  if (userGlobalMcpsMatch) {
    const decodedUser = decodeSegment(userGlobalMcpsMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    if (req.method === "GET") {
      return mcpAnswer(async () => {
        const [mcps, usage, storageLimits] = await Promise.all([
          listGlobalMcps(userId),
          globalMcpsUsage(userId),
          resolveUserStorageLimits(userId),
        ]);
        const listing: GlobalMcpsListResponse = {
          mcps,
          usage: {
            ...usage,
            maxFolders: storageLimits.globalMcps.maxFolders,
            maxBytes: storageLimits.globalMcps.maxBytes,
          },
        };
        return listing;
      });
    }
    if (req.method === "POST") {
      const body = rawBody.trim() === "" ? null : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      const name = typeof body.name === "string" ? body.name : null;
      const manifest = isManifestInput(body.manifest) ? body.manifest : null;
      if (name === null || manifest === null) {
        return envelope(internalError("invalid_body", "name (string) and manifest (JSON string or object) are required"), 400);
      }
      if (body.files !== undefined && !isStringMap(body.files)) {
        return envelope(internalError("invalid_body", "files must be an object of string file contents"), 400);
      }
      const files = body.files;
      return mcpAnswer(async () => {
        const storageLimits = await resolveUserStorageLimits(userId);
        return addGlobalMcp(
          userId,
          { name, manifest, ...(isStringMap(files) ? { files } : {}) },
          undefined,
          storageLimits.globalMcps,
        );
      });
    }
    return envelope(internalError("method_not_allowed", "use GET or POST"), 405);
  }

  const userGlobalMcpMatch = USER_GLOBAL_MCP_ROUTE.exec(path);
  if (userGlobalMcpMatch) {
    const decodedUser = decodeSegment(userGlobalMcpMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    const name = decodeSegment(userGlobalMcpMatch[2]);
    if (name === null) return envelope(internalError("invalid_name", "name is not valid percent-encoding"), 400);

    if (req.method === "GET") {
      const filePath = url.searchParams.get("filePath") ?? url.searchParams.get("path");
      return mcpAnswer(() => readGlobalMcp(userId, name, filePath ?? undefined));
    }
    if (req.method === "PUT") {
      const body = rawBody.trim() === "" ? null : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      if (body.manifest !== undefined && !isManifestInput(body.manifest)) {
        return envelope(internalError("invalid_body", "manifest must be a JSON string or manifest object"), 400);
      }
      if (body.files !== undefined && !isStringMap(body.files)) {
        return envelope(internalError("invalid_body", "files must be an object of string file contents"), 400);
      }
      if (body.deleteFiles !== undefined && !isStringArray(body.deleteFiles)) {
        return envelope(internalError("invalid_body", "deleteFiles must be an array of strings"), 400);
      }
      const { manifest, files, deleteFiles } = body;
      return mcpAnswer(async () => {
        const storageLimits = await resolveUserStorageLimits(userId);
        return updateGlobalMcp(
          userId,
          name,
          {
            ...(isManifestInput(manifest) ? { manifest } : {}),
            ...(isStringMap(files) ? { files } : {}),
            ...(isStringArray(deleteFiles) ? { deleteFiles } : {}),
          },
          undefined,
          storageLimits.globalMcps,
        );
      });
    }
    if (req.method === "DELETE") return mcpAnswer(() => removeGlobalMcp(userId, name));
    return envelope(internalError("method_not_allowed", "use GET, PUT or DELETE"), 405);
  }

  // Tenant revocation (user deactivation / deletion): closes live MCP sessions + agent sockets + optional storage purge.
  const userRevokeMatch = USER_REVOKE_ROUTE.exec(path);
  if (userRevokeMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const decodedUser = decodeSegment(userRevokeMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    const body = rawBody.trim() === "" ? {} : parseJson(rawBody);
    if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
    if (body.purgeStorage !== undefined && typeof body.purgeStorage !== "boolean") {
      return envelope(internalError("invalid_body", "purgeStorage must be a boolean"), 400);
    }
    const closedSessions = closeSessionsForUser(userId);
    const disconnectedWorkstations = hub.disconnectWorkstationsForUser(
      userId,
      ADMIN_DISCONNECT_CLOSE_CODE,
      "user revoked",
    );
    // AUD-V20-L04: expire all pending approvals for the revoked user so live pollers exit immediately.
    const expiredApprovals = await expirePendingApprovalsForUser(userId).catch((err) => {
      console.error("[internal] expirePendingApprovalsForUser failed:", err instanceof Error ? err.message : err);
      return 0;
    });
    invalidateUserSettingsCache(userId);
    let purgedStorage = false;
    if (body.purgeStorage === true) {
      // AUD-V20-L04: settle both purges independently so a failure in one never skips the other.
      const [skillsPurge, mcpsPurge] = await Promise.allSettled([
        purgeUserGlobalSkills(userId),
        purgeUserGlobalMcps(userId),
      ]);
      if (skillsPurge.status === "rejected") {
        console.error(
          "[internal] purgeUserGlobalSkills failed:",
          skillsPurge.reason instanceof Error ? skillsPurge.reason.message : skillsPurge.reason,
        );
      }
      if (mcpsPurge.status === "rejected") {
        console.error(
          "[internal] purgeUserGlobalMcps failed:",
          mcpsPurge.reason instanceof Error ? mcpsPurge.reason.message : mcpsPurge.reason,
        );
      }
      purgedStorage = skillsPurge.status === "fulfilled" && mcpsPurge.status === "fulfilled";
    }
    const result: UserRevokeResult = { closedSessions, disconnectedWorkstations, expiredApprovals, purgedStorage };
    return envelope(internalOk(result));
  }

  const userSettingsInvalidateMatch = USER_SETTINGS_INVALIDATE_ROUTE.exec(path);
  if (userSettingsInvalidateMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const decodedUser = decodeSegment(userSettingsInvalidateMatch[1]);
    const userId = decodedUser === null ? null : parseUserId(decodedUser);
    if (userId === null) {
      return envelope(internalError("invalid_user_id", "userId must be a valid UUID"), 400);
    }
    invalidateUserSettingsCache(userId);
    return envelope(internalOk({ userId, invalidated: true }));
  }

  if (SETTINGS_INVALIDATE_ROUTE.test(path)) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    invalidateSettings();
    return envelope(internalOk({ invalidated: true }));
  }

  const processesMatch = WORKSTATION_PROCESSES_ROUTE.exec(path);
  if (processesMatch) {
    if (req.method !== "GET") return envelope(internalError("method_not_allowed", "use GET"), 405);
    const workstationId = decodeSegment(processesMatch[1]);
    if (workstationId === null) {
      return envelope(internalError("invalid_workstation_id", "id is not valid percent-encoding"), 400);
    }
    return forwardedRpc(
      workstationId,
      "proc.list",
      { includeAll: true } satisfies ProcListParams,
      PROC_RPC_TIMEOUT_MS,
    );
  }

  const processStatusMatch = WORKSTATION_PROCESS_ROUTE.exec(path);
  if (processStatusMatch) {
    if (req.method !== "GET") return envelope(internalError("method_not_allowed", "use GET"), 405);
    const workstationId = decodeSegment(processStatusMatch[1]);
    const procId = decodeSegment(processStatusMatch[2]);
    if (workstationId === null || procId === null) {
      return envelope(internalError("invalid_proc_id", "path is not valid percent-encoding"), 400);
    }
    const rawTail = requestParameter(url, null, "tailLines");
    const tailLines = integerAtLeast(rawTail, 1);
    if (rawTail !== undefined && tailLines === undefined) {
      return envelope(internalError("invalid_tail_lines", "tailLines must be a positive integer"), 400);
    }
    return forwardedRpc(
      workstationId,
      "proc.status",
      { procId, admin: true, ...(tailLines === undefined ? {} : { tailLines }) } satisfies ProcStatusParams,
      PROC_RPC_TIMEOUT_MS,
    );
  }

  const processStopMatch = WORKSTATION_PROCESS_STOP_ROUTE.exec(path);
  if (processStopMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const workstationId = decodeSegment(processStopMatch[1]);
    const procId = decodeSegment(processStopMatch[2]);
    if (workstationId === null || procId === null) {
      return envelope(internalError("invalid_proc_id", "path is not valid percent-encoding"), 400);
    }
    const body = rawBody.trim() === "" ? {} : parseJson(rawBody);
    if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
    const rawGrace = requestParameter(url, body, "graceMs");
    const graceMs = integerAtLeast(rawGrace, 0);
    if (rawGrace !== undefined && graceMs === undefined) {
      return envelope(internalError("invalid_grace_ms", "graceMs must be a non-negative integer"), 400);
    }
    return forwardedRpc(
      workstationId,
      "proc.stop",
      { procId, admin: true, ...(graceMs === undefined ? {} : { graceMs }) } satisfies ProcStopParams,
      PROC_STOP_TIMEOUT_MS,
    );
  }

  const processKillMatch = WORKSTATION_PROCESS_KILL_ROUTE.exec(path);
  if (processKillMatch) {
    if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
    const workstationId = decodeSegment(processKillMatch[1]);
    const procId = decodeSegment(processKillMatch[2]);
    if (workstationId === null || procId === null) {
      return envelope(internalError("invalid_proc_id", "path is not valid percent-encoding"), 400);
    }
    const body = rawBody.trim() === "" ? {} : parseJson(rawBody);
    if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
    const rawSignal = requestParameter(url, body, "signal");
    const signal =
      typeof rawSignal === "string" && SIGNAL_PATTERN.test(rawSignal) ? (rawSignal as NodeJS.Signals) : undefined;
    if (rawSignal !== undefined && signal === undefined) {
      return envelope(internalError("invalid_signal", "signal must look like SIGKILL"), 400);
    }
    return forwardedRpc(
      workstationId,
      "proc.kill",
      { procId, admin: true, ...(signal === undefined ? {} : { signal }) } satisfies ProcKillParams,
      PROC_RPC_TIMEOUT_MS,
    );
  }

  const workstationMatch = WORKSTATION_ROUTE.exec(path);
  if (workstationMatch) {
    const workstationId = decodeSegment(workstationMatch[1]);
    if (workstationId === null) {
      return envelope(internalError("invalid_workstation_id", "id is not valid percent-encoding"), 400);
    }
    const action = workstationMatch[2];

    if (action === "config") {
      if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
      const body = rawBody.trim() === "" ? null : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      const config = parseAgentConfig(body.config, workstationId);
      if (!config) return envelope(internalError("invalid_config", "config does not match the workstation"), 400);
      return pushConfig(workstationId, config);
    }

    if (action === "browse") {
      if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
      if (!hub.isOnline(workstationId)) return offlineResponse();
      const body = rawBody.trim() === "" ? {} : parseJson(rawBody);
      if (!body) return envelope(internalError("invalid_body", "body must be a JSON object"), 400);
      const target = typeof body.path === "string" && body.path !== "" ? body.path : undefined;
      try {
        const listing = await hub.rpc(workstationId, "fs.browse", { path: target }, BROWSE_TIMEOUT_MS);
        return envelope(internalOk(listing));
      } catch (err) {
        return envelope(
          internalError("browse_failed", err instanceof Error ? err.message : "browse failed"),
          502,
        );
      }
    }

    if (action === "disconnect") {
      if (req.method !== "POST") return envelope(internalError("method_not_allowed", "use POST"), 405);
      const disconnected = hub.disconnect(workstationId);
      if (!disconnected) return offlineResponse();
      return envelope(internalOk({ workstationId, disconnected: true }));
    }

    return envelope(internalError("not_found", "unknown workstation action"), 404);
  }

  return envelope(internalError("not_found", "unknown internal endpoint"), 404);
}

function parseJson(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}
