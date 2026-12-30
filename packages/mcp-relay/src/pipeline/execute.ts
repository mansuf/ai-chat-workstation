/**
 * execute_code permission pipeline: resolve workstation -> scope check -> permission gate
 * (human / AI / full access) -> agent RPC -> command_history row.
 * Every branch that cannot prove permission ends in a blocked result, never in execution.
 */
import type {
  AiReviewResult,
  CodeExecuteParams,
  DecisionVia,
  EffectiveUserSettings,
  ExecuteCodeResult,
  ExitStatus,
  ReviewStatus,
  ToolCallRecord,
  Workstation,
} from "@ai-chat-workstation/shared";
import {
  DEFAULT_SANDBOX_TIMEOUT_MS,
  MAX_SANDBOX_TIMEOUT_MS,
  MIN_SANDBOX_TIMEOUT_MS,
  assertAllowedDirectory,
  isPathInside,
} from "@ai-chat-workstation/shared";
import { hub } from "../agent/hub.ts";
import { insertHistory, type HistoryInsert } from "../db/history.repo.ts";
import { getTokenByHash, type TokenRow } from "../db/oauth.repo.ts";
import { getEffectiveSettingsForUser } from "../db/settings.repo.ts";
import {
  getDefaultWorkstationForOwner,
  getWorkstationByIdForOwner,
  toAgentConfig,
} from "../db/workstations.repo.ts";
import { newUuid, sha256Hex } from "../oauth/hashing.ts";
import { requestApproval, type ApprovalOutcome, type ApprovalRequestInput } from "./approvals.ts";
import { reviewCode, type ReviewInput } from "./ai-review.ts";

/** Hard UTF-8 byte cap for execute_code.code: code exceeding review/history size must never execute (AUD-V15-H01). */
export const MAX_EXECUTE_CODE_BYTES = 64 * 1024;

const DEFAULT_TIMEOUT_MS = DEFAULT_SANDBOX_TIMEOUT_MS;
const MAX_TIMEOUT_MS = MAX_SANDBOX_TIMEOUT_MS;
const MEMORY_LIMIT_BYTES = 64 * 1024 * 1024;
const RPC_GRACE_MS = 5_000;

export interface ExecuteContext {
  ownerUserId: string;
  oauthClientId: string;
  mcpSessionId: string | null;
  /** Raw bearer token from AccessContext, re-verified post-gate against DB (AUD-V15-M06). */
  token?: string;
  /** MCP request abort signal: stops approval waits and prevents post-gate execution (AUD-V15-M06). */
  signal?: AbortSignal;
}

export interface ExecuteDeps {
  getEffectiveSettingsForUser: (ownerUserId: string, force?: boolean) => Promise<EffectiveUserSettings>;
  getWorkstationForOwner: (id: string, ownerUserId: string) => Promise<Workstation | null>;
  getDefaultWorkstationForOwner: (ownerUserId: string) => Promise<Workstation | null>;
  isOnline: (workstationId: string) => boolean;
  getAgentSandboxTimeoutMs?: (workstationId: string) => number | undefined;
  reviewCode: (input: ReviewInput) => Promise<AiReviewResult>;
  requestApproval: (input: ApprovalRequestInput) => Promise<ApprovalOutcome>;
  rpc: (workstationId: string, method: "code.execute", params: CodeExecuteParams, timeoutMs: number) => Promise<unknown>;
  insertHistory: (entry: HistoryInsert) => Promise<void>;
  getTokenByHash: (tokenHash: string) => Promise<TokenRow | null>;
}

const DEFAULT_EXECUTE_DEPS: ExecuteDeps = {
  getEffectiveSettingsForUser: (ownerUserId, force) => getEffectiveSettingsForUser(ownerUserId, force),
  getWorkstationForOwner: (id, ownerUserId) => getWorkstationByIdForOwner(id, ownerUserId),
  getDefaultWorkstationForOwner: (ownerUserId) => getDefaultWorkstationForOwner(ownerUserId),
  isOnline: (workstationId) => hub.isOnline(workstationId),
  getAgentSandboxTimeoutMs: (workstationId) => hub.getSandboxTimeoutMs(workstationId),
  reviewCode: (input) => reviewCode(input),
  requestApproval: (input) => requestApproval(input),
  rpc: (workstationId, method, params, timeoutMs) => hub.rpc(workstationId, method, params, timeoutMs),
  insertHistory: (entry) => insertHistory(entry),
  getTokenByHash: (tokenHash) => getTokenByHash(tokenHash),
};

export interface ExecuteCodeArgs {
  code: string;
  description: string;
  workstationId?: string;
  timeoutMs?: number;
}

interface Attempt {
  exitStatus: ExitStatus;
  reviewStatus: ReviewStatus;
  stdoutText: string;
  returnValueJson: string | null;
  stderrText: string;
  durationMs: number;
  toolCalls: ToolCallRecord[];
  aiReview: AiReviewResult | null;
  humanDecisionBy: string | null;
  humanDecisionVia: DecisionVia | null;
  blockedReason?: string;
}

export function clampTimeoutMs(value: number | undefined, fallback: number = DEFAULT_TIMEOUT_MS): number {
  const safeFallback =
    typeof fallback === "number" && Number.isFinite(fallback) && fallback > 0
      ? Math.min(Math.max(Math.floor(fallback), MIN_SANDBOX_TIMEOUT_MS), MAX_TIMEOUT_MS)
      : DEFAULT_TIMEOUT_MS;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return safeFallback;
  return Math.min(Math.max(Math.floor(value), MIN_SANDBOX_TIMEOUT_MS), MAX_TIMEOUT_MS);
}

export function truncateText(text: unknown, maxBytes: number): string {
  if (typeof text !== "string" || text === "") return "";
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes <= maxBytes) return text;
  const head = Buffer.from(text, "utf8").subarray(0, maxBytes).toString("utf8");
  return `${head}\n…[truncated ${bytes - maxBytes} bytes]`;
}

/** Pure path comparison: the relay must not touch the agent's filesystem to decide. */
export function scopeProblem(workstation: Workstation): string | null {
  if (workstation.directoryScopeEnabled === false) {
    for (const dir of workstation.allowedDirectories) {
      try {
        assertAllowedDirectory(dir);
      } catch {
        return `allowed directory is not an absolute path: ${dir}`;
      }
    }
    return null;
  }
  if (!workstation.activeFolder) return "workstation has no active folder configured";
  if (workstation.allowedDirectories.length === 0) return "workstation has no allowed directories configured";
  for (const dir of workstation.allowedDirectories) {
    try {
      assertAllowedDirectory(dir);
    } catch {
      return `allowed directory is not an absolute path: ${dir}`;
    }
  }
  const activeFolder = workstation.activeFolder;
  if (!workstation.allowedDirectories.some((dir) => isPathInside(activeFolder, dir))) {
    return "active folder is outside every allowed directory";
  }
  return null;
}

/**
 * AUD-C03: the producer already JSON-encodes and bounds the sandbox top-level `return`, so text
 * truncation here would append a marker and hand the model unparseable JSON. Blank means nothing.
 */
export function normalizeReturnValueJson(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

/**
 * command_history.workstation_id is CHAR(36). A longer caller-supplied value makes MySQL reject
 * the whole row in strict mode (AUD-M12), and truncating it would attribute the entry to another id.
 */
export function historyWorkstationId(resolvedId: string | null | undefined, requestedId: string | undefined): string {
  const value = resolvedId ?? requestedId;
  return typeof value === "string" && value.length <= 36 ? value : "unknown";
}

/** `full_access` runs code with no review, so an explicit operator acknowledgement must exist. */
export function fullAccessProblem(workstation: Workstation): string | null {
  if (workstation.permissionMode !== "full_access") return null;
  if (workstation.fullAccessAcknowledgedAt !== null) return null;
  return "full access is enabled but no operator acknowledgement is recorded; acknowledge full access in the console or switch the workstation to request_review";
}

function sortedJson(values: string[]): string {
  return JSON.stringify([...values].sort());
}

/**
 * AUD-H12: the approval wait (up to 600 s) and the AI review (60 s) are long enough for an operator
 * to change the very configuration the gate decided on. Executing afterwards would run code that
 * was reviewed under a weaker mode, or against a folder that no longer exists.
 */
export function staleSnapshotProblem(before: Workstation, after: Workstation): string | null {
  if (before.permissionMode !== after.permissionMode) {
    return `permission mode changed from ${before.permissionMode} to ${after.permissionMode} while the call was waiting; nothing was executed - retry the call`;
  }
  if (before.permissionMode === "full_access" && before.fullAccessAcknowledgedAt !== after.fullAccessAcknowledgedAt) {
    return "full access acknowledgement changed while the call was waiting; nothing was executed - retry the call";
  }
  if (before.activeFolder !== after.activeFolder || sortedJson(before.allowedDirectories) !== sortedJson(after.allowedDirectories)) {
    return "workstation scope changed while the call was waiting; nothing was executed - retry the call";
  }
  // The blocked-command toggle and pattern set are part of the decision: disabling or deleting
  // patterns during the wait would silently widen what may run once the approval lands.
  if (
    before.blockedCommandsEnabled !== after.blockedCommandsEnabled ||
    sortedJson(before.blockedCommands) !== sortedJson(after.blockedCommands)
  ) {
    return "workstation blocked-command policy changed while the call was waiting; nothing was executed - retry the call";
  }
  if (
    (before.directoryScopeEnabled !== false) !== (after.directoryScopeEnabled !== false) ||
    (before.symlinkGuardEnabled !== false) !== (after.symlinkGuardEnabled !== false) ||
    (before.secretFileFilterEnabled !== false) !== (after.secretFileFilterEnabled !== false) ||
    (before.childEnvSanitizationEnabled !== false) !== (after.childEnvSanitizationEnabled !== false)
  ) {
    return "workstation security built-ins changed while the call was waiting; nothing was executed - retry the call";
  }
  // AUD-V20-M01: localMcpsDirs changes during approval wait could redirect local MCP resolution.
  if (sortedJson(before.localMcpsDirs ?? []) !== sortedJson(after.localMcpsDirs ?? [])) {
    return "workstation local MCP directories changed while the call was waiting; nothing was executed - retry the call";
  }
  return null;
}

/**
 * AUD-V15-M06: pure post-gate check on the bearer token row. A token revoked, expired, or belonging
 * to a client deactivated while AI review or human approval was pending must never execute.
 */
export function tokenRevocationProblem(row: TokenRow | null, now = Date.now()): string | null {
  if (!row || row.tokenType !== "access") {
    return "access token is no longer valid; nothing was executed";
  }
  if (row.revokedAt !== null) {
    return "access token was revoked while the call was waiting; nothing was executed";
  }
  if (!row.clientActive) {
    return "OAuth client was deactivated while the call was waiting; nothing was executed";
  }
  if (!row.userActive) {
    return "owning user account was deactivated while the call was waiting; nothing was executed";
  }
  if (!row.expiresAt) {
    return "access token has no valid expiry; nothing was executed";
  }
  const expiresAt = Date.parse(row.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= now) {
    return "access token expired while the call was waiting; nothing was executed";
  }
  return null;
}

/**
 * Re-verifies the bearer token after the review/approval wait. Fails closed on DB lookup errors so
 * a transient DB outage cannot turn a revoked token into an execution (AUD-V15-M06).
 */
export async function verifyAccessTokenAfterGate(
  token: string | undefined,
  lookupToken: (tokenHash: string) => Promise<TokenRow | null> = getTokenByHash,
  now = Date.now(),
): Promise<string | null> {
  if (!token) return null;
  try {
    const row = await lookupToken(sha256Hex(token));
    return tokenRevocationProblem(row, now);
  } catch (err) {
    const message = err instanceof Error ? err.message : "token lookup failed";
    return `access token could not be re-verified after the permission gate: ${message}`;
  }
}

/** The exact `code.execute` envelope. ownerId scopes the agent background processes (AUD-C07). */
export function buildCodeExecuteParams(
  args: ExecuteCodeArgs,
  ctx: ExecuteContext,
  executionId: string,
  workstation: Workstation,
  timeoutMs: number,
): CodeExecuteParams {
  return {
    executionId,
    ownerId: ctx.oauthClientId,
    code: args.code,
    description: args.description,
    timeoutMs,
    memoryLimitBytes: MEMORY_LIMIT_BYTES,
    config: toAgentConfig(workstation),
  };
}

function emptyAttempt(startedAt: number): Attempt {
  return {
    exitStatus: "blocked",
    reviewStatus: "blocked",
    stdoutText: "",
    returnValueJson: null,
    stderrText: "",
    durationMs: Date.now() - startedAt,
    toolCalls: [],
    aiReview: null,
    humanDecisionBy: null,
    humanDecisionVia: null,
  };
}

function blockedAttempt(reason: string, startedAt: number, exitStatus: ExitStatus = "blocked", base?: Partial<Attempt>): Attempt {
  return {
    ...emptyAttempt(startedAt),
    ...base,
    exitStatus,
    reviewStatus: base?.reviewStatus ?? "blocked",
    stderrText: base?.stderrText ?? reason,
    blockedReason: reason,
    durationMs: Date.now() - startedAt,
  };
}

function parseToolCalls(raw: unknown): ToolCallRecord[] {
  if (!Array.isArray(raw)) return [];
  const calls: ToolCallRecord[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null) continue;
    const record = item as Record<string, unknown>;
    if (typeof record.name !== "string") continue;
    calls.push({
      name: record.name,
      argsJson: typeof record.argsJson === "string" ? record.argsJson : "{}",
      ok: record.ok === true,
      error: typeof record.error === "string" ? record.error : null,
      durationMs: typeof record.durationMs === "number" ? record.durationMs : 0,
      resultPreview: typeof record.resultPreview === "string" ? record.resultPreview : null,
    });
  }
  return calls;
}

function parseAgentExecution(raw: unknown, fallbackDurationMs: number): {
  exitStatus: ExitStatus;
  stdoutText: string;
  returnValueJson: string | null;
  stderrText: string;
  durationMs: number;
  toolCalls: ToolCallRecord[];
} {
  const record = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
  const exitStatus: ExitStatus =
    record.exitStatus === "ok" || record.exitStatus === "timeout" || record.exitStatus === "blocked"
      ? record.exitStatus
      : "error";
  return {
    exitStatus,
    stdoutText: typeof record.stdoutText === "string" ? record.stdoutText : "",
    returnValueJson: typeof record.returnValueJson === "string" ? record.returnValueJson : null,
    stderrText: typeof record.stderrText === "string" ? record.stderrText : "",
    durationMs: typeof record.durationMs === "number" ? record.durationMs : fallbackDurationMs,
    toolCalls: parseToolCalls(record.toolCalls),
  };
}

async function runPermissionGate(
  workstation: Workstation,
  args: ExecuteCodeArgs,
  ctx: ExecuteContext,
  executionId: string,
  settings: EffectiveUserSettings,
  startedAt: number,
  deps: ExecuteDeps,
): Promise<Attempt> {
  let reviewStatus: ReviewStatus;
  let aiReview: AiReviewResult | null = null;
  let humanDecisionBy: string | null = null;
  let humanDecisionVia: DecisionVia | null = null;

  const approvalInput: ApprovalRequestInput = {
    executionId,
    workstationId: workstation.id,
    ownerUserId: ctx.ownerUserId,
    workstationName: workstation.name,
    oauthClientId: ctx.oauthClientId,
    toolName: "execute_code",
    // args.code is already capped at MAX_EXECUTE_CODE_BYTES at executeCode() ingress (AUD-V15-H01).
    codeSnippet: args.code,
    description: truncateText(args.description, 2_000),
    activeFolder: workstation.activeFolder ?? "",
    timeoutMs: settings.approvalTimeoutMs,
    ...(ctx.signal ? { signal: ctx.signal } : {}),
  };

  if (workstation.permissionMode === "request_review" || workstation.permissionMode === "auto") {
    if (workstation.permissionMode === "auto") {
      aiReview = await deps.reviewCode({
        code: args.code,
        description: args.description,
        workstation,
        settings: settings.aiReview,
        ...(ctx.signal ? { signal: ctx.signal } : {}),
      });
      if (aiReview.decision === "reject") {
        return blockedAttempt(aiReview.reason, startedAt, "blocked", {
          reviewStatus: "auto_rejected",
          aiReview,
        });
      }
      if (aiReview.decision === "approve") {
        reviewStatus = "auto_approved";
      } else {
        // "escalate" degrades to a human decision rather than running unreviewed.
        const outcome = await deps.requestApproval(approvalInput);
        if (outcome.status !== "approved") {
          return blockedAttempt(
            outcome.status === "expired"
              ? (outcome.reason ?? "approval request expired")
              : (outcome.reason ?? "approval rejected"),
            startedAt,
            "blocked",
            {
              reviewStatus: outcome.status === "expired" ? "expired" : "rejected",
              aiReview,
              humanDecisionBy: outcome.decidedBy,
              humanDecisionVia: outcome.decidedVia,
            },
          );
        }
        reviewStatus = "approved";
        humanDecisionBy = outcome.decidedBy;
        humanDecisionVia = outcome.decidedVia;
      }
    } else {
      const outcome = await deps.requestApproval(approvalInput);
      if (outcome.status !== "approved") {
        return blockedAttempt(
          outcome.status === "expired"
            ? (outcome.reason ?? "approval request expired")
            : (outcome.reason ?? "approval rejected"),
          startedAt,
          "blocked",
          {
            reviewStatus: outcome.status === "expired" ? "expired" : "rejected",
            humanDecisionBy: outcome.decidedBy,
            humanDecisionVia: outcome.decidedVia,
          },
        );
      }
      reviewStatus = "approved";
      humanDecisionBy = outcome.decidedBy;
      humanDecisionVia = outcome.decidedVia;
    }
  } else if (workstation.permissionMode === "full_access") {
    const fullAccess = fullAccessProblem(workstation);
    if (fullAccess) return blockedAttempt(fullAccess, startedAt);
    reviewStatus = "full_access";
  } else {
    // AUD-V20-L12: fail closed on any unexpected permissionMode value rather than falling through.
    return blockedAttempt("unknown permission mode; nothing was executed", startedAt);
  }

  // AUD-V15-M06: refuse execution if the client disconnected or its OAuth grant was revoked/expired
  // during the AI review or human approval wait.
  if (ctx.signal?.aborted) {
    return blockedAttempt("request was aborted while waiting; nothing was executed", startedAt, "blocked", {
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
    });
  }
  const tokenProblem = await verifyAccessTokenAfterGate(ctx.token, deps.getTokenByHash);
  if (tokenProblem) {
    return blockedAttempt(tokenProblem, startedAt, "blocked", {
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
    });
  }

  // AUD-H12 + AUD-V20-L14: the gate above can wait minutes, so the snapshot it decided on may already
  // be stale. Re-read the row, hand the fresh config to the agent, and refuse when the basis of the
  // decision changed while preserving AI/human attribution in command_history.
  let fresh: Workstation | null;
  try {
    fresh = await deps.getWorkstationForOwner(workstation.id, ctx.ownerUserId);
  } catch (err) {
    const message = err instanceof Error ? err.message : "workstation lookup failed";
    return blockedAttempt(`workstation could not be re-read after the permission gate: ${message}`, startedAt, "error", {
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
    });
  }
  if (!fresh) {
    return blockedAttempt("workstation was removed while the call was waiting; nothing was executed", startedAt, "blocked", {
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
    });
  }
  const stale = staleSnapshotProblem(workstation, fresh);
  if (stale) {
    return blockedAttempt(stale, startedAt, "blocked", {
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
    });
  }

  const timeoutMs = clampTimeoutMs(args.timeoutMs, deps.getAgentSandboxTimeoutMs?.(fresh.id));
  const rpcStartedAt = Date.now();
  let raw: unknown;
  try {
    raw = await deps.rpc(
      fresh.id,
      "code.execute",
      buildCodeExecuteParams(args, ctx, executionId, fresh, timeoutMs),
      timeoutMs + RPC_GRACE_MS,
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "agent rpc failed";
    const timedOut = /timed out/i.test(message);
    return {
      ...emptyAttempt(startedAt),
      exitStatus: timedOut ? "timeout" : "error",
      reviewStatus,
      aiReview,
      humanDecisionBy,
      humanDecisionVia,
      stderrText: message,
      toolCalls: [],
      durationMs: Date.now() - startedAt,
    };
  }

  const execution = parseAgentExecution(raw, Date.now() - rpcStartedAt);
  return {
    exitStatus: execution.exitStatus,
    reviewStatus: execution.exitStatus === "blocked" ? "blocked" : reviewStatus,
    stdoutText: truncateText(execution.stdoutText, settings.maxOutputBytes),
    returnValueJson: normalizeReturnValueJson(execution.returnValueJson),
    stderrText: truncateText(execution.stderrText, settings.maxOutputBytes),
    durationMs: execution.durationMs,
    toolCalls: execution.toolCalls,
    aiReview,
    humanDecisionBy,
    humanDecisionVia,
  };
}

export async function executeCode(
  args: ExecuteCodeArgs,
  ctx: ExecuteContext,
  overrides: Partial<ExecuteDeps> = {},
): Promise<ExecuteCodeResult> {
  const deps: ExecuteDeps = { ...DEFAULT_EXECUTE_DEPS, ...overrides };
  const executionId = newUuid();
  const startedAt = Date.now();
  let workstation: Workstation | null = null;
  let attempt: Attempt;

  // AUD-V15-H01: enforce the 64 KiB UTF-8 cap fail-closed before review or execution so uninspected
  // bytes can never bypass human review, AI review, or the audit snippet.
  const codeBytes = Buffer.byteLength(args.code, "utf8");
  if (!ctx.ownerUserId || ctx.ownerUserId.trim() === "") {
    attempt = blockedAttempt("missing tenant owner context; nothing was executed", startedAt);
  } else if (codeBytes > MAX_EXECUTE_CODE_BYTES) {
    attempt = blockedAttempt(
      `code exceeds the ${MAX_EXECUTE_CODE_BYTES}-byte review limit (${codeBytes} bytes); split the task into smaller calls`,
      startedAt,
    );
  } else if (ctx.signal?.aborted) {
    attempt = blockedAttempt("request was aborted by the client; nothing was executed", startedAt);
  } else {
    try {
      const settings = await deps.getEffectiveSettingsForUser(ctx.ownerUserId);
      workstation = args.workstationId
        ? await deps.getWorkstationForOwner(args.workstationId, ctx.ownerUserId)
        : await deps.getDefaultWorkstationForOwner(ctx.ownerUserId);
      if (!workstation) {
        attempt = blockedAttempt("no workstation is configured", startedAt);
      } else {
        const problem = scopeProblem(workstation);
        if (problem) {
          attempt = blockedAttempt(problem, startedAt);
        } else if (!deps.isOnline(workstation.id)) {
          attempt = blockedAttempt("workstation is offline", startedAt);
        } else {
          attempt = await runPermissionGate(workstation, args, ctx, executionId, settings, startedAt, deps);
        }
      }
    } catch (err) {
      attempt = blockedAttempt(err instanceof Error ? err.message : "execution failed", startedAt, "error");
    }
  }

  try {
    await deps.insertHistory({
      id: executionId,
      workstationId: historyWorkstationId(workstation?.id, args.workstationId),
      ownerUserId: ctx.ownerUserId,
      oauthClientId: ctx.oauthClientId,
      mcpSessionId: ctx.mcpSessionId,
      toolName: "execute_code",
      codeSnippet: truncateText(args.code, MAX_EXECUTE_CODE_BYTES),
      toolCallsJson: attempt.toolCalls.length > 0 ? JSON.stringify(attempt.toolCalls) : null,
      activeFolder: workstation?.activeFolder ?? null,
      permissionMode: workstation?.permissionMode ?? null,
      reviewStatus: attempt.reviewStatus,
      aiReviewVerdict: attempt.aiReview ? `${attempt.aiReview.decision}:${attempt.aiReview.risk}` : null,
      aiReviewReason: attempt.aiReview?.reason ?? null,
      humanDecisionBy: attempt.humanDecisionBy,
      humanDecisionVia: attempt.humanDecisionVia,
      exitStatus: attempt.exitStatus,
      stdoutText: attempt.stdoutText,
      resultJson: attempt.returnValueJson,
      stderrText: attempt.stderrText,
      durationMs: attempt.durationMs,
    });
  } catch (err) {
    console.error("[execute] failed to persist history:", err instanceof Error ? err.message : err);
  }

  return {
    executionId,
    exitStatus: attempt.exitStatus,
    stdoutText: attempt.stdoutText,
    returnValueJson: attempt.returnValueJson,
    stderrText: attempt.stderrText,
    durationMs: attempt.durationMs,
    toolCalls: attempt.toolCalls,
    reviewStatus: attempt.reviewStatus,
    aiReview: attempt.aiReview,
    ...(attempt.blockedReason ? { blockedReason: attempt.blockedReason } : {}),
  };
}
