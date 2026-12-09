/**
 * Permission gate for both MCP mutations (`add_mcp`, `update_mcp`, `remove_mcp`) and PC-Agent-only
 * MCP runtime execution (`list_mcp_tools`, `call_mcp_tool`).
 *
 * Mirrors `skills-gate.ts` and `execute.ts` branch for branch:
 * - Tenant-scoped workstation resolution and per-user effective settings (Invariant 14).
 * - Hard 64 KiB review cap before AI review or human approval (AUD-V15-H01).
 * - Anti-TOCTOU workstation re-read and post-gate token revocation check (AUD-H12, AUD-V15-M06).
 * - Single `command_history` audit row (with `owner_user_id`) for every attempt, refusals included.
 * - Runtime execution ALWAYS requires an online target workstation (Invariant 15: MCP servers run
 *   strictly on the connected PC-Agent, never on the relay).
 */
import {
  isMcpManifestPath,
  redactMcpManifestRaw,
  type AiReviewResult,
  type DecisionVia,
  type EffectiveUserSettings,
  type ExitStatus,
  type McpScope,
  type McpTransport,
  type ReviewStatus,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { hub } from "../agent/hub.ts";
import { insertHistory, type HistoryInsert } from "../db/history.repo.ts";
import { getTokenByHash, type TokenRow } from "../db/oauth.repo.ts";
import { getEffectiveSettingsForUser } from "../db/settings.repo.ts";
import { getWorkstationByIdForOwner, listWorkstationsByOwner } from "../db/workstations.repo.ts";
import { newUuid } from "../oauth/hashing.ts";
import { requestApproval, type ApprovalOutcome, type ApprovalRequestInput } from "./approvals.ts";
import { reviewCode, type AiReviewContextKind, type ReviewInput } from "./ai-review.ts";
import {
  fullAccessProblem,
  historyWorkstationId,
  staleSnapshotProblem,
  truncateText,
  verifyAccessTokenAfterGate,
} from "./execute.ts";
import { strictestWorkstation } from "./skills-gate.ts";

export type McpMutationTool = "add_mcp" | "update_mcp" | "remove_mcp";
export type McpExecutionTool = "list_mcp_tools" | "call_mcp_tool";
export type McpGateTool = McpMutationTool | McpExecutionTool;

export const DEFAULT_LOCAL_MCPS_ROOT = "default agent MCPs root (localMcpsDirs[0], else <activeFolder>/.mcps)";
export const GLOBAL_MCPS_DESTINATION = "relay host GLOBAL_MCPS_DIR";
export const MCP_OFFLINE_EXECUTION_REASON = "MCP servers can only run on a connected PC-Agent, never on the relay.";

/** Same hard 64 KiB cap as execute_code and skills mutations: uninspected bytes never pass (AUD-V15-H01). */
export const MAX_MCP_REVIEW_BYTES = 64 * 1024;
const MAX_DESCRIPTION_BYTES = 2_000;
const MAX_HISTORY_SNIPPET_BYTES = 2_000;

export type McpOperationPayload =
  | {
      kind: "mutation";
      /** `mcp.json` first; used ONLY to render the reviewer document. */
      writes: Array<{ path: string; content: string }>;
      deletes: string[];
      removeFolder: boolean;
    }
  | {
      kind: "execution";
      transport?: McpTransport;
      /** Raw `mcp.json` manifest text when available; always redacted before review/approval rendering (AUD-V20-H01). */
      manifestSummary?: string;
      /** Supporting filenames included in the MCP folder (names only, for audit visibility). */
      bundleFiles?: string[];
      /** Supporting script/file contents for `stdio` execution security inspection (AUD-V20-H03). */
      supportingFiles?: Array<{ path: string; content: string }>;
      /** True when `stdio` supporting files exceeded the review budget or could not all be read (AUD-V20-H03). */
      supportingFilesIncomplete?: boolean;
      /** Optional human-readable reason why supporting files are incomplete. */
      supportingFilesNote?: string;
      /** Tool name for `call_mcp_tool`. */
      mcpToolName?: string;
      /** Serialized JSON arguments for `call_mcp_tool`. */
      argumentsJson?: string;
      /** Caller-supplied intent description. */
      description?: string;
    };

export interface McpOperation {
  toolName: McpGateTool;
  scope: McpScope;
  slug: string;
  ownerUserId: string;
  /** Required for local mutations and ALL runtime executions; null for global mutations. */
  workstation: Workstation | null;
  requestedWorkstationId?: string;
  payload: McpOperationPayload;
  destination: string;
  summary: string;
  oauthClientId: string | null;
  mcpSessionId: string | null;
  token?: string;
  signal?: AbortSignal;
}

export interface McpGatePorts {
  getEffectiveSettingsForUser: (ownerUserId: string, force?: boolean) => Promise<EffectiveUserSettings>;
  getWorkstationForOwner: (id: string, ownerUserId: string) => Promise<Workstation | null>;
  listWorkstationsByOwner: (ownerUserId: string) => Promise<Workstation[]>;
  live: (workstationId: string) => boolean;
  requestApproval: (input: ApprovalRequestInput) => Promise<ApprovalOutcome>;
  reviewCode: (input: ReviewInput) => Promise<AiReviewResult>;
  insertHistory: (entry: HistoryInsert) => Promise<void>;
  getTokenByHash?: (tokenHash: string) => Promise<TokenRow | null>;
}

export const DEFAULT_MCP_GATE_PORTS: McpGatePorts = {
  getEffectiveSettingsForUser: (ownerUserId, force) => getEffectiveSettingsForUser(ownerUserId, force),
  getWorkstationForOwner: (id, ownerUserId) => getWorkstationByIdForOwner(id, ownerUserId),
  listWorkstationsByOwner: (ownerUserId) => listWorkstationsByOwner(ownerUserId),
  live: (workstationId) => hub.isOnline(workstationId),
  requestApproval: (input) => requestApproval(input),
  reviewCode: (input) => reviewCode(input),
  insertHistory: (entry) => insertHistory(entry),
  getTokenByHash: (tokenHash) => getTokenByHash(tokenHash),
};

function sanitizeHeaderField(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]+/g, " ");
}

function indentBlock(text: string): string {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => `  ${line}`)
    .join("\n");
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Pure: builds the full untruncated reviewer document with `mcp.json` secrets (`env`/`headers`)
 * always redacted (AUD-V20-H01) and supporting script contents included for `stdio` execution
 * (AUD-V20-H03). `gateMcpOperation` fails closed if this exceeds `MAX_MCP_REVIEW_BYTES`.
 */
export function renderFullMcpOperation(op: McpOperation, anchor: Workstation | null): string {
  const lines = [
    `tool: ${op.toolName}`,
    `kind: ${op.payload.kind}`,
    `scope: ${op.scope}`,
    `slug: ${sanitizeHeaderField(op.slug)}`,
    `destination: ${sanitizeHeaderField(op.destination)}`,
    `workstation: ${anchor ? sanitizeHeaderField(anchor.id) : "none (no workstation row exists)"}`,
  ];

  if (op.payload.kind === "mutation") {
    // AUD-V20-H01: redact mcp.json env/headers BEFORE sizing or rendering for AI review,
    // approval_requests.code_snippet, SSE events, or PC popups.
    const sanitizedWrites = op.payload.writes.map((write) => ({
      path: write.path,
      content: isMcpManifestPath(write.path) ? redactMcpManifestRaw(write.content) : write.content,
    }));
    const payloadBytes = sanitizedWrites.reduce((sum, write) => sum + Buffer.byteLength(write.content, "utf8"), 0);
    lines.push(
      `payload_bytes: ${payloadBytes} (${sanitizedWrites.length} ${sanitizedWrites.length === 1 ? "file" : "files"})`,
    );
    if (sanitizedWrites.length > 0) {
      lines.push("files:");
      for (const write of sanitizedWrites) {
        lines.push(`  - ${sanitizeHeaderField(write.path)} (${Buffer.byteLength(write.content, "utf8")} bytes)`);
      }
    }
    if (op.payload.deletes.length > 0) {
      lines.push(`deletes: ${op.payload.deletes.map(sanitizeHeaderField).join(", ")}`);
    }
    if (op.payload.removeFolder) lines.push("removes: the whole MCP folder");
    for (const write of sanitizedWrites) {
      lines.push(
        "",
        `--- ${sanitizeHeaderField(write.path)} (${Buffer.byteLength(write.content, "utf8")} bytes) ---`,
        indentBlock(write.content),
      );
    }
  } else {
    lines.push("execution_host: pc-agent (relay never executes MCP servers)");
    if (op.payload.transport) lines.push(`transport: ${op.payload.transport}`);
    if (op.payload.transport === "stdio") {
      lines.push(
        "execution_boundary: native OS process on PC-Agent (outside QuickJS sandbox and workspace folder scope guard)",
      );
    }
    if (op.payload.mcpToolName) lines.push(`mcp_tool: ${sanitizeHeaderField(op.payload.mcpToolName)}`);
    if (op.payload.description) lines.push(`description: ${sanitizeHeaderField(op.payload.description)}`);
    if (op.payload.bundleFiles && op.payload.bundleFiles.length > 0) {
      lines.push(`bundle_files: ${op.payload.bundleFiles.map(sanitizeHeaderField).join(", ")}`);
    }
    if (op.payload.supportingFilesIncomplete) {
      lines.push(
        `supporting_files_complete: false (${sanitizeHeaderField(op.payload.supportingFilesNote ?? "supporting files exceed review budget")})`,
      );
    }
    if (op.payload.manifestSummary) {
      const redactedManifest = redactMcpManifestRaw(op.payload.manifestSummary);
      lines.push(
        "",
        `--- mcp.json (${Buffer.byteLength(redactedManifest, "utf8")} bytes) ---`,
        indentBlock(redactedManifest),
      );
    }
    if (op.payload.supportingFiles && op.payload.supportingFiles.length > 0) {
      for (const file of op.payload.supportingFiles) {
        const body = isMcpManifestPath(file.path) ? redactMcpManifestRaw(file.content) : file.content;
        lines.push(
          "",
          `--- ${sanitizeHeaderField(file.path)} (${Buffer.byteLength(body, "utf8")} bytes) ---`,
          indentBlock(body),
        );
      }
    }
    if (op.payload.argumentsJson !== undefined) {
      lines.push(
        "",
        `--- arguments.json (${Buffer.byteLength(op.payload.argumentsJson, "utf8")} bytes) ---`,
        indentBlock(op.payload.argumentsJson),
      );
    }
  }

  return lines.join("\n");
}

export function renderMcpOperation(op: McpOperation, anchor: Workstation | null): string {
  return truncateText(renderFullMcpOperation(op, anchor), MAX_MCP_REVIEW_BYTES);
}

/** History snippet records target and intent metadata, never raw file payloads or arbitrary secrets. */
function targetSummary(op: McpOperation): string {
  const parts = [
    `kind=${op.payload.kind}`,
    `scope=${op.scope}`,
    `slug=${sanitizeHeaderField(op.slug)}`,
    `workstation=${op.workstation ? sanitizeHeaderField(op.workstation.id) : "global"}`,
    `destination=${sanitizeHeaderField(op.destination)}`,
  ];
  if (op.payload.kind === "mutation") {
    parts.push(`writes=${op.payload.writes.map((write) => sanitizeHeaderField(write.path)).join(", ") || "none"}`);
    parts.push(`deletes=${op.payload.deletes.map(sanitizeHeaderField).join(", ") || "none"}`);
    if (op.payload.removeFolder) parts.push("remove_folder=true");
  } else {
    if (op.payload.transport) parts.push(`transport=${op.payload.transport}`);
    if (op.payload.mcpToolName) parts.push(`mcp_tool=${sanitizeHeaderField(op.payload.mcpToolName)}`);
    if (op.payload.description) parts.push(`description=${sanitizeHeaderField(op.payload.description).slice(0, 300)}`);
  }
  return parts.join(" ");
}

export interface McpGateDecision {
  allowed: boolean;
  reason: string | null;
  /** Optional specific refusal code (e.g. `workstation_offline` or `no_workstation`), defaults to `"blocked"`. */
  code?: string;
  reviewStatus: ReviewStatus;
  aiReview: AiReviewResult | null;
  humanDecisionBy: string | null;
  humanDecisionVia: DecisionVia | null;
  anchor: Workstation | null;
  fresh: Workstation | null;
  executionId: string;
}

export type McpOperationOutcome<T> =
  | { ok: true; value: T; decision: McpGateDecision }
  | { ok: false; kind: "refused"; code: string; reason: string; decision: McpGateDecision }
  | { ok: false; kind: "error"; error: unknown; decision: McpGateDecision };

function reviewContextFor(op: McpOperation): AiReviewContextKind {
  if (op.payload.kind === "mutation") return "mcp_mutation";
  return op.payload.transport === "stdio" ? "mcp_stdio" : "mcp_http";
}

function syntheticGlobalMcpWorkstation(ownerUserId: string): Workstation {
  const now = new Date().toISOString();
  return {
    id: "global-mcp-library",
    ownerUserId,
    name: "Global MCP Library (no paired workstation)",
    hostname: "mcp-relay",
    osPlatform: "relay",
    arch: "unknown",
    agentVersion: null,
    status: "offline",
    lastSeenAt: null,
    activeFolder: null,
    allowedDirectories: [],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "bash" },
    permissionMode: "auto",
    fullAccessAcknowledgedAt: null,
    isDefault: false,
    createdAt: now,
    updatedAt: now,
  };
}

function isAiReviewConfigured(settings: EffectiveUserSettings["aiReview"]): boolean {
  return (
    settings.apiKey.trim() !== "" &&
    settings.baseUrl.trim() !== "" &&
    settings.model.trim() !== ""
  );
}

export async function gateMcpOperation(
  op: McpOperation,
  ports: McpGatePorts = DEFAULT_MCP_GATE_PORTS,
): Promise<McpGateDecision> {
  const executionId = newUuid();
  let anchor: Workstation | null = null;
  let aiReview: AiReviewResult | null = null;
  let humanDecisionBy: string | null = null;
  let humanDecisionVia: DecisionVia | null = null;
  const actionVerb = op.payload.kind === "execution" ? "executed" : "written";
  const reviewContext = reviewContextFor(op);

  const refuse = (reason: string, reviewStatus: ReviewStatus, code = "blocked"): McpGateDecision => ({
    allowed: false,
    reason,
    code,
    reviewStatus,
    aiReview,
    humanDecisionBy,
    humanDecisionVia,
    anchor,
    fresh: null,
    executionId,
  });

  const allow = (reviewStatus: ReviewStatus, fresh: Workstation | null): McpGateDecision => ({
    allowed: true,
    reason: null,
    reviewStatus,
    aiReview,
    humanDecisionBy,
    humanDecisionVia,
    anchor,
    fresh,
    executionId,
  });

  try {
    if (!op.ownerUserId || op.ownerUserId.trim() === "") {
      return refuse(`missing tenant owner context; nothing was ${actionVerb}`, "blocked");
    }
    if (op.signal?.aborted) {
      return refuse(`request was aborted by the client; nothing was ${actionVerb}`, "blocked");
    }

    const settings = await ports.getEffectiveSettingsForUser(op.ownerUserId);

    if (op.payload.kind === "execution") {
      if (op.workstation === null) {
        return refuse(`no workstation is configured; ${MCP_OFFLINE_EXECUTION_REASON}`, "blocked", "no_workstation");
      }
      if (op.workstation.ownerUserId.trim().toLowerCase() !== op.ownerUserId.trim().toLowerCase()) {
        return refuse("MCP execution targets a workstation outside caller tenant; nothing was executed", "blocked");
      }
      anchor = op.workstation;
    } else if (op.scope === "local") {
      if (op.workstation === null) {
        return refuse("local MCP mutation has no target workstation; nothing was written", "blocked");
      }
      if (op.workstation.ownerUserId.trim().toLowerCase() !== op.ownerUserId.trim().toLowerCase()) {
        return refuse("local MCP mutation targets a workstation outside caller tenant; nothing was written", "blocked");
      }
      anchor = op.workstation;
    } else {
      anchor = strictestWorkstation(await ports.listWorkstationsByOwner(op.ownerUserId));
    }

    const rendered = renderFullMcpOperation(op, anchor);
    const renderedBytes = Buffer.byteLength(rendered, "utf8");
    if (renderedBytes > MAX_MCP_REVIEW_BYTES) {
      return refuse(
        `MCP operation exceeds the ${MAX_MCP_REVIEW_BYTES}-byte review limit (${renderedBytes} bytes rendered); split or shrink the payload`,
        "blocked",
      );
    }

    // AUD-V20-H03: Global MCP mutations store executable server definitions (unlike prose skills),
    // so zero-workstation accounts must NOT get an unreviewed "approved" pass. When AI review is
    // configured, evaluate via the Jev decision model (honoring reject and failing closed on escalate
    // because no workstation popup exists); otherwise require pairing a workstation or using Admin Console.
    if (anchor === null) {
      if (op.payload.kind === "execution") {
        return refuse(`no workstation is configured; ${MCP_OFFLINE_EXECUTION_REASON}`, "blocked", "no_workstation");
      }
      if (op.signal?.aborted) {
        return refuse("request was aborted by the client; nothing was written", "blocked");
      }
      if (!isAiReviewConfigured(settings.aiReview)) {
        return refuse(
          "global MCP mutations via MCP require a paired workstation or a configured AI reviewer; pair a workstation or edit global MCPs in the Admin Console",
          "blocked",
          "no_workstation",
        );
      }
      aiReview = await ports.reviewCode({
        code: rendered,
        description: op.summary,
        workstation: syntheticGlobalMcpWorkstation(op.ownerUserId),
        reviewContext,
        settings: settings.aiReview,
        ...(op.signal ? { signal: op.signal } : {}),
      });
      if (aiReview.decision === "reject") return refuse(aiReview.reason, "auto_rejected");
      if (aiReview.decision !== "approve") {
        return refuse(
          "AI review escalated this global MCP mutation for human approval, but no workstation is configured to review it; pair a workstation or edit global MCPs in the Admin Console",
          "blocked",
        );
      }
      if (op.signal?.aborted) {
        return refuse("request was aborted while waiting; nothing was written", "blocked");
      }
      const tokenProblem = await verifyAccessTokenAfterGate(op.token, ports.getTokenByHash ?? getTokenByHash);
      if (tokenProblem) {
        return refuse(tokenProblem.replace("nothing was executed", "nothing was written"), "blocked");
      }
      return allow("auto_approved", null);
    }

    const approvalInput = (target: Workstation): ApprovalRequestInput => ({
      executionId,
      workstationId: target.id,
      ownerUserId: op.ownerUserId,
      workstationName: target.name,
      oauthClientId: op.oauthClientId,
      toolName: op.toolName,
      codeSnippet: rendered,
      description: truncateText(sanitizeHeaderField(op.summary), MAX_DESCRIPTION_BYTES),
      activeFolder: target.activeFolder ?? "",
      timeoutMs: settings.approvalTimeoutMs,
      ...(op.signal ? { signal: op.signal } : {}),
    });

    const askHuman = async (target: Workstation): Promise<McpGateDecision | null> => {
      const outcome = await ports.requestApproval(approvalInput(target));
      humanDecisionBy = outcome.decidedBy;
      humanDecisionVia = outcome.decidedVia;
      if (outcome.status === "approved") return null;
      return refuse(
        outcome.status === "expired"
          ? (outcome.reason ?? "approval request expired")
          : (outcome.reason ?? "approval rejected"),
        outcome.status === "expired" ? "expired" : "rejected",
      );
    };

    let reviewStatus: ReviewStatus;
    if (anchor.permissionMode === "auto") {
      aiReview = await ports.reviewCode({
        code: rendered,
        description: op.summary,
        workstation: anchor,
        reviewContext,
        settings: settings.aiReview,
        ...(op.signal ? { signal: op.signal } : {}),
      });
      if (aiReview.decision === "reject") return refuse(aiReview.reason, "auto_rejected");
      // AUD-V20-H03: never let auto-approve silently execute uninspected stdio supporting code.
      const forceHumanForIncompleteStdio =
        op.payload.kind === "execution" &&
        op.payload.transport === "stdio" &&
        op.payload.supportingFilesIncomplete === true;
      if (aiReview.decision === "approve" && !forceHumanForIncompleteStdio) {
        reviewStatus = "auto_approved";
      } else {
        if (forceHumanForIncompleteStdio && aiReview.decision === "approve") {
          aiReview = {
            ...aiReview,
            decision: "escalate",
            reason: `${aiReview.reason}; escalated to human review because stdio supporting files exceeded the review budget`,
          };
        }
        const refusal = await askHuman(anchor);
        if (refusal) return refusal;
        reviewStatus = "approved";
      }
    } else if (anchor.permissionMode === "request_review") {
      const refusal = await askHuman(anchor);
      if (refusal) return refusal;
      reviewStatus = "approved";
    } else if (anchor.permissionMode === "full_access") {
      const problem = fullAccessProblem(anchor);
      if (problem) return refuse(problem, "blocked");
      reviewStatus = "full_access";
    } else {
      // AUD-V20-L12: fail closed on any unexpected permissionMode value.
      return refuse(`unknown permission mode; nothing was ${actionVerb}`, "blocked");
    }

    if (op.signal?.aborted) {
      return refuse(`request was aborted while waiting; nothing was ${actionVerb}`, "blocked");
    }
    const tokenProblem = await verifyAccessTokenAfterGate(op.token, ports.getTokenByHash ?? getTokenByHash);
    if (tokenProblem) {
      return refuse(tokenProblem.replace("nothing was executed", `nothing was ${actionVerb}`), "blocked");
    }

    const fresh = await ports.getWorkstationForOwner(anchor.id, op.ownerUserId);
    if (!fresh) {
      return refuse(`workstation was removed while the call was waiting; nothing was ${actionVerb}`, "blocked");
    }
    const stale = staleSnapshotProblem(anchor, fresh);
    if (stale) return refuse(stale, "blocked");

    if (op.payload.kind === "execution" && !ports.live(fresh.id)) {
      return refuse(MCP_OFFLINE_EXECUTION_REASON, "blocked", "workstation_offline");
    }

    return allow(reviewStatus, fresh);
  } catch (err) {
    return refuse(`MCP permission gate failed: ${messageOf(err)}`, "blocked");
  }
}

export async function recordMcpAttempt(
  op: McpOperation,
  decision: McpGateDecision,
  outcome: { exitStatus: ExitStatus; error?: string | null },
  startedAt: number,
  ports: McpGatePorts = DEFAULT_MCP_GATE_PORTS,
): Promise<void> {
  try {
    await ports.insertHistory({
      id: decision.executionId,
      workstationId: historyWorkstationId(decision.anchor?.id, op.requestedWorkstationId),
      ownerUserId: op.ownerUserId,
      oauthClientId: op.oauthClientId,
      mcpSessionId: op.mcpSessionId,
      toolName: op.toolName,
      codeSnippet: truncateText(targetSummary(op), MAX_HISTORY_SNIPPET_BYTES),
      toolCallsJson: null,
      activeFolder: decision.anchor?.activeFolder ?? null,
      permissionMode: decision.anchor?.permissionMode ?? null,
      reviewStatus: decision.reviewStatus,
      aiReviewVerdict: decision.aiReview ? `${decision.aiReview.decision}:${decision.aiReview.risk}` : null,
      aiReviewReason: decision.aiReview?.reason ?? null,
      humanDecisionBy: decision.humanDecisionBy,
      humanDecisionVia: decision.humanDecisionVia,
      exitStatus: outcome.exitStatus,
      stdoutText: null,
      resultJson: null,
      stderrText: outcome.error ?? null,
      durationMs: Date.now() - startedAt,
    });
  } catch (err) {
    console.error("[mcp-gate] failed to persist history:", messageOf(err));
  }
}

export async function runGatedMcpOperation<T>(
  op: McpOperation,
  perform: (fresh: Workstation | null) => Promise<T>,
  ports: McpGatePorts = DEFAULT_MCP_GATE_PORTS,
): Promise<McpOperationOutcome<T>> {
  const startedAt = Date.now();

  if (op.payload.kind === "execution") {
    if (op.workstation === null) {
      const reason = `no workstation is configured; ${MCP_OFFLINE_EXECUTION_REASON}`;
      const decision: McpGateDecision = {
        allowed: false,
        reason,
        code: "no_workstation",
        reviewStatus: "blocked",
        aiReview: null,
        humanDecisionBy: null,
        humanDecisionVia: null,
        anchor: null,
        fresh: null,
        executionId: newUuid(),
      };
      await recordMcpAttempt(op, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
      return { ok: false, kind: "refused", code: "no_workstation", reason, decision };
    }
    if (!ports.live(op.workstation.id)) {
      const reason = MCP_OFFLINE_EXECUTION_REASON;
      const decision: McpGateDecision = {
        allowed: false,
        reason,
        code: "workstation_offline",
        reviewStatus: "blocked",
        aiReview: null,
        humanDecisionBy: null,
        humanDecisionVia: null,
        anchor: op.workstation,
        fresh: null,
        executionId: newUuid(),
      };
      await recordMcpAttempt(op, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
      return { ok: false, kind: "refused", code: "workstation_offline", reason, decision };
    }
  } else if (op.scope === "local" && op.workstation !== null && !ports.live(op.workstation.id)) {
    const reason = `workstation ${op.workstation.id} is not connected; local MCPs need a live agent`;
    const decision: McpGateDecision = {
      allowed: false,
      reason,
      code: "workstation_offline",
      reviewStatus: "blocked",
      aiReview: null,
      humanDecisionBy: null,
      humanDecisionVia: null,
      anchor: op.workstation,
      fresh: null,
      executionId: newUuid(),
    };
    await recordMcpAttempt(op, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code: "workstation_offline", reason, decision };
  }

  const decision = await gateMcpOperation(op, ports);
  if (!decision.allowed) {
    const reason = decision.reason ?? "the MCP permission gate refused the operation";
    const code = decision.code ?? "blocked";
    await recordMcpAttempt(op, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code, reason, decision };
  }
  if (op.signal?.aborted) {
    const verb = op.payload.kind === "execution" ? "executing" : "writing";
    const past = op.payload.kind === "execution" ? "executed" : "written";
    const reason = `request was aborted before ${verb}; nothing was ${past}`;
    const abortedDecision: McpGateDecision = { ...decision, allowed: false, reason, reviewStatus: "blocked" };
    await recordMcpAttempt(op, abortedDecision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code: "blocked", reason, decision: abortedDecision };
  }

  try {
    const value = await perform(decision.fresh);
    // AUD-V20-L14: record accurate exitStatus when an MCP tool call reports a tool-level error
    // (`isError: true` or `ok: false`) instead of logging every resolved RPC as "ok".
    const failedOutcome = inspectExecutionResultFailure(value);
    if (failedOutcome !== null) {
      await recordMcpAttempt(op, decision, { exitStatus: "error", error: failedOutcome }, startedAt, ports);
    } else {
      await recordMcpAttempt(op, decision, { exitStatus: "ok" }, startedAt, ports);
    }
    return { ok: true, value, decision };
  } catch (err) {
    const errMsg = messageOf(err);
    const classified = classifyPerformError(err, errMsg);
    const recordedDecision =
      classified === "blocked" ? { ...decision, reviewStatus: "blocked" as const } : decision;
    await recordMcpAttempt(op, recordedDecision, { exitStatus: classified, error: errMsg }, startedAt, ports);
    return { ok: false, kind: "error", error: err, decision: recordedDecision };
  }
}

function inspectExecutionResultFailure(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const rec = value as Record<string, unknown>;
  if (rec.ok === false) {
    return typeof rec.error === "string" && rec.error.trim() !== "" ? rec.error : "MCP tool call returned ok=false";
  }
  if (rec.isError === true) {
    return typeof rec.error === "string" && rec.error.trim() !== "" ? rec.error : "MCP tool returned isError=true";
  }
  return null;
}

function classifyPerformError(err: unknown, message: string): ExitStatus {
  const code =
    typeof err === "object" && err !== null && "code" in err && typeof (err as { code?: unknown }).code === "string"
      ? (err as { code: string }).code
      : "";
  if (code === "blocked_command" || /\bblocked_command\b|command blocked|blocked by (?:command )?policy/i.test(message)) {
    return "blocked";
  }
  if (code === "timeout" || /timed out|\btimeout\b/i.test(message)) {
    return "timeout";
  }
  return "error";
}
