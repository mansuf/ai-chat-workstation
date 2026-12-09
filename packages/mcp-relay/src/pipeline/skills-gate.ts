/**
 * AUD-NEW-H01: the skills mutation tools (`add_skill`, `update_skill`, `remove_skill`) write the relay
 * host, the workstation row and the PC agent disk, so they need the same treatment `execute_code` gets:
 * a permission decision, then exactly one `command_history` row - refusals and errors included.
 *
 * This is deliberately a *separate* gate that reuses execute.ts's exported primitives instead of a
 * shared extraction: execute.ts is the most security-sensitive path in the repository and its behaviour
 * must stay byte-identical. The semantics here mirror `runPermissionGate` branch for branch; only the
 * "code" being reviewed is a rendered skill mutation instead of a TypeScript submission.
 *
 * Ports are injected (like DEFAULT_AGENT_HUB_PORTS in agent/hub.ts) so the policy is unit-testable
 * without MySQL, an approval popup or an upstream reviewer.
 */
import type {
  AiReviewResult,
  DecisionVia,
  EffectiveUserSettings,
  ExitStatus,
  ReviewStatus,
  Workstation,
} from "@ai-chat-workstation/shared";
import { hub } from "../agent/hub.ts";
import { insertHistory, type HistoryInsert } from "../db/history.repo.ts";
import { getTokenByHash, type TokenRow } from "../db/oauth.repo.ts";
import { getEffectiveSettingsForUser } from "../db/settings.repo.ts";
import { getWorkstationByIdForOwner, listWorkstationsByOwner } from "../db/workstations.repo.ts";
import { newUuid } from "../oauth/hashing.ts";
import { requestApproval, type ApprovalOutcome, type ApprovalRequestInput } from "./approvals.ts";
import { reviewCode, type ReviewInput } from "./ai-review.ts";
import {
  fullAccessProblem,
  historyWorkstationId,
  staleSnapshotProblem,
  truncateText,
  verifyAccessTokenAfterGate,
} from "./execute.ts";

export type SkillMutationTool = "add_skill" | "update_skill" | "remove_skill";
export type SkillMutationScope = "global" | "local";

/**
 * The two destinations that are not a caller-supplied path. They are named markers, not empty strings:
 * "no explicit root" is itself a placement a reviewer has to be able to tell apart from a chosen one
 * (AUD-NEW-F2). A local mutation's explicit `directory` is the sole root on the agent, so it is the
 * one part of the placement that must never be inferred by whoever reads the popup or the history row.
 */
export const DEFAULT_LOCAL_SKILLS_ROOT = "default agent skills root (localSkillsDirs[0], else <activeFolder>/.skills)";
export const GLOBAL_SKILLS_DESTINATION = "relay host GLOBAL_SKILLS_DIR";

/** The reviewer text is capped like execute_code's code snippet: uninspected bytes never pass (AUD-V15-H01). */
export const MAX_SKILL_REVIEW_BYTES = 64 * 1024;
const MAX_REVIEW_BYTES = MAX_SKILL_REVIEW_BYTES;
const MAX_DESCRIPTION_BYTES = 2_000;
const MAX_HISTORY_SNIPPET_BYTES = 2_000;

export interface SkillMutationPayload {
  /** SKILL.md first; used ONLY to render the reviewer text. */
  writes: Array<{ path: string; content: string }>;
  /** Relative paths, as the caller named them. */
  deletes: string[];
  /** remove_skill: the whole folder goes. */
  removeFolder: boolean;
}

export interface SkillMutation {
  toolName: SkillMutationTool;
  scope: SkillMutationScope;
  slug: string;
  ownerUserId: string;
  /** local: the resolved target row. global: null (the policy picks the anchor within ownerUserId). */
  workstation: Workstation | null;
  payload: SkillMutationPayload;
  /** Where the bytes land: the caller's explicit `directory`, else one of the two markers above (F2). */
  destination: string;
  /** One line, never file contents: "update_skill local 'deploy' on 1111 into <destination>: writes a.md". */
  summary: string;
  oauthClientId: string | null;
  mcpSessionId: string | null;
  /** Raw bearer token from AccessContext, re-verified post-gate against DB (AUD-V15-M06). */
  token?: string;
  /** MCP request abort signal: stops approval waits and prevents post-gate writes (AUD-V15-M06). */
  signal?: AbortSignal;
}

export interface SkillGatePorts {
  getEffectiveSettingsForUser: (ownerUserId: string, force?: boolean) => Promise<EffectiveUserSettings>;
  getWorkstationForOwner: (id: string, ownerUserId: string) => Promise<Workstation | null>;
  listWorkstationsByOwner: (ownerUserId: string) => Promise<Workstation[]>;
  live: (workstationId: string) => boolean;
  requestApproval: (input: ApprovalRequestInput) => Promise<ApprovalOutcome>;
  reviewCode: (input: ReviewInput) => Promise<AiReviewResult>;
  insertHistory: (entry: HistoryInsert) => Promise<void>;
  /** Optional for backwards compatibility with existing test doubles; defaults to DB lookup. */
  getTokenByHash?: (tokenHash: string) => Promise<TokenRow | null>;
}

/**
 * Every member is an indirection, never a captured function reference: a named import is a live binding
 * (so a module mock installed at test-suite scope still reaches it), but a property on this object is a
 * snapshot taken at import time. Storing the functions directly would freeze the real repo, settings,
 * approval and history implementations in place and make this seam unmockable - which is how the tool
 * tests drive the gate without MySQL.
 */
export const DEFAULT_SKILL_GATE_PORTS: SkillGatePorts = {
  getEffectiveSettingsForUser: (ownerUserId, force) => getEffectiveSettingsForUser(ownerUserId, force),
  getWorkstationForOwner: (id, ownerUserId) => getWorkstationByIdForOwner(id, ownerUserId),
  listWorkstationsByOwner: (ownerUserId) => listWorkstationsByOwner(ownerUserId),
  // The hub's live view, never the stored status column: a stale "online" row would let a local
  // mutation target a socket that is already gone.
  live: (workstationId) => hub.isOnline(workstationId),
  requestApproval: (input) => requestApproval(input),
  reviewCode: (input) => reviewCode(input),
  insertHistory: (entry) => insertHistory(entry),
  getTokenByHash: (tokenHash) => getTokenByHash(tokenHash),
};

/** Strictest first. A global mutation has no single workstation, so it is reviewed under the harshest policy in the fleet. */
const MODE_STRICTNESS: Record<Workstation["permissionMode"], number> = {
  request_review: 0,
  auto: 1,
  full_access: 2,
};

/**
 * Pure: the workstation whose policy governs a global skill mutation. Strictest mode wins, ties break by
 * ascending id so two equally strict rows always resolve the same way (a decision that flapped between
 * popup and no-popup would be worse than either).
 */
export function strictestWorkstation(rows: Workstation[]): Workstation | null {
  let best: Workstation | null = null;
  for (const row of rows) {
    if (best === null) {
      best = row;
      continue;
    }
    const rank = MODE_STRICTNESS[row.permissionMode] ?? -1;
    const bestRank = MODE_STRICTNESS[best.permissionMode] ?? -1;
    if (rank < bestRank || (rank === bestRank && row.id < best.id)) best = row;
  }
  return best;
}

/**
 * AUD-V15-M07: strips CR/LF, NUL, C0/DEL/C1 control characters and BiDi overrides from path headings
 * and metadata so untrusted strings can never break onto a new line and forge "--- path ---" markers.
 */
function sanitizeHeaderField(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]+/g, " ");
}

/**
 * Pure: builds the full untruncated reviewer document with a complete file manifest header (every
 * written path, its UTF-8 byte size, and total payload bytes) followed by indented file bodies.
 * `gateSkillMutation` fails closed when this exceeds MAX_REVIEW_BYTES so uninspected bytes can
 * never be approved or written to disk (AUD-V15-H01).
 */
export function renderFullSkillMutation(mutation: SkillMutation, anchor: Workstation | null): string {
  const { payload } = mutation;
  const payloadBytes = payload.writes.reduce((sum, write) => sum + Buffer.byteLength(write.content, "utf8"), 0);
  const lines = [
    `tool: ${mutation.toolName}`,
    `scope: ${mutation.scope}`,
    `slug: ${sanitizeHeaderField(mutation.slug)}`,
    `destination: ${sanitizeHeaderField(mutation.destination)}`,
    `workstation: ${anchor ? sanitizeHeaderField(anchor.id) : "none (no workstation row exists)"}`,
    `payload_bytes: ${payloadBytes} (${payload.writes.length} ${payload.writes.length === 1 ? "file" : "files"})`,
  ];
  if (payload.writes.length > 0) {
    lines.push("files:");
    for (const write of payload.writes) {
      lines.push(`  - ${sanitizeHeaderField(write.path)} (${Buffer.byteLength(write.content, "utf8")} bytes)`);
    }
  }
  if (payload.deletes.length > 0) lines.push(`deletes: ${payload.deletes.map(sanitizeHeaderField).join(", ")}`);
  if (payload.removeFolder) lines.push("removes: the whole skill folder");
  for (const write of payload.writes) {
    // AUD-NEW-F3 + AUD-V15-M07: every line (including CR-separated lines) is indented so a content
    // line can never sit at column 0 and forge a "--- path (n bytes) ---" boundary, and the heading
    // itself is stripped of control characters.
    const body = write.content
      .split(/\r\n|\r|\n/)
      .map((line) => `  ${line}`)
      .join("\n");
    lines.push(
      "",
      `--- ${sanitizeHeaderField(write.path)} (${Buffer.byteLength(write.content, "utf8")} bytes) ---`,
      body,
    );
  }
  return lines.join("\n");
}

/**
 * Pure: bounded display form of the skill mutation document (capped at MAX_REVIEW_BYTES).
 * Note: `gateSkillMutation` enforces a hard fail-closed cap via `renderFullSkillMutation` before
 * review or approval, so truncated content is never sent to AI review or executed.
 */
export function renderSkillMutation(mutation: SkillMutation, anchor: Workstation | null): string {
  return truncateText(renderFullSkillMutation(mutation, anchor), MAX_REVIEW_BYTES);
}

/**
 * The history snippet: what the call targeted, never what it contained. `code_snippet` is rendered in
 * the console, so file contents would leak a payload into every operator's history view.
 */
function targetSummary(mutation: SkillMutation): string {
  const parts = [
    `scope=${mutation.scope}`,
    `slug=${sanitizeHeaderField(mutation.slug)}`,
    `workstation=${mutation.workstation ? sanitizeHeaderField(mutation.workstation.id) : "global"}`,
    // The placement is audit evidence, not decoration: after the write there is no other record of
    // which root took it (AUD-NEW-F2).
    `destination=${sanitizeHeaderField(mutation.destination)}`,
    `writes=${mutation.payload.writes.map((write) => sanitizeHeaderField(write.path)).join(", ") || "none"}`,
    `deletes=${mutation.payload.deletes.map(sanitizeHeaderField).join(", ") || "none"}`,
  ];
  if (mutation.payload.removeFolder) parts.push("remove_folder=true");
  return parts.join(" ");
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export interface SkillGateDecision {
  allowed: boolean;
  /** Why a refusal happened; null when allowed. */
  reason: string | null;
  /** The value the history row records. */
  reviewStatus: ReviewStatus;
  aiReview: AiReviewResult | null;
  humanDecisionBy: string | null;
  humanDecisionVia: DecisionVia | null;
  /** The row the policy was applied to; null when NO workstation row exists. */
  anchor: Workstation | null;
  /** The stale-check re-read; the caller builds the agent config from it (anti-TOCTOU). */
  fresh: Workstation | null;
  /** One uuid per attempt: the approval executionId and the history id. */
  executionId: string;
}

export type SkillMutationOutcome<T> =
  | { ok: true; value: T; decision: SkillGateDecision }
  | { ok: false; kind: "refused"; code: string; reason: string; decision: SkillGateDecision }
  | { ok: false; kind: "error"; error: unknown; decision: SkillGateDecision };

/**
 * Policy decision only. Every registered mutation calls this once and then recordSkillAttempt once:
 * the two are separate so a caller cannot accidentally log twice (or not at all).
 */
export async function gateSkillMutation(
  mutation: SkillMutation,
  ports: SkillGatePorts = DEFAULT_SKILL_GATE_PORTS,
): Promise<SkillGateDecision> {
  const executionId = newUuid();
  let anchor: Workstation | null = null;
  let aiReview: AiReviewResult | null = null;
  let humanDecisionBy: string | null = null;
  let humanDecisionVia: DecisionVia | null = null;

  const refuse = (reason: string, reviewStatus: ReviewStatus): SkillGateDecision => ({
    allowed: false,
    reason,
    reviewStatus,
    aiReview,
    humanDecisionBy,
    humanDecisionVia,
    anchor,
    fresh: null,
    executionId,
  });

  const allow = (reviewStatus: ReviewStatus, fresh: Workstation | null): SkillGateDecision => ({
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
    if (!mutation.ownerUserId || mutation.ownerUserId.trim() === "") {
      return refuse("missing tenant owner context; nothing was written", "blocked");
    }
    if (mutation.signal?.aborted) {
      return refuse("request was aborted by the client; nothing was written", "blocked");
    }

    const settings = await ports.getEffectiveSettingsForUser(mutation.ownerUserId);

    // A local mutation must name the row it writes to and belong to the caller's tenant.
    if (mutation.scope === "local") {
      if (mutation.workstation === null) {
        return refuse("local skill mutation has no target workstation; nothing was written", "blocked");
      }
      if (mutation.workstation.ownerUserId.trim().toLowerCase() !== mutation.ownerUserId.trim().toLowerCase()) {
        return refuse("local skill mutation targets a workstation outside caller tenant; nothing was written", "blocked");
      }
    }
    // A local mutation was already resolved to one row; a global one names no workstation, so it is
    // reviewed under the strictest policy among this user's own workstations (Invariant 14).
    anchor =
      mutation.scope === "local"
        ? mutation.workstation
        : strictestWorkstation(await ports.listWorkstationsByOwner(mutation.ownerUserId));

    // AUD-V15-H01: fail closed whenever the full rendered mutation exceeds MAX_REVIEW_BYTES so
    // uninspected bytes can never be truncated away from AI review or human approval and written.
    const rendered = renderFullSkillMutation(mutation, anchor);
    const renderedBytes = Buffer.byteLength(rendered, "utf8");
    if (renderedBytes > MAX_REVIEW_BYTES) {
      return refuse(
        `skill mutation exceeds the ${MAX_REVIEW_BYTES}-byte review limit (${renderedBytes} bytes rendered); split the mutation into smaller calls`,
        "blocked",
      );
    }

    // Zero workstation rows: there is no policy to consult, so refusing would make the relay's global
    // library unusable on a fresh install. The write proceeds and the history row records a null
    // permission_mode - that null is the audit signal that no workstation policy applied.
    //
    // AUD-NEW-F4 (accepted): this deliberately diverges from execute_code, which refuses with "no
    // workstation is configured". A code execution has nowhere to run without a workstation; the
    // relay's global skills library lives on the relay host and has to be usable BEFORE the first
    // workstation is paired, which is the documented product behaviour (AGENTS.md). The residual is an
    // ungated write by a valid token on an install with no workstations at all - bounded to the relay
    // host's GLOBAL_SKILLS_DIR, still quota-checked, and still audited with permission_mode = NULL so
    // the operator can find every one of them. Do not "fix" it by refusing here without changing the
    // product contract and AGENTS.md with it.
    if (anchor === null) {
      if (mutation.signal?.aborted) {
        return refuse("request was aborted by the client; nothing was written", "blocked");
      }
      return allow("approved", null);
    }

    // `rendered` is already proven <= MAX_REVIEW_BYTES above, so it is passed directly without
    // re-truncation (closing the AUD-V15-H01 double-truncation lying-marker bug).
    const approvalInput = (target: Workstation): ApprovalRequestInput => ({
      executionId,
      workstationId: target.id,
      ownerUserId: mutation.ownerUserId,
      workstationName: target.name,
      oauthClientId: mutation.oauthClientId,
      toolName: mutation.toolName,
      codeSnippet: rendered,
      description: truncateText(sanitizeHeaderField(mutation.summary), MAX_DESCRIPTION_BYTES),
      activeFolder: target.activeFolder ?? "",
      timeoutMs: settings.approvalTimeoutMs,
      ...(mutation.signal ? { signal: mutation.signal } : {}),
    });

    /** A human decision: null when approved (the closure state is already updated), else the refusal. */
    const askHuman = async (target: Workstation): Promise<SkillGateDecision | null> => {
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
        description: mutation.summary,
        workstation: anchor,
        reviewContext: "skill",
        settings: settings.aiReview,
        ...(mutation.signal ? { signal: mutation.signal } : {}),
      });
      if (aiReview.decision === "reject") return refuse(aiReview.reason, "auto_rejected");
      if (aiReview.decision === "approve") {
        reviewStatus = "auto_approved";
      } else {
        // "escalate" degrades to a human decision rather than writing unreviewed.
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
      return refuse("unknown permission mode; nothing was written", "blocked");
    }

    // AUD-V15-M06: refuse writes if the client aborted or its bearer token was revoked/expired
    // while AI review or human approval was pending.
    if (mutation.signal?.aborted) {
      return refuse("request was aborted while waiting; nothing was written", "blocked");
    }
    const tokenProblem = await verifyAccessTokenAfterGate(
      mutation.token,
      ports.getTokenByHash ?? getTokenByHash,
    );
    if (tokenProblem) {
      return refuse(tokenProblem.replace("nothing was executed", "nothing was written"), "blocked");
    }

    // AUD-H12, same reason as execute.ts: an approval popup can wait minutes and an AI review is a
    // network call, so the row the decision was based on may already say something else. Refuse rather
    // than write skills under a policy that was widened while the call was waiting.
    //
    // AUD-NEW-F6 (accepted): staleSnapshotProblem compares the mode, the acknowledgement, the folder,
    // allowedDirectories and the blocked-command policy - it does NOT compare localSkillsDirs, so a
    // root registered during the wait can move a local write to a different root of the same
    // workstation. Containment still holds (every root must resolve inside the allowedDirectories that
    // ARE pinned by the comparison) and the destination is named in the popup and the history row
    // (AUD-NEW-F2), so the placement is reviewed and recoverable. If a comparison is ever added it
    // belongs here, next to the destination, and not in execute.ts, whose snapshot deliberately covers
    // only what code execution depends on.
    const fresh = await ports.getWorkstationForOwner(anchor.id, mutation.ownerUserId);
    if (!fresh) return refuse("workstation was removed while the call was waiting; nothing was written", "blocked");
    const stale = staleSnapshotProblem(anchor, fresh);
    if (stale) return refuse(stale, "blocked");

    return allow(reviewStatus, fresh);
  } catch (err) {
    // Fail closed: an unreachable settings row, workstation table or popup is not permission to write.
    return refuse(`skills permission gate failed: ${messageOf(err)}`, "blocked");
  }
}

/**
 * Exactly one command_history row per attempt, and it must never throw: an audit write that breaks the
 * tool call would turn a refused mutation into an exception the client cannot read.
 */
export async function recordSkillAttempt(
  mutation: SkillMutation,
  decision: SkillGateDecision,
  outcome: { exitStatus: ExitStatus; error?: string | null },
  startedAt: number,
  ports: SkillGatePorts = DEFAULT_SKILL_GATE_PORTS,
): Promise<void> {
  try {
    await ports.insertHistory({
      id: decision.executionId,
      // "unknown" when no workstation row exists: workstation_id is CHAR(36) and never nullable.
      workstationId: historyWorkstationId(decision.anchor?.id, undefined),
      ownerUserId: mutation.ownerUserId,
      oauthClientId: mutation.oauthClientId,
      mcpSessionId: mutation.mcpSessionId,
      toolName: mutation.toolName,
      codeSnippet: truncateText(targetSummary(mutation), MAX_HISTORY_SNIPPET_BYTES),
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
    console.error("[skills-gate] failed to persist history:", messageOf(err));
  }
}

/**
 * The single entry point the tools use: offline check -> gate -> perform -> one history row.
 * `perform` receives the re-read row so the caller builds the agent config from current state.
 */
export async function runGatedSkillMutation<T>(
  mutation: SkillMutation,
  perform: (fresh: Workstation | null) => Promise<T>,
  ports: SkillGatePorts = DEFAULT_SKILL_GATE_PORTS,
): Promise<SkillMutationOutcome<T>> {
  const startedAt = Date.now();

  // A local skill lives on the agent's disk: an RPC to a disconnected socket can only time out. The
  // refusal keeps the documented workstation_offline code and is still audited.
  const target = mutation.scope === "local" ? mutation.workstation : null;
  if (target !== null && !ports.live(target.id)) {
    const reason = `workstation ${target.id} is not connected; local skills need a live agent`;
    const decision: SkillGateDecision = {
      allowed: false,
      reason,
      reviewStatus: "blocked",
      aiReview: null,
      humanDecisionBy: null,
      humanDecisionVia: null,
      anchor: target,
      fresh: null,
      executionId: newUuid(),
    };
    await recordSkillAttempt(mutation, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code: "workstation_offline", reason, decision };
  }

  const decision = await gateSkillMutation(mutation, ports);
  if (!decision.allowed) {
    const reason = decision.reason ?? "the skills permission gate refused the mutation";
    await recordSkillAttempt(mutation, decision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code: "blocked", reason, decision };
  }
  if (mutation.signal?.aborted) {
    const reason = "request was aborted before writing; nothing was written";
    const abortedDecision: SkillGateDecision = { ...decision, allowed: false, reason, reviewStatus: "blocked" };
    await recordSkillAttempt(mutation, abortedDecision, { exitStatus: "blocked", error: reason }, startedAt, ports);
    return { ok: false, kind: "refused", code: "blocked", reason, decision: abortedDecision };
  }

  try {
    const value = await perform(decision.fresh);
    await recordSkillAttempt(mutation, decision, { exitStatus: "ok" }, startedAt, ports);
    return { ok: true, value, decision };
  } catch (err) {
    await recordSkillAttempt(mutation, decision, { exitStatus: "error", error: messageOf(err) }, startedAt, ports);
    return { ok: false, kind: "error", error: err, decision };
  }
}
