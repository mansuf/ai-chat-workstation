/**
 * Human approval gate for `request_review` mode.
 * Both popups (admin web + local PC) race on one row; exactly one decision can win.
 */
import type { ApprovalPopupPayload, ApprovalStatus, DecisionVia, InternalEvent } from "@ai-chat-workstation/shared";
import { hub } from "../agent/hub.ts";
import {
  type ApprovalRow,
  decideApprovalRow,
  getApproval,
  insertApproval,
  markApprovalExpired,
} from "../db/approvals.repo.ts";
import { notifyAdmin } from "../notify/admin-client.ts";
import { newUuid } from "../oauth/hashing.ts";

const POLL_INTERVAL_MS = 500;
/** AUD-V15-L07: tolerate brief transient DB glitches before giving up and dismissing the popup. */
export const MAX_APPROVAL_POLL_ERRORS = 3;

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export interface ApprovalRequestInput {
  executionId: string;
  workstationId: string;
  ownerUserId: string;
  workstationName?: string;
  oauthClientId: string | null;
  toolName: string;
  codeSnippet: string;
  description: string | null;
  activeFolder: string;
  timeoutMs: number;
  /** Optional MCP request abort signal (AUD-V15-M06): aborts waiting and dismisses popups immediately. */
  signal?: AbortSignal;
}

export interface ApprovalDeps {
  insertApproval: typeof insertApproval;
  getApproval: typeof getApproval;
  markApprovalExpired: typeof markApprovalExpired;
  sendPopup: (workstationId: string, popup: ApprovalPopupPayload) => boolean;
  dismissPopup: (workstationId: string, id: string) => boolean;
  notifyAdmin: (event: InternalEvent) => Promise<void>;
  pollIntervalMs: number;
  maxPollErrors: number;
}

const DEFAULT_APPROVAL_DEPS: ApprovalDeps = {
  insertApproval: (row) => insertApproval(row),
  getApproval: (id) => getApproval(id),
  markApprovalExpired: (id, now) => markApprovalExpired(id, now),
  sendPopup: (workstationId, popup) => hub.send(workstationId, { type: "approval.popup", request: popup }),
  dismissPopup: (workstationId, id) => hub.send(workstationId, { type: "approval.dismiss", id }),
  notifyAdmin: (event) => notifyAdmin(event),
  pollIntervalMs: POLL_INTERVAL_MS,
  maxPollErrors: MAX_APPROVAL_POLL_ERRORS,
};

export interface ApprovalOutcome {
  approvalId: string | null;
  status: "approved" | "rejected" | "expired";
  decidedBy: string | null;
  decidedVia: DecisionVia | null;
  reason: string | null;
}

/** A blank description is no description: the popups show nothing rather than an empty box. */
export function optionalDescription(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

/** One payload for both popups, so the admin console and the local PC cannot drift (AUD-M04). */
export function approvalPopup(input: ApprovalRequestInput, id: string, expiresAt: Date): ApprovalPopupPayload {
  return {
    id,
    executionId: input.executionId,
    workstationId: input.workstationId,
    toolName: input.toolName,
    codeSnippet: input.codeSnippet,
    description: optionalDescription(input.description),
    activeFolder: input.activeFolder,
    expiresAt: expiresAt.toISOString(),
  };
}

export interface ExpirySettlement {
  outcome: ApprovalOutcome;
  /** The local PC popup must close either way; the admin event is what reports the result. */
  dismissPopup: boolean;
}

/**
 * AUD-M05: markApprovalExpired returns false when a human decision won the race during the last poll
 * interval. Answering expired then would lie to the caller, so the re-read row decides the outcome.
 */
export function interpretExpiryRace(
  approvalId: string,
  expiredWriteWon: boolean,
  row: Pick<ApprovalRow, "status" | "decidedBy" | "decidedVia" | "decisionReason"> | null,
): ExpirySettlement {
  if (!expiredWriteWon && row !== null && (row.status === "approved" || row.status === "rejected")) {
    return {
      outcome: {
        approvalId,
        status: row.status,
        decidedBy: row.decidedBy,
        decidedVia: row.decidedVia,
        reason: row.decisionReason,
      },
      dismissPopup: true,
    };
  }
  return { outcome: { approvalId, status: "expired", decidedBy: null, decidedVia: null, reason: null }, dismissPopup: true };
}

function dismissAndNotifyClosed(
  deps: ApprovalDeps,
  id: string,
  workstationId: string,
  ownerUserId: string,
  status: "approved" | "rejected" | "expired",
  decidedBy: string | null,
): void {
  void Promise.allSettled([
    Promise.resolve(deps.dismissPopup(workstationId, id)),
    deps.notifyAdmin({
      type: "approval.closed",
      ownerUserId,
      payload: { id, status, workstationId, decidedBy },
    }),
  ]);
}

export async function requestApproval(
  input: ApprovalRequestInput,
  overrides: Partial<ApprovalDeps> = {},
): Promise<ApprovalOutcome> {
  if (input.signal?.aborted) {
    return {
      approvalId: null,
      status: "expired",
      decidedBy: null,
      decidedVia: null,
      reason: "approval request aborted by client",
    };
  }

  const deps: ApprovalDeps = { ...DEFAULT_APPROVAL_DEPS, ...overrides };
  const id = newUuid();
  const expiresAt = new Date(Date.now() + input.timeoutMs);
  const popup = approvalPopup(input, id, expiresAt);
  try {
    await deps.insertApproval({
      id,
      executionId: input.executionId,
      workstationId: input.workstationId,
      ownerUserId: input.ownerUserId,
      oauthClientId: input.oauthClientId,
      toolName: input.toolName,
      codeSnippet: input.codeSnippet,
      description: popup.description,
      activeFolder: input.activeFolder,
      expiresAt,
    });
  } catch (err) {
    // No row means no audit trail and no way to decide: refuse rather than run unreviewed.
    console.error("[approval] insert failed:", err instanceof Error ? err.message : err);
    return { approvalId: null, status: "expired", decidedBy: null, decidedVia: null, reason: "approval could not be recorded" };
  }

  void Promise.allSettled([
    deps.notifyAdmin({
      type: "approval.request",
      ownerUserId: input.ownerUserId,
      payload: {
        ...popup,
        ownerUserId: input.ownerUserId,
        workstationName: input.workstationName ?? null,
        createdAt: new Date().toISOString(),
      },
    }),
    Promise.resolve(deps.sendPopup(input.workstationId, popup)),
  ]);

  const deadline = expiresAt.getTime();
  let consecutiveErrors = 0;

  for (;;) {
    await sleepWithSignal(deps.pollIntervalMs, input.signal);

    // AUD-V15-M06: stop waiting immediately when the MCP client disconnects/aborts, expire the
    // pending row best-effort, and dismiss the PC popup so no orphaned dialog remains open.
    if (input.signal?.aborted) {
      const won = await deps.markApprovalExpired(id).catch(() => false);
      const decided = won ? null : await deps.getApproval(id).catch(() => null);
      const settlement = interpretExpiryRace(id, won, decided);
      dismissAndNotifyClosed(
        deps,
        id,
        input.workstationId,
        input.ownerUserId,
        settlement.outcome.status,
        settlement.outcome.decidedBy,
      );
      return {
        approvalId: id,
        status: "expired",
        decidedBy: null,
        decidedVia: null,
        reason: "approval request aborted by client",
      };
    }

    let row: ApprovalRow | null;
    try {
      row = await deps.getApproval(id);
      consecutiveErrors = 0;
    } catch (err) {
      consecutiveErrors += 1;
      console.warn(
        `[approval] poll lookup error (${consecutiveErrors}/${deps.maxPollErrors}) for ${id}:`,
        err instanceof Error ? err.message : err,
      );
      if (consecutiveErrors < deps.maxPollErrors && Date.now() < deadline && !input.signal?.aborted) {
        continue;
      }
      // AUD-V15-L07: permanent lookup failure must still dismiss the PC popup and close the row.
      await deps.markApprovalExpired(id).catch(() => false);
      dismissAndNotifyClosed(deps, id, input.workstationId, input.ownerUserId, "expired", null);
      return { approvalId: id, status: "expired", decidedBy: null, decidedVia: null, reason: "approval lookup failed" };
    }

    if (!row) {
      // AUD-V20-L04: the approval row was deleted (e.g. workstation/user cascade delete);
      // dismiss the local popup and exit immediately instead of spin-polling until deadline.
      dismissAndNotifyClosed(deps, id, input.workstationId, input.ownerUserId, "rejected", null);
      return {
        approvalId: id,
        status: "rejected",
        decidedBy: null,
        decidedVia: null,
        reason: "approval request was cancelled or deleted",
      };
    }
    if (row.status === "approved" || row.status === "rejected") {
      return {
        approvalId: id,
        status: row.status,
        decidedBy: row.decidedBy,
        decidedVia: row.decidedVia,
        reason: row.decisionReason,
      };
    }
    if (row.status === "expired") {
      dismissAndNotifyClosed(deps, id, input.workstationId, input.ownerUserId, "expired", null);
      return { approvalId: id, status: "expired", decidedBy: null, decidedVia: null, reason: null };
    }
    if (Date.now() >= deadline) {
      // AUD-M05: the expire write can lose to a decision that landed during the last poll interval,
      // and the popup must close either way - a local dialog left open is unrecoverable.
      const won = await deps.markApprovalExpired(id).catch(() => false);
      const decided = won ? null : await deps.getApproval(id).catch(() => null);
      const settlement = interpretExpiryRace(id, won, decided);
      dismissAndNotifyClosed(
        deps,
        id,
        input.workstationId,
        input.ownerUserId,
        settlement.outcome.status,
        settlement.outcome.decidedBy,
      );
      return settlement.outcome;
    }
  }
}

export interface DecisionInput {
  id: string;
  decision: "approved" | "rejected";
  reason?: string | null;
  decidedBy: string;
  via: DecisionVia;
  /**
   * The workstation asking for the decision (AUD-C06). The PC agent always identifies itself; the
   * HMAC-authenticated admin route may omit it, and then no workstation check is possible.
   */
  workstationId?: string | null;
  /**
   * Tenant owner id (Invariant 14). Enforced both before the update and atomically inside
   * `decideApprovalRow` when supplied so one user can never decide another user's approval.
   */
  ownerUserId?: string | null;
}

export type DecisionResult =
  | { ok: true; status: "approved" | "rejected" }
  | { ok: false; code: "not_found" | "conflict"; status?: ApprovalStatus; reason?: "workstation_mismatch" };

/**
 * A pending row past its deadline can no longer be decided. decideApprovalRow carries the same
 * expires_at predicate, so no polling order can rescue a decision that arrives late.
 */
export function decisionWindowOpen(
  row: { status: ApprovalStatus; expiresAt: string | null },
  now = Date.now(),
): boolean {
  if (row.status !== "pending") return false;
  if (!row.expiresAt) return false; // no recorded deadline: fail closed
  const expiresAt = Date.parse(row.expiresAt);
  return Number.isFinite(expiresAt) && expiresAt > now;
}

/**
 * AUD-C06: only the workstation that owns a row may decide it. A caller that does not identify
 * itself (the internal admin route, already HMAC-authenticated) keeps the old behaviour.
 */
export function decisionConflictReason(
  row: { workstationId: string },
  requestingWorkstationId: string | null | undefined,
): "workstation_mismatch" | null {
  if (requestingWorkstationId === undefined || requestingWorkstationId === null) return null;
  return row.workstationId.trim().toLowerCase() === requestingWorkstationId.trim().toLowerCase()
    ? null
    : "workstation_mismatch";
}

/** Records a decision atomically; the loser of the race gets `conflict` and changes nothing. */
export async function decideApproval(input: DecisionInput): Promise<DecisionResult> {
  const row = await getApproval(input.id);
  if (!row) return { ok: false, code: "not_found" };

  if (
    input.ownerUserId !== undefined &&
    input.ownerUserId !== null &&
    row.ownerUserId.trim().toLowerCase() !== input.ownerUserId.trim().toLowerCase()
  ) {
    // Do not leak existence of another tenant's approval id (Invariant 14).
    return { ok: false, code: "not_found" };
  }

  const mismatch = decisionConflictReason(row, input.workstationId);
  if (mismatch) return { ok: false, code: "conflict", reason: mismatch };

  if (!decisionWindowOpen(row)) {
    if (row.status === "pending") await markApprovalExpired(input.id).catch(() => false);
    return { ok: false, code: "conflict", status: row.status === "pending" ? "expired" : row.status };
  }

  const won = await decideApprovalRow(
    input.id,
    input.decision,
    input.decidedBy,
    input.via,
    input.reason ?? null,
    new Date(),
    input.ownerUserId ?? undefined,
  );
  if (!won) {
    const current = await getApproval(input.id).catch(() => null);
    return { ok: false, code: "conflict", status: current?.status ?? "pending" };
  }

  void Promise.allSettled([
    Promise.resolve(hub.send(row.workstationId, { type: "approval.dismiss", id: row.id })),
    notifyAdmin({
      type: "approval.closed",
      ownerUserId: row.ownerUserId,
      payload: {
        id: row.id,
        executionId: row.executionId,
        workstationId: row.workstationId,
        status: input.decision,
        decidedBy: input.decidedBy,
        decidedVia: input.via,
        reason: input.reason ?? null,
      },
    }),
  ]);

  return { ok: true, status: input.decision };
}

export const resolveApproval = decideApproval;
