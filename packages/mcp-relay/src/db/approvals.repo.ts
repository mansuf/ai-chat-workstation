import type { ApprovalStatus, DecisionVia } from "@ai-chat-workstation/shared";
import { execute, queryOne, toIso, toMysqlDate } from "@ai-chat-workstation/shared";

export interface ApprovalRow {
  id: string;
  executionId: string;
  workstationId: string;
  ownerUserId: string;
  oauthClientId: string | null;
  toolName: string;
  codeSnippet: string;
  description: string | null;
  activeFolder: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedVia: DecisionVia | null;
  decisionReason: string | null;
  expiresAt: string | null;
  createdAt: string;
  decidedAt: string | null;
}

function mapRow(row: Record<string, unknown>): ApprovalRow {
  const decidedVia = row.decided_via === "admin_web" || row.decided_via === "local_pc" ? row.decided_via : null;
  const status: ApprovalStatus =
    row.status === "approved" || row.status === "rejected" || row.status === "expired" ? row.status : "pending";
  return {
    id: String(row.id),
    executionId: String(row.execution_id),
    workstationId: String(row.workstation_id),
    ownerUserId: row.owner_user_id === null || row.owner_user_id === undefined ? "" : String(row.owner_user_id),
    oauthClientId: row.oauth_client_id === null || row.oauth_client_id === undefined ? null : String(row.oauth_client_id),
    toolName: String(row.tool_name),
    codeSnippet: String(row.code_snippet),
    description: row.description === null || row.description === undefined ? null : String(row.description),
    activeFolder: String(row.active_folder),
    status,
    decidedBy: row.decided_by === null || row.decided_by === undefined ? null : String(row.decided_by),
    decidedVia,
    decisionReason:
      row.decision_reason === null || row.decision_reason === undefined ? null : String(row.decision_reason),
    expiresAt: toIso(row.expires_at),
    createdAt: toIso(row.created_at) ?? "",
    decidedAt: toIso(row.decided_at),
  };
}

export async function insertApproval(input: {
  id: string;
  executionId: string;
  workstationId: string;
  ownerUserId: string;
  oauthClientId: string | null;
  toolName: string;
  codeSnippet: string;
  description: string | null;
  activeFolder: string;
  expiresAt: Date;
}): Promise<void> {
  await execute(
    `INSERT INTO approval_requests
      (id, execution_id, workstation_id, owner_user_id, oauth_client_id, tool_name, code_snippet, description, active_folder, status, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
    [
      input.id,
      input.executionId,
      input.workstationId,
      input.ownerUserId,
      input.oauthClientId,
      input.toolName,
      input.codeSnippet,
      input.description,
      input.activeFolder,
      toMysqlDate(input.expiresAt),
      toMysqlDate(new Date()),
    ],
  );
}

const APPROVAL_COLUMNS = `id, execution_id, workstation_id, owner_user_id, oauth_client_id, tool_name, code_snippet, description,
  active_folder, status, decided_by, decided_via, decision_reason, expires_at, created_at, decided_at`;

export async function getApproval(id: string): Promise<ApprovalRow | null> {
  const row = await queryOne(`SELECT ${APPROVAL_COLUMNS} FROM approval_requests WHERE id = ?`, [id]);
  return row ? mapRow(row) : null;
}

/**
 * Atomic decide: exactly one of the two popups can win the status='pending' race, and only
 * before the row's expires_at - a decision that lands after the deadline can never win.
 * When `ownerUserId` is provided, tenant ownership is also enforced atomically in the UPDATE predicate.
 */
export async function decideApprovalRow(
  id: string,
  status: "approved" | "rejected",
  decidedBy: string,
  decidedVia: DecisionVia,
  reason: string | null,
  now: Date = new Date(),
  ownerUserId?: string,
): Promise<boolean> {
  const ownerClause = ownerUserId !== undefined ? " AND owner_user_id = ?" : "";
  const params = [
    status,
    decidedBy,
    decidedVia,
    reason,
    toMysqlDate(now),
    id,
    toMysqlDate(now),
    ...(ownerUserId !== undefined ? [ownerUserId] : []),
  ];
  const result = await execute(
    `UPDATE approval_requests
     SET status = ?, decided_by = ?, decided_via = ?, decision_reason = ?, decided_at = ?
     WHERE id = ? AND status = 'pending' AND expires_at > ?${ownerClause}`,
    params,
  );
  return result.affectedRows === 1;
}

export async function markApprovalExpired(id: string, now: Date = new Date()): Promise<boolean> {
  const result = await execute(
    "UPDATE approval_requests SET status = 'expired', decided_at = ? WHERE id = ? AND status = 'pending'",
    [toMysqlDate(now), id],
  );
  return result.affectedRows === 1;
}

/**
 * Expires every pending approval request belonging to a deactivated or deleted user so any live
 * approval poller exits immediately instead of continuing to wait after user revocation (AUD-V20-L04).
 */
export async function expirePendingApprovalsForUser(userId: string, now: Date = new Date()): Promise<number> {
  const result = await execute(
    "UPDATE approval_requests SET status = 'expired', decided_at = ? WHERE owner_user_id = ? AND status = 'pending'",
    [toMysqlDate(now), userId],
  );
  return result.affectedRows;
}
