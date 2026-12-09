/** Pending approval queue and admin-side decisions forwarded to the relay. */
import {
  UUID_PATTERN,
  query,
  queryOne,
  toIso,
  toMysqlDate,
  type ApprovalDecisionRequest,
  type ApprovalRequest,
  type ApprovalStatus,
  type DecisionVia,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, json, parseBody, type Ctx } from "../http.ts";
import { relayCall, relayClient } from "../relay-client.ts";

interface ApprovalRow {
  id: string;
  execution_id: string;
  workstation_id: string;
  owner_user_id: string;
  workstation_name: string | null;
  oauth_client_id: string | null;
  tool_name: string;
  code_snippet: string;
  description: string | null;
  active_folder: string;
  status: ApprovalStatus;
  decided_by: string | null;
  decided_via: DecisionVia | null;
  decision_reason: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

const COLUMNS = `a.id, a.execution_id, a.workstation_id, a.owner_user_id, w.name AS workstation_name, a.oauth_client_id, a.tool_name,
  a.code_snippet, a.description, a.active_folder, a.status, a.decided_by, a.decided_via, a.decision_reason,
  a.expires_at, a.created_at, a.decided_at`;

function mapApproval(row: ApprovalRow): ApprovalRequest {
  return {
    id: row.id,
    executionId: row.execution_id,
    workstationId: row.workstation_id,
    ownerUserId: row.owner_user_id ?? "",
    ...(row.workstation_name ? { workstationName: row.workstation_name } : {}),
    oauthClientId: row.oauth_client_id,
    toolName: row.tool_name,
    codeSnippet: row.code_snippet,
    description: row.description,
    activeFolder: row.active_folder,
    status: row.status,
    decidedBy: row.decided_by,
    decidedVia: row.decided_via,
    decisionReason: row.decision_reason,
    expiresAt: toIso(row.expires_at) ?? "",
    createdAt: toIso(row.created_at) ?? "",
    decidedAt: toIso(row.decided_at),
  };
}

const decisionSchema = z.object({
  decision: z.enum(["approved", "rejected"]),
  reason: z.string().trim().max(1024).optional(),
});

export async function listPendingApprovals(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const rows = await query<ApprovalRow>(
    `SELECT ${COLUMNS}
       FROM approval_requests a
       LEFT JOIN workstations w ON w.id = a.workstation_id
      WHERE a.owner_user_id = ? AND a.status = 'pending' AND a.expires_at > ?
      ORDER BY a.created_at ASC`,
    [session.userId, toMysqlDate(new Date())],
  );
  return json({ approvals: rows.map(mapApproval) });
}

export async function decideApproval(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const rawId = ctx.params.id?.trim() ?? "";
  if (!UUID_PATTERN.test(rawId)) {
    throw new ApiError(400, "invalid_approval_id", "approval id must be a valid UUID");
  }
  const normalizedId = rawId.toLowerCase();
  const body = await parseBody(ctx, decisionSchema);

  const existing = await queryOne<{ id: string; status: ApprovalStatus }>(
    "SELECT id, status FROM approval_requests WHERE id = ? AND owner_user_id = ? LIMIT 1",
    [normalizedId, session.userId],
  );
  if (!existing) throw new ApiError(404, "not_found", "approval request not found");
  if (existing.status !== "pending") {
    throw new ApiError(409, "already_decided", `approval request is already ${existing.status}`);
  }

  const canonicalId = existing.id.trim().toLowerCase();
  const payload: ApprovalDecisionRequest = {
    decision: body.decision,
    decidedBy: session.username,
    ownerUserId: session.userId.trim().toLowerCase(),
    ...(body.reason ? { reason: body.reason } : {}),
  };

  const data = await relayClient.decideApproval(canonicalId, payload, relayCall);
  return json({ ok: true, status: data?.status ?? body.decision });
}
