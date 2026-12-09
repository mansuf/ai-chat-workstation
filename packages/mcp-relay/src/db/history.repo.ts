import type { ExitStatus, PermissionMode, ReviewStatus } from "@ai-chat-workstation/shared";
import { execute, toMysqlDate } from "@ai-chat-workstation/shared";

export interface HistoryInsert {
  id: string;
  workstationId: string;
  ownerUserId: string;
  oauthClientId: string | null;
  mcpSessionId: string | null;
  toolName: string;
  codeSnippet: string;
  toolCallsJson: string | null;
  activeFolder: string | null;
  permissionMode: PermissionMode | null;
  reviewStatus: ReviewStatus;
  aiReviewVerdict: string | null;
  aiReviewReason: string | null;
  humanDecisionBy: string | null;
  humanDecisionVia: "admin_web" | "local_pc" | null;
  exitStatus: ExitStatus | null;
  stdoutText: string | null;
  resultJson: string | null;
  stderrText: string | null;
  durationMs: number | null;
}

export async function insertHistory(entry: HistoryInsert): Promise<void> {
  await execute(
    `INSERT INTO command_history
      (id, workstation_id, owner_user_id, oauth_client_id, mcp_session_id, tool_name, code_snippet, tool_calls_json,
       active_folder, permission_mode, review_status, ai_review_verdict, ai_review_reason,
       human_decision_by, human_decision_via, exit_status, stdout_text, result_json, stderr_text, duration_ms, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      entry.id,
      entry.workstationId,
      entry.ownerUserId,
      entry.oauthClientId,
      entry.mcpSessionId,
      entry.toolName,
      entry.codeSnippet,
      entry.toolCallsJson,
      entry.activeFolder,
      entry.permissionMode,
      entry.reviewStatus,
      entry.aiReviewVerdict,
      entry.aiReviewReason,
      entry.humanDecisionBy,
      entry.humanDecisionVia,
      entry.exitStatus,
      entry.stdoutText,
      entry.resultJson,
      entry.stderrText,
      entry.durationMs,
      toMysqlDate(new Date()),
    ],
  );
}
