/** Command execution history with filters and pagination (`q` matches tools, code, folders and output). */
import {
  query,
  queryOne,
  toIso,
  toMysqlDate,
  parseJsonColumn,
  type CommandHistoryEntry,
  type DecisionVia,
  type ExitStatus,
  type PermissionMode,
  type ReviewStatus,
  type ToolCallRecord,
} from "@ai-chat-workstation/shared";
import { ApiError, authed, json, type Ctx } from "../http.ts";
import { clampPagination } from "../helpers.ts";

const REVIEW_STATUSES = new Set<string>([
  "approved",
  "rejected",
  "auto_approved",
  "auto_rejected",
  "full_access",
  "expired",
  "blocked",
]);
const PERMISSION_MODES = new Set<string>(["request_review", "auto", "full_access"]);

/** Hard cap on `q` filter length to avoid oversized LIKE scans (AUD-V15-M15). */
export const MAX_HISTORY_SEARCH_CHARS = 256;

interface HistoryRow {
  id: string;
  workstation_id: string;
  owner_user_id: string;
  workstation_name: string | null;
  oauth_client_id: string | null;
  mcp_session_id: string | null;
  tool_name: string;
  code_snippet: string;
  tool_calls_json?: unknown;
  active_folder: string | null;
  permission_mode: PermissionMode | null;
  review_status: ReviewStatus;
  ai_review_verdict: string | null;
  ai_review_reason: string | null;
  human_decision_by: string | null;
  human_decision_via: DecisionVia | null;
  exit_status: ExitStatus | null;
  stdout_text?: string | null;
  result_json?: string | null;
  stderr_text?: string | null;
  duration_ms: number | null;
  created_at: string;
}

/**
 * List query omits heavy LONGTEXT blobs (`tool_calls_json`, `stdout_text`, `result_json`,
 * `stderr_text`) and bounds `code_snippet` to a 512-char preview so listing 100 rows never pulls
 * megabytes out of MySQL; `GET /api/history/:id` fetches `DETAIL_COLUMNS` (AUD-V15-M15).
 */
export const LIST_COLUMNS = `h.id, h.workstation_id, h.owner_user_id, w.name AS workstation_name, h.oauth_client_id, h.mcp_session_id, h.tool_name,
  LEFT(h.code_snippet, 512) AS code_snippet, h.active_folder, h.permission_mode, h.review_status, h.ai_review_verdict,
  h.ai_review_reason, h.human_decision_by, h.human_decision_via, h.exit_status, h.duration_ms, h.created_at`;

export const DETAIL_COLUMNS = `h.id, h.workstation_id, h.owner_user_id, w.name AS workstation_name, h.oauth_client_id, h.mcp_session_id, h.tool_name,
  h.code_snippet, h.tool_calls_json, h.active_folder, h.permission_mode, h.review_status, h.ai_review_verdict,
  h.ai_review_reason, h.human_decision_by, h.human_decision_via, h.exit_status, h.stdout_text, h.result_json, h.stderr_text,
  h.duration_ms, h.created_at`;

function mapEntry(row: HistoryRow): CommandHistoryEntry {
  return {
    id: row.id,
    workstationId: row.workstation_id,
    ownerUserId: row.owner_user_id ?? "",
    ...(row.workstation_name ? { workstationName: row.workstation_name } : {}),
    oauthClientId: row.oauth_client_id,
    mcpSessionId: row.mcp_session_id,
    toolName: row.tool_name,
    codeSnippet: row.code_snippet,
    toolCalls: row.tool_calls_json === undefined ? [] : parseJsonColumn<ToolCallRecord[]>(row.tool_calls_json, []),
    activeFolder: row.active_folder,
    permissionMode: row.permission_mode,
    reviewStatus: row.review_status,
    aiReviewVerdict: row.ai_review_verdict,
    aiReviewReason: row.ai_review_reason,
    humanDecisionBy: row.human_decision_by,
    humanDecisionVia: row.human_decision_via,
    exitStatus: row.exit_status,
    stdoutText: row.stdout_text ?? null,
    resultJson: row.result_json ?? null,
    stderrText: row.stderr_text ?? null,
    durationMs: row.duration_ms === null ? null : Number(row.duration_ms),
    createdAt: toIso(row.created_at) ?? "",
  };
}

function filterValue(value: string | null): string | null {
  const trimmed = value?.trim() ?? "";
  return trimmed === "" ? null : trimmed;
}

/** The columns the console's single search box covers (AUD-M11). */
export const HISTORY_SEARCH_COLUMNS = [
  "h.tool_name",
  "h.code_snippet",
  "h.active_folder",
  "h.stdout_text",
  "h.stderr_text",
] as const;

/**
 * '!' is the LIKE escape character. A bare backslash would have to survive both JavaScript and MySQL
 * string-literal escaping, and an unescaped % turns the filter into "match every row".
 */
export function escapeLikePattern(input: string): string {
  return input.replace(/[!%_]/g, (character) => `!${character}`);
}

/** One condition per searchable column, all sharing the escaped pattern. */
export function historySearchCondition(search: string): { sql: string; params: string[] } {
  const pattern = `%${escapeLikePattern(search)}%`;
  return {
    sql: HISTORY_SEARCH_COLUMNS.map((column) => `${column} LIKE ? ESCAPE '!'`).join(" OR "),
    params: HISTORY_SEARCH_COLUMNS.map(() => pattern),
  };
}

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?(Z|[+-]\d{2}:\d{2})?$/;

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (year < 1970 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

/**
 * Validates calendar dates strictly before formatting for MySQL DATETIME comparison so impossible
 * dates such as `2026-02-31` return 400 `invalid_date` instead of rolling over or causing a 500
 * MySQL error (AUD-V15-L10).
 */
export function toFilterDate(value: string | null, endOfDay: boolean): string | null {
  const raw = filterValue(value);
  if (!raw) return null;

  const dateOnly = DATE_ONLY_RE.exec(raw);
  if (dateOnly) {
    const year = Number(dateOnly[1]);
    const month = Number(dateOnly[2]);
    const day = Number(dateOnly[3]);
    if (!isValidCalendarDate(year, month, day)) {
      throw new ApiError(400, "invalid_date", `invalid date filter: ${raw}`);
    }
    return endOfDay ? `${raw} 23:59:59` : `${raw} 00:00:00`;
  }

  const dateTime = ISO_DATETIME_RE.exec(raw);
  if (!dateTime) {
    throw new ApiError(400, "invalid_date", `invalid date filter: ${raw}`);
  }
  const year = Number(dateTime[1]);
  const month = Number(dateTime[2]);
  const day = Number(dateTime[3]);
  const hour = Number(dateTime[4]);
  const minute = Number(dateTime[5]);
  const second = dateTime[6] === undefined ? 0 : Number(dateTime[6]);
  const tz = dateTime[8];

  if (!isValidCalendarDate(year, month, day) || hour > 23 || minute > 59 || second > 59) {
    throw new ApiError(400, "invalid_date", `invalid date filter: ${raw}`);
  }
  if (tz && tz !== "Z") {
    const tzHour = Number(tz.slice(1, 3));
    const tzMin = Number(tz.slice(4, 6));
    if (tzHour > 23 || tzMin > 59) {
      throw new ApiError(400, "invalid_date", `invalid date filter: ${raw}`);
    }
  }

  const normalizedIso = `${dateTime[1]}-${dateTime[2]}-${dateTime[3]}T${dateTime[4]}:${dateTime[5]}:${dateTime[6] ?? "00"}${dateTime[7] ? `.${dateTime[7]}` : ""}${tz ?? "Z"}`;
  const parsed = new Date(normalizedIso);
  if (Number.isNaN(parsed.getTime()) || parsed.getUTCFullYear() < 1970 || parsed.getUTCFullYear() > 9999) {
    throw new ApiError(400, "invalid_date", `invalid date filter: ${raw}`);
  }
  return toMysqlDate(parsed);
}

export async function listHistory(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const searchParams = ctx.url.searchParams;
  const { page, pageSize, limit, offset } = clampPagination(searchParams.get("page"), searchParams.get("pageSize"));

  const workstationId = filterValue(searchParams.get("workstationId"));
  const status = filterValue(searchParams.get("status"));
  if (status && !REVIEW_STATUSES.has(status)) throw new ApiError(422, "invalid_filter", `unknown status: ${status}`);
  const permissionMode = filterValue(searchParams.get("permissionMode"));
  if (permissionMode && !PERMISSION_MODES.has(permissionMode)) {
    throw new ApiError(422, "invalid_filter", `unknown permissionMode: ${permissionMode}`);
  }
  const search = filterValue(searchParams.get("q"));
  if (search && search.length > MAX_HISTORY_SEARCH_CHARS) {
    throw new ApiError(400, "invalid_filter", `search query must be at most ${MAX_HISTORY_SEARCH_CHARS} characters`);
  }
  const from = toFilterDate(searchParams.get("from"), false);
  const to = toFilterDate(searchParams.get("to"), true);

  const where: string[] = ["h.owner_user_id = ?"];
  const values: unknown[] = [session.userId];
  if (workstationId) {
    where.push("h.workstation_id = ?");
    values.push(workstationId);
  }
  if (status) {
    where.push("h.review_status = ?");
    values.push(status);
  }
  if (permissionMode) {
    where.push("h.permission_mode = ?");
    values.push(permissionMode);
  }
  if (search) {
    const condition = historySearchCondition(search);
    where.push(`(${condition.sql})`);
    values.push(...condition.params);
  }
  if (from) {
    where.push("h.created_at >= ?");
    values.push(from);
  }
  if (to) {
    where.push("h.created_at <= ?");
    values.push(to);
  }
  const clause = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";

  // LIMIT/OFFSET are inlined because mysql2 binds JS numbers as DOUBLE, which MySQL rejects
  // in prepared-statement LIMIT clauses; both values are clamped integers, never caller text.
  const rows = await query<HistoryRow>(
    `SELECT ${LIST_COLUMNS}
       FROM command_history h
       LEFT JOIN workstations w ON w.id = h.workstation_id
       ${clause}
      ORDER BY h.created_at DESC
      LIMIT ${limit} OFFSET ${offset}`,
    values,
  );
  const totalRow = await queryOne<{ total: number }>(
    `SELECT COUNT(*) AS total FROM command_history h ${clause}`,
    values,
  );

  return json({ entries: rows.map(mapEntry), total: Number(totalRow?.total ?? 0), page, pageSize });
}

export async function getHistoryEntry(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const row = await queryOne<HistoryRow>(
    `SELECT ${DETAIL_COLUMNS}
       FROM command_history h
       LEFT JOIN workstations w ON w.id = h.workstation_id
      WHERE h.id = ? AND h.owner_user_id = ?
      LIMIT 1`,
    [ctx.params.id ?? "", session.userId],
  );
  if (!row) throw new ApiError(404, "not_found", "history entry not found");
  return json({ entry: mapEntry(row) });
}
