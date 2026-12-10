import type { AgentConfig, PermissionMode, ShellPreference, Workstation, WorkstationStatus } from "@ai-chat-workstation/shared";
import {
  execute,
  MAX_MCP_DIRECTORIES,
  MAX_SKILL_DIRECTORIES,
  parseJsonColumn,
  query,
  queryOne,
  toIso,
  toMysqlDate,
} from "@ai-chat-workstation/shared";

const COLUMNS = `id, owner_user_id, name, hostname, os_platform, arch, agent_version, status, last_seen_at,
  active_folder, allowed_directories, local_skills_dirs, local_mcps_dirs, blocked_commands, blocked_commands_enabled,
  directory_scope_enabled, symlink_guard_enabled, secret_file_filter_enabled, child_env_sanitization_enabled,
  shell_preference, permission_mode, full_access_acknowledged_at, is_default, created_at, updated_at`;

function permissionMode(value: unknown): PermissionMode {
  // Unknown values must not silently widen permission: fall back to the most restrictive mode.
  return value === "auto" || value === "full_access" ? value : "request_review";
}

function mapRow(row: Record<string, unknown>): Workstation {
  return {
    id: String(row.id),
    ownerUserId: row.owner_user_id === null || row.owner_user_id === undefined ? "" : String(row.owner_user_id),
    name: String(row.name),
    hostname: String(row.hostname),
    osPlatform: String(row.os_platform),
    arch: String(row.arch),
    agentVersion: row.agent_version === null || row.agent_version === undefined ? null : String(row.agent_version),
    status: (row.status === "online" ? "online" : "offline") as WorkstationStatus,
    lastSeenAt: toIso(row.last_seen_at),
    activeFolder: row.active_folder === null || row.active_folder === undefined ? null : String(row.active_folder),
    allowedDirectories: parseJsonColumn<string[]>(row.allowed_directories, []),
    // JSON NULL until the first registerDirectory write; parseJsonColumn swallows a wrong shape,
    // so these reads are invisible to tsc if they are ever dropped.
    localSkillsDirs: parseJsonColumn<string[]>(row.local_skills_dirs, []),
    localMcpsDirs: parseJsonColumn<string[]>(row.local_mcps_dirs, []),
    blockedCommands: parseJsonColumn<string[]>(row.blocked_commands, []),
    blockedCommandsEnabled: row.blocked_commands_enabled === undefined || row.blocked_commands_enabled === null
      ? true
      : Number(row.blocked_commands_enabled) !== 0 && row.blocked_commands_enabled !== false,
    directoryScopeEnabled: row.directory_scope_enabled === undefined || row.directory_scope_enabled === null
      ? true
      : Number(row.directory_scope_enabled) !== 0 && row.directory_scope_enabled !== false,
    symlinkGuardEnabled: row.symlink_guard_enabled === undefined || row.symlink_guard_enabled === null
      ? true
      : Number(row.symlink_guard_enabled) !== 0 && row.symlink_guard_enabled !== false,
    secretFileFilterEnabled: row.secret_file_filter_enabled === undefined || row.secret_file_filter_enabled === null
      ? true
      : Number(row.secret_file_filter_enabled) !== 0 && row.secret_file_filter_enabled !== false,
    childEnvSanitizationEnabled: row.child_env_sanitization_enabled === undefined || row.child_env_sanitization_enabled === null
      ? true
      : Number(row.child_env_sanitization_enabled) !== 0 && row.child_env_sanitization_enabled !== false,
    shellPreference: parseJsonColumn<ShellPreference>(row.shell_preference, { shell: "bash" }),
    permissionMode: permissionMode(row.permission_mode),
    fullAccessAcknowledgedAt: toIso(row.full_access_acknowledged_at),
    isDefault: Number(row.is_default) === 1,
    createdAt: toIso(row.created_at) ?? "",
    updatedAt: toIso(row.updated_at) ?? "",
  };
}

export async function listWorkstations(): Promise<Workstation[]> {
  const rows = await query(`SELECT ${COLUMNS} FROM workstations ORDER BY created_at ASC`);
  return rows.map(mapRow);
}

export async function listWorkstationsByOwner(ownerUserId: string): Promise<Workstation[]> {
  const rows = await query(`SELECT ${COLUMNS} FROM workstations WHERE owner_user_id = ? ORDER BY created_at ASC`, [
    ownerUserId,
  ]);
  return rows.map(mapRow);
}

export async function getWorkstation(id: string): Promise<Workstation | null> {
  const row = await queryOne(`SELECT ${COLUMNS} FROM workstations WHERE id = ?`, [id]);
  return row ? mapRow(row) : null;
}

export const getWorkstationById = getWorkstation;

export async function getWorkstationByIdForOwner(id: string, ownerUserId: string): Promise<Workstation | null> {
  const row = await queryOne(`SELECT ${COLUMNS} FROM workstations WHERE id = ? AND owner_user_id = ?`, [
    id,
    ownerUserId,
  ]);
  return row ? mapRow(row) : null;
}

export async function getDefaultWorkstation(): Promise<Workstation | null> {
  const row = await queryOne(`SELECT ${COLUMNS} FROM workstations WHERE is_default = 1 ORDER BY created_at ASC LIMIT 1`);
  if (row) return mapRow(row);
  const any = await queryOne(`SELECT ${COLUMNS} FROM workstations ORDER BY created_at ASC LIMIT 1`);
  return any ? mapRow(any) : null;
}

export async function getDefaultWorkstationForOwner(ownerUserId: string): Promise<Workstation | null> {
  const row = await queryOne(
    `SELECT ${COLUMNS} FROM workstations WHERE owner_user_id = ? AND is_default = 1 ORDER BY created_at ASC LIMIT 1`,
    [ownerUserId],
  );
  if (row) return mapRow(row);
  const any = await queryOne(
    `SELECT ${COLUMNS} FROM workstations WHERE owner_user_id = ? ORDER BY created_at ASC LIMIT 1`,
    [ownerUserId],
  );
  return any ? mapRow(any) : null;
}

/**
 * Only returns the agent token hash when the owning user is active so a suspended user's PC-Agent
 * cannot reconnect while ws.ts still executes a constant-time Argon2id check against DUMMY_HASH.
 */
export async function getAgentTokenHash(id: string): Promise<string | null> {
  const row = await queryOne<{ agent_token_hash: string }>(
    `SELECT w.agent_token_hash
       FROM workstations w
       INNER JOIN admin_users u ON u.id = w.owner_user_id
      WHERE w.id = ? AND u.is_active = 1`,
    [id],
  );
  return row?.agent_token_hash ?? null;
}

export async function setWorkstationStatus(
  id: string,
  status: WorkstationStatus,
  at: Date = new Date(),
): Promise<void> {
  await execute("UPDATE workstations SET status = ?, last_seen_at = ? WHERE id = ?", [
    status,
    toMysqlDate(at),
    id,
  ]);
}

export async function touchLastSeen(id: string, at: Date = new Date()): Promise<void> {
  await execute("UPDATE workstations SET last_seen_at = ? WHERE id = ?", [toMysqlDate(at), id]);
}

/** workstations column widths (migrations.ts): MySQL 8 strict mode throws ER_DATA_TOO_LONG, it never truncates (AUD-M12). */
const META_WIDTH = { hostname: 255, osPlatform: 64, arch: 32, agentVersion: 32 } as const;

function clampColumn(value: string, width: number): string {
  return value.length > width ? value.slice(0, width) : value;
}

export interface WorkstationMeta {
  hostname: string;
  osPlatform: string;
  arch: string;
  agentVersion: string | null;
}

/** Persists the hello metadata, so the console, get_workspace_info and the review prompt stop showing "unknown" (AUD-H15c). */
export async function setWorkstationMeta(id: string, meta: WorkstationMeta): Promise<void> {
  await execute("UPDATE workstations SET hostname = ?, os_platform = ?, arch = ?, agent_version = ? WHERE id = ?", [
    clampColumn(meta.hostname, META_WIDTH.hostname),
    clampColumn(meta.osPlatform, META_WIDTH.osPlatform),
    clampColumn(meta.arch, META_WIDTH.arch),
    meta.agentVersion === null ? null : clampColumn(meta.agentVersion, META_WIDTH.agentVersion),
    id,
  ]);
}

/**
 * Appends a skills root for `add_skill` with registerDirectory, idempotently. One statement on
 * purpose: a read-then-update loses one of two concurrent directories, and JSON_CONTAINS does an
 * exact match (JSON_SEARCH would treat `_` and `%` in a path as wildcards). COALESCE handles the
 * JSON NULL column from migration 005.
 *
 * AUD-V15-C03: JSON_QUOTE(?) is needed ONLY for JSON_CONTAINS (whose candidate must be valid JSON);
 * JSON_ARRAY_APPEND already JSON-encodes SQL scalar strings, so wrapping its value in JSON_QUOTE(?)
 * double-encoded paths as `"\"/path\""` and broke both idempotency and console validation.
 */
export async function addWorkstationLocalSkillsDir(
  workstationId: string,
  dir: string,
  ownerUserId?: string,
): Promise<void> {
  const ownerClause = ownerUserId !== undefined ? " AND owner_user_id = ?" : "";
  // Enforce MAX_SKILL_DIRECTORIES atomically inside the SQL WHERE predicate so concurrent
  // registrations cannot grow local_skills_dirs past the 50-directory cap (AUD-V20-L14).
  await execute(
    `UPDATE workstations
        SET local_skills_dirs = IF(
              JSON_CONTAINS(COALESCE(local_skills_dirs, JSON_ARRAY()), JSON_QUOTE(?)),
              COALESCE(local_skills_dirs, JSON_ARRAY()),
              JSON_ARRAY_APPEND(COALESCE(local_skills_dirs, JSON_ARRAY()), '$', ?)
            )
      WHERE id = ?${ownerClause}
        AND JSON_LENGTH(COALESCE(local_skills_dirs, JSON_ARRAY())) < ${MAX_SKILL_DIRECTORIES}`,
    ownerUserId !== undefined ? [dir, dir, workstationId, ownerUserId] : [dir, dir, workstationId],
  );
}

/**
 * Atomically appends a local MCP root for `add_mcp` with registerDirectory, mirroring
 * `addWorkstationLocalSkillsDir` (AUD-V15-C03 safe JSON_QUOTE / JSON_ARRAY_APPEND form).
 */
export async function addWorkstationLocalMcpsDir(
  workstationId: string,
  dir: string,
  ownerUserId?: string,
): Promise<void> {
  const ownerClause = ownerUserId !== undefined ? " AND owner_user_id = ?" : "";
  await execute(
    `UPDATE workstations
        SET local_mcps_dirs = IF(
              JSON_CONTAINS(COALESCE(local_mcps_dirs, JSON_ARRAY()), JSON_QUOTE(?)),
              COALESCE(local_mcps_dirs, JSON_ARRAY()),
              JSON_ARRAY_APPEND(COALESCE(local_mcps_dirs, JSON_ARRAY()), '$', ?)
            )
      WHERE id = ?${ownerClause}
        AND JSON_LENGTH(COALESCE(local_mcps_dirs, JSON_ARRAY())) < ${MAX_MCP_DIRECTORIES}`,
    ownerUserId !== undefined ? [dir, dir, workstationId, ownerUserId] : [dir, dir, workstationId],
  );
}

/** Replaces a workstation's local MCP roots strictly within its owner tenant. */
export async function updateWorkstationLocalMcpsDirs(
  id: string,
  ownerUserId: string,
  dirs: string[],
): Promise<boolean> {
  const result = await execute(
    `UPDATE workstations SET local_mcps_dirs = ?, updated_at = ? WHERE id = ? AND owner_user_id = ?`,
    [JSON.stringify(dirs), toMysqlDate(new Date()), id, ownerUserId],
  );
  return result.affectedRows === 1;
}

/** A relay restart means every socket is gone: no row may still claim to be online (AUD-H15d). */
export async function resetOnlineWorkstations(): Promise<number> {
  const result = await execute("UPDATE workstations SET status = 'offline' WHERE status = 'online'");
  return result.affectedRows;
}

export function toAgentConfig(workstation: Workstation): AgentConfig {
  return {
    id: workstation.id,
    activeFolder: workstation.activeFolder,
    allowedDirectories: workstation.allowedDirectories,
    localSkillsDirs: workstation.localSkillsDirs,
    localMcpsDirs: workstation.localMcpsDirs,
    blockedCommands: workstation.blockedCommands,
    blockedCommandsEnabled: workstation.blockedCommandsEnabled,
    directoryScopeEnabled: workstation.directoryScopeEnabled !== false,
    symlinkGuardEnabled: workstation.symlinkGuardEnabled !== false,
    secretFileFilterEnabled: workstation.secretFileFilterEnabled !== false,
    childEnvSanitizationEnabled: workstation.childEnvSanitizationEnabled !== false,
    shellPreference: workstation.shellPreference,
    permissionMode: workstation.permissionMode,
  };
}
