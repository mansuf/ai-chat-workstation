/** Workstation registry, scoped-path config, token rotation and live folder browsing. */
import {
  DEFAULT_BLOCKED_COMMANDS,
  PathScopeError,
  RELAY_INTERNAL_PATHS,
  UUID_PATTERN,
  assertAllowedDirectory,
  execute,
  parseJsonColumn,
  query,
  queryOne,
  toIso,
  toMysqlDate,
  validateMcpDirectories,
  validateSkillsDirectory,
  withTransaction,
  type BrowseRequest,
  type ConfigPushRequest,
  type ConfigSyncStatus,
  type LiveWorkstation,
  type PermissionMode,
  type ResolvedShell,
  type ShellKind,
  type ShellPreference,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, json, parseBody, type Ctx } from "../http.ts";
import { hashSecretOrBusy } from "../auth/password.ts";
import { FULL_ACCESS_PHRASE, isInsideDirectory, randomToken, validateFullAccessAck } from "../helpers.ts";
import { adminEnv } from "../env.ts";
import { RelayError, relayCall, relayClient } from "../relay-client.ts";

export interface WorkstationRow {
  id: string;
  owner_user_id: string;
  name: string;
  hostname: string;
  os_platform: string;
  arch: string;
  agent_version: string | null;
  status: "online" | "offline";
  last_seen_at: string | null;
  active_folder: string | null;
  allowed_directories: unknown;
  local_skills_dirs: unknown;
  local_mcps_dirs: unknown;
  blocked_commands: unknown;
  blocked_commands_enabled?: number | boolean | null;
  directory_scope_enabled?: number | boolean | null;
  symlink_guard_enabled?: number | boolean | null;
  secret_file_filter_enabled?: number | boolean | null;
  child_env_sanitization_enabled?: number | boolean | null;
  shell_preference: unknown;
  permission_mode: PermissionMode | null;
  full_access_acknowledged_at: string | null;
  is_default: number;
  created_at: string;
  updated_at: string;
}

const WORKSTATION_COLUMNS = `id, owner_user_id, name, hostname, os_platform, arch, agent_version, status, last_seen_at, active_folder,
  allowed_directories, local_skills_dirs, local_mcps_dirs, blocked_commands, blocked_commands_enabled,
  directory_scope_enabled, symlink_guard_enabled, secret_file_filter_enabled, child_env_sanitization_enabled,
  shell_preference, permission_mode, full_access_acknowledged_at,
  is_default, created_at, updated_at`;

export function mapWorkstation(row: WorkstationRow): Workstation {
  return {
    id: row.id.trim().toLowerCase(),
    ownerUserId: row.owner_user_id ?? "",
    name: row.name,
    hostname: row.hostname,
    osPlatform: row.os_platform,
    arch: row.arch,
    agentVersion: row.agent_version,
    status: row.status,
    lastSeenAt: toIso(row.last_seen_at),
    activeFolder: row.active_folder,
    allowedDirectories: parseJsonColumn<string[]>(row.allowed_directories, []),
    localSkillsDirs: parseJsonColumn<string[]>(row.local_skills_dirs, []),
    localMcpsDirs: parseJsonColumn<string[]>(row.local_mcps_dirs, []),
    blockedCommands: parseJsonColumn<string[]>(row.blocked_commands, DEFAULT_BLOCKED_COMMANDS),
    blockedCommandsEnabled:
      row.blocked_commands_enabled === undefined || row.blocked_commands_enabled === null
        ? true
        : Number(row.blocked_commands_enabled) !== 0 && row.blocked_commands_enabled !== false,
    directoryScopeEnabled:
      row.directory_scope_enabled === undefined || row.directory_scope_enabled === null
        ? true
        : Number(row.directory_scope_enabled) !== 0 && row.directory_scope_enabled !== false,
    symlinkGuardEnabled:
      row.symlink_guard_enabled === undefined || row.symlink_guard_enabled === null
        ? true
        : Number(row.symlink_guard_enabled) !== 0 && row.symlink_guard_enabled !== false,
    secretFileFilterEnabled:
      row.secret_file_filter_enabled === undefined || row.secret_file_filter_enabled === null
        ? true
        : Number(row.secret_file_filter_enabled) !== 0 && row.secret_file_filter_enabled !== false,
    childEnvSanitizationEnabled:
      row.child_env_sanitization_enabled === undefined || row.child_env_sanitization_enabled === null
        ? true
        : Number(row.child_env_sanitization_enabled) !== 0 && row.child_env_sanitization_enabled !== false,
    shellPreference: parseJsonColumn<ShellPreference>(row.shell_preference, initialShellPreference()),
    permissionMode: row.permission_mode ?? "request_review",
    fullAccessAcknowledgedAt: toIso(row.full_access_acknowledged_at),
    isDefault: Boolean(row.is_default),
    createdAt: toIso(row.created_at) ?? "",
    updatedAt: toIso(row.updated_at) ?? "",
  };
}

/** Validates `:id` as a canonical UUID before touching MySQL or the relay hub (AUD-V20-L03). */
export function validateWorkstationId(raw: string | undefined): string {
  const trimmed = raw?.trim() ?? "";
  if (!UUID_PATTERN.test(trimmed)) {
    throw new ApiError(400, "invalid_workstation_id", "workstation id must be a valid UUID");
  }
  return trimmed.toLowerCase();
}

async function loadWorkstation(id: string, ownerUserId: string): Promise<Workstation | null> {
  const row = await queryOne<WorkstationRow>(
    `SELECT ${WORKSTATION_COLUMNS} FROM workstations WHERE id = ? AND owner_user_id = ? LIMIT 1`,
    [id, ownerUserId],
  );
  return row ? mapWorkstation(row) : null;
}

/**
 * Verifies workstation ownership and returns the canonical lowercase DB UUID so case-insensitive
 * MySQL lookups can never mismatch case-sensitive in-memory relay hub keys (AUD-V20-L03).
 */
export async function assertOwnedWorkstation(id: string, ownerUserId: string): Promise<string> {
  const normalizedId = validateWorkstationId(id);
  const row = await queryOne<{ id: string }>(
    "SELECT id FROM workstations WHERE id = ? AND owner_user_id = ? LIMIT 1",
    [normalizedId, ownerUserId],
  );
  if (!row) throw new ApiError(404, "not_found", "workstation not found");
  return row.id.trim().toLowerCase();
}

/** Backslashes only: the UNC root ("\\") and the drive root ("\") name no folder at all. */
const BACKSLASH_ROOT = /^\\+$/;

/**
 * Delegates directly to shared's `assertAllowedDirectory` (which already permits foreign Windows
 * paths on Linux while rejecting NUL bytes, Win32 device namespaces `\\?\`/`\\.\`/`//?\`, and NTFS
 * Alternate Data Streams like `C:\work\dir:hidden`; AUD-M09, AUD-V20-L01).
 */
export function checkAbsoluteDirectory(dir: string): string {
  // win32's path.isAbsolute calls "\\" and "\" absolute, so the guard alone would let them through.
  if (BACKSLASH_ROOT.test(dir)) {
    throw new PathScopeError("invalid_path", "allowed directory must name a folder, not a filesystem root");
  }
  return assertAllowedDirectory(dir);
}

function validateAllowedDirectories(dirs: string[]): string[] {
  return dirs.map(checkAbsoluteDirectory);
}

/**
 * AUD-NEW-L01: shape comes from shared's `validateSkillsDirectory` — the single rule the relay's MCP
 * path and this console already apply — and containment is the extra gate the API owes the operator:
 * an entry outside `allowedDirectories` is a root the agent would silently drop, so / or C:\ used to
 * be saved and then quietly ignored forever.
 */
export function validateLocalSkillsDirs(
  directories: string[],
  allowedDirectories: string[],
  directoryScopeEnabled = true,
): string[] {
  return directories.map((directory) => {
    let validated: string;
    try {
      validated = validateSkillsDirectory(directory);
    } catch (err) {
      throw new ApiError(422, "invalid_skills_directory", err instanceof Error ? err.message : String(err));
    }
    if (directoryScopeEnabled && !allowedDirectories.some((allowed) => isInsideDirectory(validated, allowed))) {
      // The console renders this verbatim: without the allowed set the operator sees a refusal with
      // no way to tell which directory would have been accepted instead.
      throw new ApiError(
        422,
        "skills_directory_outside_allowed",
        `localSkillsDirs entry ${validated} must be inside one of the allowed directories (${allowedDirectories.join(", ") || "none configured"})`,
      );
    }
    return validated;
  });
}

/**
 * Mirrors `validateLocalSkillsDirs`: shape comes from shared's `validateMcpDirectories`, and every
 * entry must resolve inside `allowedDirectories` (when directory scope is enabled) so the agent never
 * silently drops an unreachable root.
 */
export function validateLocalMcpsDirs(
  directories: string[],
  allowedDirectories: string[],
  directoryScopeEnabled = true,
): string[] {
  let validatedList: string[];
  try {
    validatedList = validateMcpDirectories(directories);
  } catch (err) {
    throw new ApiError(422, "invalid_mcps_directory", err instanceof Error ? err.message : String(err));
  }
  if (directoryScopeEnabled) {
    for (const validated of validatedList) {
      if (!allowedDirectories.some((allowed) => isInsideDirectory(validated, allowed))) {
        throw new ApiError(
          422,
          "mcps_directory_outside_allowed",
          `localMcpsDirs entry ${validated} must be inside one of the allowed directories (${allowedDirectories.join(", ") || "none configured"})`,
        );
      }
    }
  }
  return validatedList;
}

function validateBlockedCommands(patterns: string[]): string[] {
  for (const pattern of patterns) {
    try {
      new RegExp(pattern, "i");
    } catch {
      throw new ApiError(422, "invalid_pattern", `blocked command pattern is not a valid regular expression: ${pattern}`);
    }
  }
  return patterns;
}

export const shellSchema = z
  .object({
    shell: z.enum(["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh", "custom"]),
    customPath: z.string().trim().max(1024).optional(),
    args: z.array(z.string().max(200)).max(20).optional(),
  })
  // { shell: "custom" } with no customPath is the agent-side automatic form (AUD-NEW-M06); a blank
  // path is still the operator typing a broken custom shell, so it keeps the message.
  .refine((value) => value.shell !== "custom" || value.customPath !== "", {
    message: "customPath is required when shell is custom",
  });

const createSchema = z.object({ name: z.string().trim().min(1).max(128) });

export const patchSchema = z.object({
  name: z.string().trim().min(1).max(128).optional(),
  activeFolder: z.string().trim().max(1024).nullable().optional(),
  allowedDirectories: z.array(z.string().trim().min(1).max(1024)).max(50).optional(),
  localSkillsDirs: z.array(z.string().trim().min(1).max(1024)).max(50).optional(),
  localMcpsDirs: z.array(z.string().trim().min(1).max(1024)).max(50).optional(),
  blockedCommands: z.array(z.string().trim().min(1).max(500)).max(500).optional(),
  blockedCommandsEnabled: z.boolean().optional(),
  directoryScopeEnabled: z.boolean().optional(),
  symlinkGuardEnabled: z.boolean().optional(),
  secretFileFilterEnabled: z.boolean().optional(),
  childEnvSanitizationEnabled: z.boolean().optional(),
  shellPreference: shellSchema.optional(),
  permissionMode: z.enum(["request_review", "auto", "full_access"]).optional(),
  isDefault: z.boolean().optional(),
  acknowledge: z.string().max(64).optional(),
  iUnderstand: z.boolean().optional(),
});

/**
 * AUD-NEW-M06: a platform-neutral "no preference". The old default derived from process.platform of
 * this container, which is always linux in Docker, so every new workstation — Windows ones included —
 * was stored as { shell: "bash" } and the agent silently fell back to PowerShell 5.1.
 *
 * "custom" without a customPath is what the contract calls "no preference": the relay's
 * parseAgentConfig accepts it (it is a SHELL_KINDS member), and pc-agent's resolveShell cannot satisfy
 * it (candidate() returns null for custom without customPath), so the agent resolves its own platform
 * default and reports it back as resolvedShell{ fallback: true }. An operator's explicit choice
 * overwrites the column through PATCH and always wins.
 */
export const AUTO_SHELL_PREFERENCE: ShellPreference = { shell: "custom" };

/** A copy per row, so one stored preference can never be mutated through another. */
export function initialShellPreference(): ShellPreference {
  return { ...AUTO_SHELL_PREFERENCE };
}

/**
 * The relay answers a config push with what it managed to do, and the console renders that as a
 * "saved but not applied" badge (v1.5.0 Item 7). A legacy relay sends only `{ delivered: true }`, so
 * a missing `acknowledged` or `localSkillsDirs` must not read as a failure: no acknowledgement simply
 * means the agent never confirmed, and the roots we asked for stand in for the ones it reports.
 */
export function configSyncStatusFrom(
  data: unknown,
  fallbackDirs: string[],
  fallbackMcpDirs?: string[],
): ConfigSyncStatus {
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    return {
      delivered: false,
      acknowledged: false,
      reason: "relay returned an unexpected config sync status",
      localSkillsDirs: fallbackDirs,
      ...(fallbackMcpDirs !== undefined ? { localMcpsDirs: fallbackMcpDirs } : {}),
    };
  }
  const record = data as Record<string, unknown>;
  const delivered = record.delivered !== false;
  const rawDirs = record.localSkillsDirs;
  const localSkillsDirs =
    Array.isArray(rawDirs) && rawDirs.every((entry) => typeof entry === "string") ? (rawDirs as string[]) : fallbackDirs;
  const rawMcpDirs = record.localMcpsDirs;
  const localMcpsDirs =
    Array.isArray(rawMcpDirs) && rawMcpDirs.every((entry) => typeof entry === "string")
      ? (rawMcpDirs as string[])
      : fallbackMcpDirs;
  const status: ConfigSyncStatus = {
    delivered,
    acknowledged: record.acknowledged === true,
    localSkillsDirs,
    ...(localMcpsDirs !== undefined ? { localMcpsDirs } : {}),
  };
  if (!delivered) {
    status.reason =
      typeof record.reason === "string" && record.reason !== ""
        ? record.reason
        : "relay reported the config was not delivered";
  }
  return status;
}

/**
 * Best effort: the DB stays the source of truth, a relay hiccup must not fail the admin write. The
 * status is returned, never thrown, so an offline agent is a badge and not a failed save.
 */
export async function pushConfig(workstation: Workstation, call: RelayCaller = relayCall): Promise<ConfigSyncStatus> {
  const payload: ConfigPushRequest = {
    config: {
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
    },
  };
  try {
    return configSyncStatusFrom(
      await call("POST", RELAY_INTERNAL_PATHS.workstationConfig(workstation.id), payload),
      workstation.localSkillsDirs,
      workstation.localMcpsDirs,
    );
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    console.warn(`[admin] config push failed for ${workstation.id}: ${reason}`);
    return {
      delivered: false,
      acknowledged: false,
      reason,
      localSkillsDirs: workstation.localSkillsDirs,
      localMcpsDirs: workstation.localMcpsDirs,
    };
  }
}

export interface WorkstationView extends Workstation {
  online: boolean;
  resolvedShell?: ResolvedShell | null;
}

/** Membership check for the frozen ShellKind union: shared owns the type, never a runtime list. */
const SHELL_KINDS = new Set<string>(["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh", "custom"]);

/**
 * The shell the agent actually resolved is an additive runtime field on the relay's live entry: the
 * shared LiveWorkstation type does not declare it, this package may not edit that type, so it is read
 * defensively — an older relay yields null and the console falls back to the stored preference.
 */
function resolvedShellOf(entry: unknown): ResolvedShell | null {
  if (!entry || typeof entry !== "object") return null;
  const raw = (entry as Record<string, unknown>).resolvedShell;
  if (!raw || typeof raw !== "object") return null;
  const candidate = raw as Record<string, unknown>;
  if (typeof candidate.kind !== "string" || !SHELL_KINDS.has(candidate.kind)) return null;
  if (typeof candidate.executable !== "string") return null;
  if (typeof candidate.fallback !== "boolean") return null;
  return { kind: candidate.kind as ShellKind, executable: candidate.executable, fallback: candidate.fallback };
}

/**
 * The relay is the only process that knows who is connected right now; the `status` column goes
 * stale after a relay restart or crash (AUD-M17). When the relay answers, its live list decides;
 * when it is unreachable, `live` is null and the database stays the fallback.
 */
export function reconcileWorkstations(rows: Workstation[], live: readonly LiveWorkstation[] | null): WorkstationView[] {
  if (live === null) return rows.map((workstation) => ({ ...workstation, online: workstation.status === "online" }));
  const connected = new Map(live.map((entry) => [entry.workstationId.trim().toLowerCase(), entry]));
  return rows.map((workstation) => {
    const connection = connected.get(workstation.id.trim().toLowerCase());
    const ownerMatches =
      connection !== undefined &&
      (!connection.ownerUserId ||
        !workstation.ownerUserId ||
        connection.ownerUserId.trim().toLowerCase() === workstation.ownerUserId.trim().toLowerCase());
    return ownerMatches
      ? {
          ...workstation,
          online: true,
          status: "online",
          lastSeenAt: connection.lastSeenAt,
          resolvedShell: resolvedShellOf(connection),
        }
      : { ...workstation, online: false, status: "offline" };
  });
}

/** Never throws: a list page must render from the database when the relay is down or unconfigured. */
async function liveWorkstations(ownerUserId: string): Promise<LiveWorkstation[] | null> {
  try {
    return await relayClient.listLiveWorkstations(ownerUserId, relayCall);
  } catch (err) {
    console.warn(`[admin] live workstation lookup failed, using the database: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

export async function listOwnedWorkstations(ownerUserId: string): Promise<WorkstationView[]> {
  const rows = await query<WorkstationRow>(
    `SELECT ${WORKSTATION_COLUMNS} FROM workstations WHERE owner_user_id = ? ORDER BY is_default DESC, name ASC`,
    [ownerUserId],
  );
  return reconcileWorkstations(rows.map(mapWorkstation), await liveWorkstations(ownerUserId));
}

export async function listWorkstations(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  return json({ workstations: await listOwnedWorkstations(session.userId) });
}

export async function createWorkstation(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const body = await parseBody(ctx, createSchema);
  const id = crypto.randomUUID();
  const agentToken = randomToken(32);
  // Hash outside the transaction so InnoDB row locks are never held across Argon2id (AUD-V20-M04).
  const agentTokenHash = await hashSecretOrBusy(agentToken);
  const now = toMysqlDate(new Date());

  // Default workstation selection is atomic per user inside one transaction so concurrent creates
  // can never produce two default workstations (AUD-V20-L16).
  await withTransaction(async (conn) => {
    await conn.execute("SELECT id FROM admin_users WHERE id = ? LIMIT 1 FOR UPDATE", [session.userId] as never);
    const [existingDefaults] = (await conn.execute(
      "SELECT id FROM workstations WHERE owner_user_id = ? AND is_default = 1 LIMIT 1",
      [session.userId] as never,
    )) as [unknown, unknown];
    const isDefault = Array.isArray(existingDefaults) && existingDefaults.length > 0 ? 0 : 1;

    await conn.execute(
      `INSERT INTO workstations
         (id, owner_user_id, name, hostname, os_platform, arch, agent_token_hash, status, allowed_directories,
          local_skills_dirs, local_mcps_dirs, blocked_commands, blocked_commands_enabled,
          directory_scope_enabled, symlink_guard_enabled, secret_file_filter_enabled, child_env_sanitization_enabled,
          shell_preference, permission_mode, is_default, created_at, updated_at)
       VALUES (?, ?, ?, '', 'unknown', 'unknown', ?, 'offline', ?, ?, ?, ?, 1, 1, 1, 1, 1, ?, 'request_review', ?, ?, ?)`,
      [
        id,
        session.userId,
        body.name,
        agentTokenHash,
        JSON.stringify([]),
        JSON.stringify([]),
        JSON.stringify([]),
        JSON.stringify(DEFAULT_BLOCKED_COMMANDS),
        JSON.stringify(initialShellPreference()),
        isDefault,
        now,
        now,
      ] as never,
    );
  });

  const workstation = await loadWorkstation(id, session.userId);
  if (!workstation) throw new ApiError(500, "create_failed", "workstation was not persisted");
  const relayUrl = adminEnv().relayAgentUrl;
  return json({
    workstation,
    agentToken,
    envTemplate: { relayUrl, workstationId: id, agentToken },
    startScripts: {
      windows: `$env:RELAY_URL='${relayUrl}'; $env:WORKSTATION_ID='${id}'; $env:AGENT_TOKEN='${agentToken}'; bunx @mansuf/ai-chat-workstation-agent`,
      unix: `RELAY_URL='${relayUrl}' WORKSTATION_ID='${id}' AGENT_TOKEN='${agentToken}' bunx @mansuf/ai-chat-workstation-agent`,
    },
  });
}

export async function updateWorkstation(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const requestedId = validateWorkstationId(ctx.params.id);
  const body = await parseBody(ctx, patchSchema);

  const existingRow = await queryOne<WorkstationRow>(
    `SELECT ${WORKSTATION_COLUMNS} FROM workstations WHERE id = ? AND owner_user_id = ? LIMIT 1`,
    [requestedId, session.userId],
  );
  if (!existingRow) throw new ApiError(404, "not_found", "workstation not found");
  const existing = mapWorkstation(existingRow);
  const canonicalId = existing.id;

  const directoryScopeEnabled = body.directoryScopeEnabled ?? existing.directoryScopeEnabled !== false;
  const allowedDirectories = body.allowedDirectories
    ? validateAllowedDirectories(body.allowedDirectories)
    : existing.allowedDirectories;
  const localSkillsDirs = body.localSkillsDirs
    ? validateLocalSkillsDirs(body.localSkillsDirs, allowedDirectories, directoryScopeEnabled)
    : existing.localSkillsDirs;
  const localMcpsDirs = body.localMcpsDirs
    ? validateLocalMcpsDirs(body.localMcpsDirs, allowedDirectories, directoryScopeEnabled)
    : existing.localMcpsDirs;
  // A new allowed set (or re-enabling directoryScopeEnabled) can orphan a stored skills or MCP root,
  // so stored lists are re-checked even when the caller did not resend them: the PATCH fails loudly
  // instead of committing unreachable roots.
  const scopeTightened = body.allowedDirectories !== undefined || body.directoryScopeEnabled === true;
  if (scopeTightened && body.localSkillsDirs === undefined) {
    validateLocalSkillsDirs(existing.localSkillsDirs, allowedDirectories, directoryScopeEnabled);
  }
  if (scopeTightened && body.localMcpsDirs === undefined) {
    validateLocalMcpsDirs(existing.localMcpsDirs, allowedDirectories, directoryScopeEnabled);
  }
  const requestedFolder = body.activeFolder === undefined ? existing.activeFolder : body.activeFolder;
  const activeFolder = requestedFolder && requestedFolder.trim() !== "" ? checkAbsoluteDirectory(requestedFolder) : null;

  if (directoryScopeEnabled && activeFolder && !allowedDirectories.some((dir) => isInsideDirectory(activeFolder, dir))) {
    throw new ApiError(422, "active_folder_outside_allowed", "activeFolder must be inside one of the allowed directories");
  }

  const permissionMode: PermissionMode = body.permissionMode ?? existing.permissionMode;
  if (permissionMode !== "request_review" && !activeFolder) {
    throw new ApiError(422, "active_folder_required", "activeFolder is required unless permissionMode is request_review");
  }

  const enablingFullAccess = body.permissionMode === "full_access";
  if (enablingFullAccess && !validateFullAccessAck(body)) {
    throw new ApiError(
      428,
      "full_access_not_acknowledged",
      `send {"acknowledge":"${FULL_ACCESS_PHRASE}","iUnderstand":true} to enable full access`,
    );
  }

  const now = toMysqlDate(new Date());
  const sets: string[] = [];
  const params: unknown[] = [];
  const assign = (column: string, value: unknown): void => {
    sets.push(`${column} = ?`);
    params.push(value);
  };

  if (body.name !== undefined) assign("name", body.name);
  if (body.activeFolder !== undefined) assign("active_folder", activeFolder);
  if (body.allowedDirectories !== undefined) assign("allowed_directories", JSON.stringify(allowedDirectories));
  if (body.localSkillsDirs !== undefined) assign("local_skills_dirs", JSON.stringify(localSkillsDirs));
  if (body.localMcpsDirs !== undefined) assign("local_mcps_dirs", JSON.stringify(localMcpsDirs));
  if (body.blockedCommands !== undefined) assign("blocked_commands", JSON.stringify(validateBlockedCommands(body.blockedCommands)));
  if (body.blockedCommandsEnabled !== undefined) assign("blocked_commands_enabled", body.blockedCommandsEnabled ? 1 : 0);
  if (body.directoryScopeEnabled !== undefined) assign("directory_scope_enabled", body.directoryScopeEnabled ? 1 : 0);
  if (body.symlinkGuardEnabled !== undefined) assign("symlink_guard_enabled", body.symlinkGuardEnabled ? 1 : 0);
  if (body.secretFileFilterEnabled !== undefined) assign("secret_file_filter_enabled", body.secretFileFilterEnabled ? 1 : 0);
  if (body.childEnvSanitizationEnabled !== undefined) assign("child_env_sanitization_enabled", body.childEnvSanitizationEnabled ? 1 : 0);
  if (body.shellPreference !== undefined) assign("shell_preference", JSON.stringify(body.shellPreference));
  if (body.permissionMode !== undefined) assign("permission_mode", permissionMode);
  if (enablingFullAccess) assign("full_access_acknowledged_at", now);
  if (body.isDefault !== undefined) assign("is_default", body.isDefault ? 1 : 0);
  assign("updated_at", now);

  if (body.isDefault === true) {
    await withTransaction(async (conn) => {
      await conn.execute("SELECT id FROM admin_users WHERE id = ? LIMIT 1 FOR UPDATE", [session.userId] as never);
      await conn.execute("UPDATE workstations SET is_default = 0 WHERE owner_user_id = ?", [session.userId] as never);
      await conn.execute(
        `UPDATE workstations SET ${sets.join(", ")} WHERE id = ? AND owner_user_id = ?`,
        [...params, canonicalId, session.userId] as never,
      );
    });
  } else {
    await execute(`UPDATE workstations SET ${sets.join(", ")} WHERE id = ? AND owner_user_id = ?`, [
      ...params,
      canonicalId,
      session.userId,
    ]);
  }

  const workstation = await loadWorkstation(canonicalId, session.userId);
  if (!workstation) throw new ApiError(404, "not_found", "workstation not found");
  // The row is saved; sync only reports whether the agent got it, so the console can say "saved but
  // not applied" instead of a generic success.
  const sync = await pushConfig(workstation);
  return json({ workstation, sync });
}

/**
 * The console's explicit Retry-sync button. A DB row nobody has applied is a normal state (the agent
 * is a manually started process), so an unreachable agent answers 200 with delivered: false.
 */
export async function syncWorkstationConfig(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const requestedId = validateWorkstationId(ctx.params.id);
  const workstation = await loadWorkstation(requestedId, session.userId);
  if (!workstation) throw new ApiError(404, "not_found", "workstation not found");
  const sync = await pushConfig(workstation);
  return json({ workstation, sync });
}

export type RelayCaller = (method: string, path: string, body?: unknown) => Promise<unknown>;

/**
 * The console's confirmation promises that the connected agent is disconnected, so the relay is told
 * to drop the socket after a rotation (AUD-H06). A relay that answers 409 (nothing connected) or does
 * not answer at all is not a rotation failure, but 401/403 is our shared secret being wrong: that is
 * rethrown so api.ts maps it to a 502 instead of hiding a broken internal channel.
 *
 * The caller is injectable because this is the only part of the rotation that can be exercised
 * without MySQL.
 */
export async function disconnectAgentAfterRotation(id: string, call: RelayCaller = relayCall): Promise<boolean> {
  try {
    await call("POST", RELAY_INTERNAL_PATHS.workstationDisconnect(id), {});
    return true;
  } catch (err) {
    if (err instanceof RelayError && (err.status === 401 || err.status === 403)) throw err;
    console.warn(`[admin] agent disconnect after rotation failed for ${id}: ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
}

export async function rotateAgentToken(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const canonicalId = await assertOwnedWorkstation(ctx.params.id ?? "", session.userId);
  const agentToken = randomToken(32);
  const agentTokenHash = await hashSecretOrBusy(agentToken);
  await execute("UPDATE workstations SET agent_token_hash = ?, updated_at = ? WHERE id = ? AND owner_user_id = ?", [
    agentTokenHash,
    toMysqlDate(new Date()),
    canonicalId,
    session.userId,
  ]);
  // The hash is committed first: the old token is already dead even when the disconnect fails.
  const disconnected = await disconnectAgentAfterRotation(canonicalId);
  return json({ agentToken, disconnected });
}

export async function setDefaultWorkstation(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const canonicalId = await assertOwnedWorkstation(ctx.params.id ?? "", session.userId);
  const now = toMysqlDate(new Date());
  await withTransaction(async (conn) => {
    await conn.execute("SELECT id FROM admin_users WHERE id = ? LIMIT 1 FOR UPDATE", [session.userId] as never);
    await conn.execute("UPDATE workstations SET is_default = 0 WHERE owner_user_id = ?", [session.userId] as never);
    await conn.execute(
      "UPDATE workstations SET is_default = 1, updated_at = ? WHERE id = ? AND owner_user_id = ?",
      [now, canonicalId, session.userId] as never,
    );
  });
  const workstation = await loadWorkstation(canonicalId, session.userId);
  if (workstation) await pushConfig(workstation);
  return json({ ok: true });
}

export async function deleteWorkstation(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const canonicalId = await assertOwnedWorkstation(ctx.params.id ?? "", session.userId);
  await execute("DELETE FROM workstations WHERE id = ? AND owner_user_id = ?", [canonicalId, session.userId]);
  try {
    await relayClient.disconnectWorkstation(canonicalId, relayCall);
  } catch (err) {
    console.warn(`[admin] disconnect after delete failed for ${canonicalId}: ${err instanceof Error ? err.message : String(err)}`);
  }
  return json({ ok: true });
}

export async function browseWorkstation(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const canonicalId = await assertOwnedWorkstation(ctx.params.id ?? "", session.userId);
  const requestedPath = ctx.url.searchParams.get("path")?.trim() ?? "";
  const payload: BrowseRequest = requestedPath === "" ? {} : { path: requestedPath };
  const data = await relayClient.browseWorkstation(canonicalId, payload, relayCall);
  // Tolerate a relay that returns either { listing } or the listing itself.
  const listing =
    data && typeof data === "object" && "listing" in (data as Record<string, unknown>)
      ? (data as Record<string, unknown>).listing
      : data;
  return json({ listing });
}
