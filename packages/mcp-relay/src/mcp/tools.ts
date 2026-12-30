/**
 * MCP tool surface (Code Mode / PTC + Skills + Local/Global MCPs).
 * Thin tenant-scoped adapters over the permission pipelines, per-user relay stores, and PC-Agent RPCs.
 *
 * HARD SECURITY INVARIANT 14: every DB query, live hub lookup, global skill, global MCP, approval,
 * and audit record is strictly scoped to `ctx.ownerUserId`.
 * HARD SECURITY INVARIANT 15: the relay NEVER spawns, imports, evaluates, or connects to any MCP
 * server. For global MCP runtime calls, the relay only packages the stored bundle and sends it over
 * WSS to the user's connected PC-Agent.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type {
  ConfigApplyParams,
  ExecuteCodeResult,
  LiveWorkstation,
  McpBundle,
  McpManifest,
  McpScope,
  McpSummary,
  McpToolsCallParams,
  McpToolsListParams,
  McpTransport,
  McpsAddParams,
  McpsListParams,
  McpsReadParams,
  McpsRemoveParams,
  McpsUpdateParams,
  ProcListParams,
  SkillSummary,
  SkillsAddParams,
  SkillsListParams,
  SkillsReadParams,
  SkillsRemoveParams,
  SkillsUpdateParams,
  UserStorageLimits,
  Workstation,
  WorkspaceInfo,
} from "@ai-chat-workstation/shared";
import {
  DEFAULT_SANDBOX_TIMEOUT_MS,
  MAX_MCP_DIRECTORY_CHARS,
  MAX_MCP_FILES,
  MAX_SANDBOX_TIMEOUT_MS,
  MAX_SKILL_DIRECTORY_CHARS,
  MAX_SKILL_FILES,
  MCP_MANIFEST_FILE,
  MCP_NAME_PATTERN,
  MCP_TIMEOUT_LIMITS,
  McpValidationError,
  assertMcpDirectoryCount,
  assertMcpFileBudget,
  assertMcpFileCount,
  assertSkillFileBudget,
  assertSkillFileCount,
  assertSkillsDirectoryCount,
  executeCodeToolDescription,
  isMcpManifestPath,
  isSkillManifestPath,
  normalizeUserStorageLimits,
  parseMcpManifest,
  redactMcpManifest,
  redactMcpManifestRaw,
  validateMcpDirectory,
  validateMcpRelativePath,
  validateSkillRelativePath,
  validateSkillsDirectory,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { hub, type AgentHub } from "../agent/hub.ts";
import { getEffectiveSettingsForUser } from "../db/settings.repo.ts";
import {
  addWorkstationLocalMcpsDir,
  addWorkstationLocalSkillsDir,
  getDefaultWorkstationForOwner,
  getWorkstationByIdForOwner,
  listWorkstationsByOwner,
  toAgentConfig,
} from "../db/workstations.repo.ts";
import { getStorageLimitsHostCaps } from "../env.ts";
import {
  McpStoreError,
  addGlobalMcp,
  listGlobalMcps,
  loadGlobalMcpBundle,
  readGlobalMcp,
  removeGlobalMcp,
  updateGlobalMcp,
} from "../mcps/store.ts";
import type { AccessContext } from "../oauth/middleware.ts";
import { MAX_EXECUTE_CODE_BYTES, executeCode } from "../pipeline/execute.ts";
import type { ExecuteCodeArgs, ExecuteContext } from "../pipeline/execute.ts";
import {
  DEFAULT_LOCAL_MCPS_ROOT,
  GLOBAL_MCPS_DESTINATION,
  MAX_MCP_REVIEW_BYTES,
  type McpMutationTool,
  type McpOperation,
  type McpOperationOutcome,
  runGatedMcpOperation,
} from "../pipeline/mcp-gate.ts";
import {
  DEFAULT_LOCAL_SKILLS_ROOT,
  GLOBAL_SKILLS_DESTINATION,
  MAX_SKILL_REVIEW_BYTES,
  type SkillMutation,
  type SkillMutationOutcome,
  type SkillMutationScope,
  type SkillMutationTool,
  runGatedSkillMutation,
} from "../pipeline/skills-gate.ts";
import {
  SkillStoreError,
  addGlobalSkill,
  listGlobalSkills,
  readGlobalSkill,
  removeGlobalSkill,
  updateGlobalSkill,
} from "../skills/store.ts";

/**
 * The MCP session id of the transport serving the call. It only exists once the SDK has handled
 * initialize, so it is read per call; a request without a session resolves to null (AUD-H13).
 */
export type SessionIdSource = () => string | null;

type ExecuteFn = (args: ExecuteCodeArgs, ctx: ExecuteContext) => Promise<ExecuteCodeResult>;

/** Every tool answers with one text block; `isError` is the MCP-level failure flag (§4 error contract). */
type ToolResponse = { content: Array<{ type: "text"; text: string }>; isError?: boolean };

/** Local skills and MCP CRUD calls are one RPC hop away on a live socket; stays well inside HTTP idle window. */
const SKILLS_RPC_TIMEOUT_MS = 15_000;
const MCPS_RPC_TIMEOUT_MS = 15_000;
const MCP_EXEC_RPC_GRACE_MS = 10_000;
const CONFIG_APPLY_TIMEOUT_MS = 5_000;

function text(value: unknown): { content: Array<{ type: "text"; text: string }> } {
  return { content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }] };
}

/** An expected failure is a value the client can branch on, never an exception out of a handler. */
function failure(code: string, message: string): ToolResponse {
  return { ...text({ error: code, message }), isError: true };
}

/**
 * AUD-V15-H03: mutating / execution tools require a human-authorized token (`authorization_code`
 * sets `ctx.userId`). Machine-only `client_credentials` tokens (`userId === null`) are restricted
 * to read-only inspection tools and refused before entering any pipeline.
 */
function requireHumanUser(ctx: AccessContext, toolName: string): ToolResponse | null {
  if (typeof ctx.userId === "string" && ctx.userId.trim() !== "") return null;
  return failure(
    "forbidden",
    `${toolName} requires a user-authorized OAuth token; client_credentials tokens are read-only`,
  );
}

/**
 * The hub flattens an agent's error envelope into one string ("agent_error: <message>"), and the agent
 * prefixes its own code onto that message, so the code has to be read back out. Without this every local
 * failure would reach the client as an opaque RPC string instead of the §4 { error, message } payload.
 */
const AGENT_ERROR_CODES: ReadonlyArray<readonly [needle: string, code: string]> = [
  ["path_out_of_scope", "path_out_of_scope"],
  ["skill not found", "not_found"],
  ["skill already exists", "conflict"],
  ["nothing to update", "invalid_params"],
  ["invalid skill name", "invalid_params"],
  ["cannot be deleted", "invalid_params"],
];

const AGENT_MCP_ERROR_CODES: ReadonlyArray<readonly [needle: string, code: string]> = [
  ["content_hash_mismatch", "conflict"],
  ["symlink_escape", "path_out_of_scope"],
  ["outside_scope", "path_out_of_scope"],
  ["path_out_of_scope", "path_out_of_scope"],
  ["blocked_command", "blocked_command"],
  ["command blocked", "blocked_command"],
  ["blocked by command policy", "blocked_command"],
  ["blocked by policy", "blocked_command"],
  ["invalid_manifest", "invalid_manifest"],
  ["invalid_directory", "invalid_directory"],
  ["invalid_path", "invalid_path"],
  ["invalid_name", "invalid_name"],
  ["file_too_large", "file_too_large"],
  ["too_many_files", "too_many_files"],
  ["too_many_directories", "too_many_directories"],
  ["mcp not found", "not_found"],
  ["MCP not found", "not_found"],
  ["mcp already exists", "conflict"],
  ["MCP already exists", "conflict"],
  ["nothing to update", "invalid_params"],
  ["invalid MCP name", "invalid_name"],
  ["cannot be deleted", "invalid_path"],
  ["timed out", "timeout"],
];

/**
 * True ONLY when a local PC-Agent RPC failed because the requested skill/MCP folder itself does
 * not exist (AUD-V20-L08). Scope violations (`path_out_of_scope`, `symlink_escape`), invalid
 * manifests, and transport failures return `false` so `scope: "auto"` surfaces real errors.
 */
function isLocalNotFoundError(err: unknown, kind: "skill" | "mcp"): boolean {
  if (kind === "skill" && err instanceof SkillStoreError) return err.code === "not_found";
  if (kind === "mcp" && err instanceof McpStoreError) return err.code === "not_found";
  const message = reasonOf(err).replace(/^agent_error:\s*/i, "").trim();
  if (/^not_found:\s*/i.test(message)) return true;
  if (kind === "skill") {
    return /^skill\s+not\s+found\b/i.test(message) || /^skill\s+["']?[^"']+["']?\s+does\s+not\s+exist\b/i.test(message);
  }
  return /^mcp\s+not\s+found\b/i.test(message) || /^mcp\s+["']?[^"']+["']?\s+does\s+not\s+exist\b/i.test(message);
}

/** A rejection keeps the code its caller can act on; anything unexpected is still an error value. */
function skillsFailure(err: unknown): ToolResponse {
  if (err instanceof SkillStoreError) return failure(err.code, err.message);
  const message = reasonOf(err).replace(/^agent_error:\s*/, "");
  const hit = AGENT_ERROR_CODES.find(([needle]) => message.includes(needle));
  if (!hit) return failure("skills_failed", message);
  const prefix = hit[0] + ": ";
  return failure(hit[1], message.startsWith(prefix) ? message.slice(prefix.length) : message);
}

function mcpsFailure(err: unknown): ToolResponse {
  if (err instanceof McpStoreError) return failure(err.code, err.message);
  if (err instanceof McpValidationError) return failure(err.code, err.message);
  const message = reasonOf(err).replace(/^agent_error:\s*/, "");
  const hit = AGENT_MCP_ERROR_CODES.find(([needle]) => message.includes(needle));
  if (!hit) return failure("mcps_failed", message);
  const prefix = hit[0] + ": ";
  return failure(hit[1], message.startsWith(prefix) ? message.slice(prefix.length) : message);
}

/** Config pushes are fire-and-forget (AGENTS.md): the reason travels back as a warning, not a failure. */
function reasonOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function asSkillList(value: unknown): SkillSummary[] {
  const listed = Array.isArray(value) ? value : asRecord(value).skills;
  return Array.isArray(listed) ? (listed as SkillSummary[]) : [];
}

function asMcpList(value: unknown): McpSummary[] {
  const listed = Array.isArray(value) ? value : asRecord(value).mcps;
  return Array.isArray(listed) ? (listed as McpSummary[]) : [];
}

/** §4.2 always shows filePath, including the default SKILL.md that a reader may omit from its payload. */
function asSkillDetail(value: unknown): Record<string, unknown> {
  const detail = asRecord(value);
  return { ...detail, filePath: typeof detail.filePath === "string" ? detail.filePath : "SKILL.md" };
}

function asMcpDetail(value: unknown): Record<string, unknown> {
  const detail = asRecord(value);
  return { ...detail, filePath: typeof detail.filePath === "string" ? detail.filePath : MCP_MANIFEST_FILE };
}

/**
 * AUD-V20-H01: strips plaintext `env` and `headers` secret values (and URL userinfo) from every
 * MCP summary returned to an LLM on `/mcp`, while leaving the underlying relay store unredacted
 * for the Admin Console and PC-Agent execution bundles.
 */
function redactMcpSummary(summary: McpSummary): McpSummary {
  if (!summary || typeof summary !== "object" || !summary.manifest || typeof summary.manifest !== "object") {
    return summary;
  }
  return { ...summary, manifest: redactMcpManifest(summary.manifest) };
}

function redactMcpSummaryUnknown(value: unknown): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
  const rec = value as Record<string, unknown>;
  if (typeof rec.manifest !== "object" || rec.manifest === null || Array.isArray(rec.manifest)) return value;
  return { ...rec, manifest: redactMcpManifest(rec.manifest as McpManifest) };
}

function redactMcpDetailPayload(detail: Record<string, unknown>, requestedFilePath?: string): Record<string, unknown> {
  const out: Record<string, unknown> = { ...detail };
  if (typeof out.manifest === "object" && out.manifest !== null && !Array.isArray(out.manifest)) {
    out.manifest = redactMcpManifest(out.manifest as McpManifest);
  }
  if (typeof out.manifestRaw === "string") {
    out.manifestRaw = redactMcpManifestRaw(out.manifestRaw);
  }
  const effectiveFilePath = typeof out.filePath === "string" ? out.filePath : requestedFilePath;
  if (
    typeof effectiveFilePath === "string" &&
    isMcpManifestPath(effectiveFilePath) &&
    typeof out.fileContent === "string"
  ) {
    out.fileContent = redactMcpManifestRaw(out.fileContent);
  }
  return out;
}

function asTransport(value: unknown): McpTransport | undefined {
  return value === "stdio" || value === "http" ? value : undefined;
}

function clampMcpTimeoutMs(value: number | undefined): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return MCP_TIMEOUT_LIMITS.default;
  return Math.min(MCP_TIMEOUT_LIMITS.max, Math.max(MCP_TIMEOUT_LIMITS.min, Math.floor(value)));
}

/** The workstation a call means, strictly scoped to `ownerUserId`: explicit id, else the user's default row. */
async function targetWorkstation(
  workstationId: string | undefined,
  ownerUserId: string,
): Promise<Workstation | null> {
  return workstationId
    ? await getWorkstationByIdForOwner(workstationId, ownerUserId)
    : await getDefaultWorkstationForOwner(ownerUserId);
}

/** Local skills exist only on a connected agent: an RPC to a disconnected one can only time out. */
function offline(workstation: Workstation): ToolResponse {
  return failure("workstation_offline", `workstation ${workstation.id} is not connected; local skills need a live agent`);
}

async function resolveUserStorageLimits(ownerUserId: string): Promise<UserStorageLimits> {
  const hostCaps = getStorageLimitsHostCaps();
  try {
    const effective = await getEffectiveSettingsForUser(ownerUserId);
    return normalizeUserStorageLimits(effective?.storageLimits, hostCaps);
  } catch {
    return normalizeUserStorageLimits(null, hostCaps);
  }
}

function offlineMcp(workstation: Workstation): ToolResponse {
  return failure("workstation_offline", `workstation ${workstation.id} is not connected; local MCPs need a live agent`);
}

/**
 * One line for the reviewer popup, the AI reviewer and the history row: what the call targets, never
 * what it contains. The mutation tools are gated like execute_code, and this is the description half
 * of that decision (AUD-NEW-H01).
 */
function mutationSummary(
  tool: SkillMutationTool,
  scope: SkillMutationScope,
  slug: string,
  workstationId: string | null,
  destination: string,
  writes: string[],
  deletes: number,
  removeFolder: boolean,
): string {
  const where = scope === "local" ? ` on ${workstationId ?? "unknown workstation"}` : "";
  const head = `${tool} ${scope} '${slug}'${where} into ${destination}`;
  if (removeFolder) return `${head}: removes the whole skill folder`;
  const parts: string[] = [];
  if (writes.length > 0) parts.push(`writes ${writes.join(", ")}`);
  if (deletes > 0) parts.push(`deletes ${deletes} file${deletes === 1 ? "" : "s"}`);
  return parts.length === 0 ? head : `${head}: ${parts.join("; ")}`;
}

function mcpMutationSummary(
  tool: McpMutationTool,
  scope: McpScope,
  slug: string,
  workstationId: string | null,
  destination: string,
  writes: string[],
  deletes: number,
  removeFolder: boolean,
): string {
  const where = scope === "local" ? ` on ${workstationId ?? "unknown workstation"}` : "";
  const head = `${tool} ${scope} '${slug}'${where} into ${destination}`;
  if (removeFolder) return `${head}: removes the whole MCP folder`;
  const parts: string[] = [];
  if (writes.length > 0) parts.push(`writes ${writes.join(", ")}`);
  if (deletes > 0) parts.push(`deletes ${deletes} file${deletes === 1 ? "" : "s"}`);
  return parts.length === 0 ? head : `${head}: ${parts.join("; ")}`;
}

function gateResponse<T>(outcome: SkillMutationOutcome<T>): ToolResponse {
  if (outcome.ok) return text(outcome.value);
  if (outcome.kind === "refused") return failure(outcome.code, outcome.reason);
  return skillsFailure(outcome.error);
}

function mcpGateResponse<T>(outcome: McpOperationOutcome<T>, isResultError?: (value: T) => boolean): ToolResponse {
  if (outcome.ok) {
    const payload = text(outcome.value);
    return isResultError && isResultError(outcome.value) ? { ...payload, isError: true } : payload;
  }
  if (outcome.kind === "refused") return failure(outcome.code, outcome.reason);
  return mcpsFailure(outcome.error);
}

function payloadWrites(
  content: string | undefined,
  files: Record<string, string> | undefined,
  manifestName = "SKILL.md",
): Array<{ path: string; content: string }> {
  const writes: Array<{ path: string; content: string }> = [];
  if (content !== undefined) writes.push({ path: manifestName, content });
  for (const [filePath, body] of Object.entries(files ?? {})) writes.push({ path: filePath, content: body });
  return writes;
}

function noWorkstation(): ToolResponse {
  return failure("no_workstation", "no workstation is configured");
}

function skillsDirectory(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  try {
    return validateSkillsDirectory(raw);
  } catch (err) {
    throw new SkillStoreError("invalid_path", reasonOf(err));
  }
}

function mcpsDirectory(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  try {
    return validateMcpDirectory(raw);
  } catch (err) {
    throw new McpStoreError("invalid_path", reasonOf(err));
  }
}

function validateSkillMutationFiles(input: {
  content?: string;
  files?: Record<string, string>;
  deleteFiles?: string[];
}): {
  files?: Record<string, string>;
  deleteFiles?: string[];
} {
  let totalWriteBytes = 0;
  let writeCount = 0;

  if (input.content !== undefined) {
    try {
      assertSkillFileBudget("SKILL.md", input.content);
    } catch (err) {
      throw new SkillStoreError("file_too_large", reasonOf(err));
    }
    totalWriteBytes += Buffer.byteLength(input.content, "utf8");
    writeCount += 1;
  }

  let normalizedFiles: Record<string, string> | undefined;
  if (input.files !== undefined) {
    const entries = Object.entries(input.files);
    try {
      assertSkillFileCount(writeCount + entries.length);
    } catch (err) {
      throw new SkillStoreError("too_many_files", reasonOf(err));
    }
    normalizedFiles = {};
    const seenLower = new Set<string>();
    const dirPrefixes = new Set<string>();
    for (const [rawPath, body] of entries) {
      let rel: string;
      try {
        rel = validateSkillRelativePath(rawPath);
      } catch (err) {
        throw new SkillStoreError("invalid_path", reasonOf(err));
      }
      if (isSkillManifestPath(rel)) {
        throw new SkillStoreError("invalid_path", "SKILL.md is written from content, not from files");
      }
      const lowerRel = rel.toLowerCase();
      if (seenLower.has(lowerRel)) {
        throw new SkillStoreError("invalid_path", `duplicate supporting file path: ${JSON.stringify(rel)}`);
      }
      seenLower.add(lowerRel);
      const parts = lowerRel.split("/");
      for (let i = 1; i < parts.length; i += 1) {
        dirPrefixes.add(parts.slice(0, i).join("/"));
      }
      try {
        assertSkillFileBudget(rel, body);
      } catch (err) {
        throw new SkillStoreError("file_too_large", reasonOf(err));
      }
      totalWriteBytes += Buffer.byteLength(body, "utf8");
      normalizedFiles[rel] = body;
    }
    for (const rel of Object.keys(normalizedFiles)) {
      if (dirPrefixes.has(rel.toLowerCase())) {
        throw new SkillStoreError(
          "invalid_path",
          `skill path collision: ${JSON.stringify(rel)} cannot be both a file and a directory`,
        );
      }
    }
  }

  let normalizedDeletes: string[] | undefined;
  if (input.deleteFiles !== undefined) {
    if (input.deleteFiles.length > MAX_SKILL_FILES) {
      throw new SkillStoreError(
        "too_many_files",
        `deleteFiles may name at most ${MAX_SKILL_FILES} files, got ${input.deleteFiles.length}`,
      );
    }
    normalizedDeletes = [];
    const seenDeletes = new Set<string>();
    for (const rawPath of input.deleteFiles) {
      let rel: string;
      try {
        rel = validateSkillRelativePath(rawPath);
      } catch (err) {
        throw new SkillStoreError("invalid_path", reasonOf(err));
      }
      if (isSkillManifestPath(rel)) {
        throw new SkillStoreError("invalid_path", "SKILL.md cannot be deleted");
      }
      const lowerRel = rel.toLowerCase();
      if (seenDeletes.has(lowerRel)) continue;
      seenDeletes.add(lowerRel);
      normalizedDeletes.push(rel);
    }
  }

  if (totalWriteBytes > MAX_SKILL_REVIEW_BYTES) {
    throw new SkillStoreError(
      "file_too_large",
      `skill mutation payload is ${totalWriteBytes} UTF-8 bytes; the review limit is ${MAX_SKILL_REVIEW_BYTES} bytes per call (split into smaller calls)`,
    );
  }

  return {
    ...(normalizedFiles !== undefined ? { files: normalizedFiles } : {}),
    ...(normalizedDeletes !== undefined ? { deleteFiles: normalizedDeletes } : {}),
  };
}

/**
 * Mirrors `validateSkillMutationFiles` for MCP mutations: validates `mcp.json`, supporting file
 * paths, deleteFiles, per-file/total file caps, and the 64 KiB review cap BEFORE entering the gate.
 */
function validateMcpMutationFiles(input: {
  manifest?: string;
  files?: Record<string, string>;
  deleteFiles?: string[];
}): {
  files?: Record<string, string>;
  deleteFiles?: string[];
} {
  let totalWriteBytes = 0;
  let writeCount = 0;

  if (input.manifest !== undefined) {
    parseMcpManifest(input.manifest);
    totalWriteBytes += Buffer.byteLength(input.manifest, "utf8");
    writeCount += 1;
  }

  let normalizedFiles: Record<string, string> | undefined;
  if (input.files !== undefined) {
    const entries = Object.entries(input.files);
    assertMcpFileCount(writeCount + entries.length);
    normalizedFiles = {};
    const seenLower = new Set<string>();
    const dirPrefixes = new Set<string>();
    for (const [rawPath, body] of entries) {
      const rel = validateMcpRelativePath(rawPath);
      if (isMcpManifestPath(rel)) {
        throw new McpStoreError("invalid_path", "mcp.json is written from manifest, not from files");
      }
      const lowerRel = rel.toLowerCase();
      if (seenLower.has(lowerRel)) {
        throw new McpStoreError("invalid_path", `duplicate supporting file path: ${JSON.stringify(rel)}`);
      }
      seenLower.add(lowerRel);
      const parts = lowerRel.split("/");
      for (let i = 1; i < parts.length; i += 1) {
        dirPrefixes.add(parts.slice(0, i).join("/"));
      }
      assertMcpFileBudget(body, rel);
      totalWriteBytes += Buffer.byteLength(body, "utf8");
      normalizedFiles[rel] = body;
    }
    for (const rel of Object.keys(normalizedFiles)) {
      if (dirPrefixes.has(rel.toLowerCase())) {
        throw new McpStoreError(
          "invalid_path",
          `MCP path collision: ${JSON.stringify(rel)} cannot be both a file and a directory`,
        );
      }
    }
  }

  let normalizedDeletes: string[] | undefined;
  if (input.deleteFiles !== undefined) {
    if (input.deleteFiles.length > MAX_MCP_FILES) {
      throw new McpStoreError(
        "too_many_files",
        `deleteFiles may name at most ${MAX_MCP_FILES} files, got ${input.deleteFiles.length}`,
      );
    }
    normalizedDeletes = [];
    const seenDeletes = new Set<string>();
    for (const rawPath of input.deleteFiles) {
      const rel = validateMcpRelativePath(rawPath);
      if (isMcpManifestPath(rel)) {
        throw new McpStoreError("invalid_path", "mcp.json cannot be deleted");
      }
      const lowerRel = rel.toLowerCase();
      if (seenDeletes.has(lowerRel)) continue;
      seenDeletes.add(lowerRel);
      normalizedDeletes.push(rel);
    }
  }

  if (totalWriteBytes > MAX_MCP_REVIEW_BYTES) {
    throw new McpStoreError(
      "file_too_large",
      `MCP mutation payload is ${totalWriteBytes} UTF-8 bytes; the review limit is ${MAX_MCP_REVIEW_BYTES} bytes per call (split into smaller calls)`,
    );
  }

  return {
    ...(normalizedFiles !== undefined ? { files: normalizedFiles } : {}),
    ...(normalizedDeletes !== undefined ? { deleteFiles: normalizedDeletes } : {}),
  };
}

/**
 * Re-sends the workstation's whole AgentConfig after a config-changing write using deterministic
 * `config.apply`, falling back to fire-and-forget `config.sync` only when an older agent rejects
 * the RPC method (matching internal/routes.ts, AUD-V15-L12).
 */
async function pushAgentConfig(workstationId: string, ownerUserId: string): Promise<string[]> {
  try {
    const row = await getWorkstationByIdForOwner(workstationId, ownerUserId);
    if (!row) return [`config.apply was not sent: workstation ${workstationId} disappeared`];
    if (!hub.isOnline(row.id)) {
      return ["config.apply was not delivered: the agent is offline and picks the directory up on its next config push"];
    }
    const config = toAgentConfig(row);
    try {
      const params: ConfigApplyParams = { config };
      await hub.rpc(row.id, "config.apply", params, CONFIG_APPLY_TIMEOUT_MS);
      return [];
    } catch (err) {
      const message = reasonOf(err);
      if (/unsupported rpc method/i.test(message)) {
        if (!hub.send(row.id, { type: "config.sync", config })) {
          return ["config.sync was not delivered: the agent is offline and picks the directory up on its next config push"];
        }
        return [];
      }
      return [`config.apply failed: ${message}`];
    }
  } catch (err) {
    return [`config.apply failed: ${reasonOf(err)}`];
  }
}

/**
 * The shared WorkspaceInfo payload: the stored row plus the hub's live view. `resolvedShell` is the
 * shell the agent itself reported in its hello, and it is omitted - never guessed from shellPreference -
 * for an offline workstation or a v1.3.0 agent that sends none (AUD-NEW-M06).
 */
function describeWorkstation(workstation: Workstation): WorkspaceInfo {
  const resolvedShell = hub.get(workstation.id)?.resolvedShell;
  return {
    id: workstation.id,
    name: workstation.name,
    hostname: workstation.hostname,
    osPlatform: workstation.osPlatform,
    arch: workstation.arch,
    agentVersion: workstation.agentVersion,
    online: hub.isOnline(workstation.id),
    activeFolder: workstation.activeFolder,
    allowedDirectories: workstation.allowedDirectories,
    localSkillsDirs: workstation.localSkillsDirs,
    localMcpsDirs: workstation.localMcpsDirs,
    blockedCommandsEnabled: workstation.blockedCommandsEnabled,
    directoryScopeEnabled: workstation.directoryScopeEnabled !== false,
    symlinkGuardEnabled: workstation.symlinkGuardEnabled !== false,
    secretFileFilterEnabled: workstation.secretFileFilterEnabled !== false,
    childEnvSanitizationEnabled: workstation.childEnvSanitizationEnabled !== false,
    permissionMode: workstation.permissionMode,
    shellPreference: workstation.shellPreference,
    isDefault: workstation.isDefault,
    lastSeenAt: workstation.lastSeenAt,
    ...(resolvedShell ? { resolvedShell } : {}),
  };
}

interface ResolvedMcpExecutionTarget {
  scope: McpScope;
  bundle?: McpBundle;
  contentHash?: string;
  transport?: McpTransport;
  manifestSummary?: string;
  manifestTimeoutMs?: number;
  bundleFiles?: string[];
  supportingFiles?: Array<{ path: string; content: string }>;
  supportingFilesIncomplete?: boolean;
  supportingFilesNote?: string;
}

/** Headroom kept for renderFullMcpOperation headers, line indentation, and section dividers. */
const MCP_REVIEW_HEADER_RESERVE_BYTES = 2_048;

function estimateIndentedSectionBytes(relPath: string, content: string): number {
  const lineCount = content.split(/\r\n|\r|\n/).length;
  return Buffer.byteLength(content, "utf8") + lineCount * 2 + Buffer.byteLength(relPath, "utf8") + 40;
}

/**
 * Resolves the execution target (local vs global) for `list_mcp_tools` / `call_mcp_tool` ONLY
 * after confirming the workstation is online.
 *
 * - `AUD-V20-H02` / `AUD-V20-L08`: when `scope === "auto"` and `directory === undefined`, probes
 *   both scopes without swallowing real errors (`path_out_of_scope`, `invalid_manifest`, etc.),
 *   and FAILS CLOSED with `conflict` when the same slug exists in BOTH global and local scopes so
 *   an untrusted repository `.mcps/<slug>` can never silently hijack a trusted global MCP.
 * - `AUD-V20-H03`: gathers supporting script contents for `stdio` MCPs (both global and local) up
 *   to the `MAX_MCP_REVIEW_BYTES` budget and sets `supportingFilesIncomplete = true` if anything
 *   could not be inspected.
 * - `AUD-V20-M01`: captures `contentHash` for post-gate TOCTOU pinning.
 * - Invariant 15: NEVER executes or connects to the MCP server on the relay.
 */
async function resolveMcpExecutionTarget(input: {
  ownerUserId: string;
  name: string;
  requestedScope: "auto" | "global" | "local";
  workstation: Workstation;
  directory: string | undefined;
  reservedPayloadBytes?: number;
}): Promise<ResolvedMcpExecutionTarget> {
  if (input.requestedScope === "global" && input.directory !== undefined) {
    throw new McpStoreError("invalid_request", "directory cannot be used with scope 'global'");
  }

  const readLocal = async (): Promise<ResolvedMcpExecutionTarget> => {
    const config = toAgentConfig(input.workstation);
    const params: McpsReadParams = {
      config,
      name: input.name,
      ...(input.directory ? { directory: input.directory } : {}),
    };
    const detail = asRecord(await hub.rpc(input.workstation.id, "mcp.read", params, MCPS_RPC_TIMEOUT_MS));
    const transport = asTransport(detail.transport);
    const manifestSummary = typeof detail.manifestRaw === "string" ? detail.manifestRaw : undefined;
    const manifestRec = asRecord(detail.manifest);
    const manifestTimeoutMs =
      typeof manifestRec.timeoutMs === "number" && Number.isFinite(manifestRec.timeoutMs)
        ? manifestRec.timeoutMs
        : undefined;
    const contentHash =
      typeof detail.contentHash === "string" && detail.contentHash.trim() !== ""
        ? detail.contentHash.trim()
        : undefined;
    const allFiles = asStringArray(detail.files);
    const supportingNames = allFiles.filter((rel) => !isMcpManifestPath(rel)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    let supportingFiles: Array<{ path: string; content: string }> | undefined;
    let supportingFilesIncomplete = false;
    let supportingFilesNote: string | undefined;

    if (transport === "stdio" && supportingNames.length > 0) {
      const redactedManifestBytes = manifestSummary
        ? estimateIndentedSectionBytes(MCP_MANIFEST_FILE, redactMcpManifestRaw(manifestSummary))
        : 0;
      const budget = Math.max(
        0,
        MAX_MCP_REVIEW_BYTES -
          redactedManifestBytes -
          (input.reservedPayloadBytes ?? 0) -
          MCP_REVIEW_HEADER_RESERVE_BYTES,
      );
      supportingFiles = [];
      let usedBytes = 0;
      for (const rel of supportingNames) {
        if (usedBytes >= budget) {
          supportingFilesIncomplete = true;
          supportingFilesNote = `omitted supporting file ${JSON.stringify(rel)} and any remaining files (exceeds ${MAX_MCP_REVIEW_BYTES}-byte review budget)`;
          break;
        }
        try {
          const fileDetail = asRecord(
            await hub.rpc(
              input.workstation.id,
              "mcp.read",
              {
                config,
                name: input.name,
                ...(input.directory ? { directory: input.directory } : {}),
                filePath: rel,
              } satisfies McpsReadParams,
              MCPS_RPC_TIMEOUT_MS,
            ),
          );
          if (typeof fileDetail.fileContent !== "string") {
            supportingFilesIncomplete = true;
            supportingFilesNote = `supporting file ${JSON.stringify(rel)} could not be read as UTF-8 text`;
            continue;
          }
          const sectionBytes = estimateIndentedSectionBytes(rel, fileDetail.fileContent);
          if (usedBytes + sectionBytes > budget) {
            supportingFilesIncomplete = true;
            supportingFilesNote = `omitted supporting file ${JSON.stringify(rel)} (${Buffer.byteLength(fileDetail.fileContent, "utf8")} bytes exceeds remaining review budget)`;
            break;
          }
          supportingFiles.push({ path: rel, content: fileDetail.fileContent });
          usedBytes += sectionBytes;
        } catch (err) {
          supportingFilesIncomplete = true;
          supportingFilesNote = `could not read supporting file ${JSON.stringify(rel)}: ${reasonOf(err)}`;
        }
      }
    }

    return {
      scope: "local",
      ...(contentHash ? { contentHash } : {}),
      ...(transport ? { transport } : {}),
      ...(manifestSummary ? { manifestSummary } : {}),
      ...(manifestTimeoutMs !== undefined ? { manifestTimeoutMs } : {}),
      ...(supportingNames.length > 0 ? { bundleFiles: supportingNames } : {}),
      ...(supportingFiles && supportingFiles.length > 0 ? { supportingFiles } : {}),
      ...(supportingFilesIncomplete ? { supportingFilesIncomplete, supportingFilesNote } : {}),
    };
  };

  const readGlobal = async (): Promise<ResolvedMcpExecutionTarget> => {
    const bundle = await loadGlobalMcpBundle(input.ownerUserId, input.name);
    const sortedNames = Object.keys(bundle.files).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    let supportingFiles: Array<{ path: string; content: string }> | undefined;
    let supportingFilesIncomplete = false;
    let supportingFilesNote: string | undefined;

    if (bundle.manifest.transport === "stdio" && sortedNames.length > 0) {
      const redactedManifestBytes = estimateIndentedSectionBytes(
        MCP_MANIFEST_FILE,
        redactMcpManifestRaw(bundle.manifestRaw),
      );
      const budget = Math.max(
        0,
        MAX_MCP_REVIEW_BYTES -
          redactedManifestBytes -
          (input.reservedPayloadBytes ?? 0) -
          MCP_REVIEW_HEADER_RESERVE_BYTES,
      );
      supportingFiles = [];
      let usedBytes = 0;
      for (const rel of sortedNames) {
        const content = bundle.files[rel];
        const sectionBytes = estimateIndentedSectionBytes(rel, content);
        if (usedBytes + sectionBytes > budget) {
          supportingFilesIncomplete = true;
          supportingFilesNote = `omitted supporting file ${JSON.stringify(rel)} (${Buffer.byteLength(content, "utf8")} bytes exceeds remaining review budget)`;
          break;
        }
        supportingFiles.push({ path: rel, content });
        usedBytes += sectionBytes;
      }
    }

    return {
      scope: "global",
      bundle,
      contentHash: bundle.contentHash,
      transport: bundle.manifest.transport,
      manifestSummary: bundle.manifestRaw,
      ...(bundle.manifest.timeoutMs !== undefined ? { manifestTimeoutMs: bundle.manifest.timeoutMs } : {}),
      bundleFiles: sortedNames,
      ...(supportingFiles && supportingFiles.length > 0 ? { supportingFiles } : {}),
      ...(supportingFilesIncomplete ? { supportingFilesIncomplete, supportingFilesNote } : {}),
    };
  };

  if (input.requestedScope === "global") return readGlobal();
  if (input.requestedScope === "local" || input.directory !== undefined) return readLocal();

  // "auto" with no explicit directory: probe both scopes without swallowing non-not_found errors,
  // and fail closed on slug conflict so untrusted workspace `.mcps` cannot silently hijack global MCPs.
  let globalTarget: ResolvedMcpExecutionTarget | null = null;
  let globalNotFoundErr: unknown = null;
  try {
    globalTarget = await readGlobal();
  } catch (err) {
    if (err instanceof McpStoreError && err.code === "not_found") {
      globalNotFoundErr = err;
    } else {
      throw err;
    }
  }

  let localTarget: ResolvedMcpExecutionTarget | null = null;
  let localNotFoundErr: unknown = null;
  try {
    localTarget = await readLocal();
  } catch (err) {
    if (isLocalNotFoundError(err, "mcp")) {
      localNotFoundErr = err;
    } else {
      throw err;
    }
  }

  if (globalTarget !== null && localTarget !== null) {
    throw new McpStoreError(
      "conflict",
      `MCP '${input.name}' exists in both global and local scopes; specify scope: "global" or scope: "local" explicitly to avoid shadowing ambiguity`,
    );
  }
  if (globalTarget !== null) return globalTarget;
  if (localTarget !== null) return localTarget;

  throw new McpStoreError(
    "not_found",
    `MCP '${input.name}' is in neither scope (local: ${reasonOf(localNotFoundErr)}; global: ${reasonOf(globalNotFoundErr)})`,
  );
}

/**
 * The caller's own background jobs. The owner is the authenticated token's client, never tool input,
 * so one connector cannot read another's process table (invariant 11). `source` is injected so the
 * filter is testable without a socket.
 */
export async function activeProcesses(
  workstationId: string,
  ownerId: string,
  source: Pick<AgentHub, "rpc"> = hub,
): Promise<unknown[]> {
  const params: ProcListParams = { ownerId };
  try {
    const result = await source.rpc(workstationId, "proc.list", params, 5_000);
    const procs = (result as { procs?: unknown }).procs;
    return Array.isArray(procs) ? procs : [];
  } catch {
    return [];
  }
}

/** `run` is the pipeline entry point; injected so the session-id threading is testable. */
export function registerTools(
  server: McpServer,
  ctx: AccessContext,
  mcpSessionId: SessionIdSource,
  run: ExecuteFn = executeCode,
): void {
  server.registerTool(
    "execute_code",
    {
      title: "Execute code on the workstation",
      description: executeCodeToolDescription(),
      inputSchema: {
        code: z
          .string()
          .min(1)
          .refine((s) => Buffer.byteLength(s, "utf8") <= MAX_EXECUTE_CODE_BYTES, {
            message: `code must be at most ${MAX_EXECUTE_CODE_BYTES} UTF-8 bytes`,
          })
          .describe("TypeScript or JavaScript to run inside the workstation sandbox (max 64 KiB UTF-8)."),
        description: z
          .string()
          .min(1)
          .max(2_000)
          .describe("One sentence describing the intent; shown to the human or AI reviewer."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id. Uses the default workstation when omitted."),
        timeoutMs: z
          .number()
          .int()
          .positive()
          .optional()
          .describe(
            `Wall-clock budget in ms (defaults to the workstation agent's SANDBOX_TIMEOUT_MS, or ${DEFAULT_SANDBOX_TIMEOUT_MS}; max ${MAX_SANDBOX_TIMEOUT_MS}).`,
          ),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "execute_code");
      if (denied) return denied;
      const result = await run(args, {
        ownerUserId: ctx.ownerUserId,
        oauthClientId: ctx.clientId,
        mcpSessionId: mcpSessionId(),
        token: ctx.token,
        ...(extra?.signal ? { signal: extra.signal } : {}),
      });
      const payload = text(result);
      return result.exitStatus === "ok" ? payload : { ...payload, isError: true };
    },
  );

  server.registerTool(
    "get_workspace_info",
    {
      title: "Get workstation workspace info",
      description:
        "Read-only. Returns the target workstation's active folder, allowed directories, local skills directories, local MCP directories, OS, shell preference, permission mode and running background processes.",
      inputSchema: {
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Workstation id. Uses the default workstation when omitted."),
      },
    },
    async (args) => {
      const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
      if (!workstation) return { ...text({ error: "no workstation is configured" }), isError: true };
      return text({
        ...describeWorkstation(workstation),
        processes: hub.isOnline(workstation.id) ? await activeProcesses(workstation.id, ctx.clientId) : [],
      });
    },
  );

  server.registerTool(
    "list_workstations",
    {
      title: "List workstations",
      description: "Read-only. Lists every registered workstation owned by the authenticated user with its online status, OS, permission mode and default flag.",
      inputSchema: {},
    },
    async () => {
      let live: LiveWorkstation[] = [];
      try {
        live = hub.listLive(ctx.ownerUserId);
      } catch {
        live = [];
      }
      const workstations = await listWorkstationsByOwner(ctx.ownerUserId);
      return text({
        liveCount: live.length,
        workstations: workstations.map((workstation) => describeWorkstation(workstation)),
      });
    },
  );

  // ---------------------------------------------------------------- Skills (5 tools)

  server.registerTool(
    "list_skills",
    {
      title: "List skills",
      description:
        "Read-only. Lists the user's global skills (stored on the relay, available to all of the user's workstations) and/or the target workstation's local skills. An offline workstation reports localAvailable: false with a warning instead of failing the global half.",
      inputSchema: {
        scope: z
          .enum(["all", "global", "local"])
          .default("all")
          .optional()
          .describe("Which skills to list: 'global' (relay), 'local' (workstation), or 'all'."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id for local skills. Uses default workstation when omitted."),
        directory: z
          .string()
          .min(1)
          .max(MAX_SKILL_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local skills directory (must be inside allowedDirectories)."),
      },
    },
    async (args) => {
      try {
        const directory = skillsDirectory(args.directory);
        const scope = args.scope ?? "all";
        if (scope === "global") {
          return text({ scope, workstationId: null, skills: await listGlobalSkills(ctx.ownerUserId), warnings: [] });
        }
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) {
          if (scope === "local") return noWorkstation();
          return text({
            scope,
            workstationId: null,
            localAvailable: false,
            skills: await listGlobalSkills(ctx.ownerUserId),
            warnings: ["no workstation is configured; local skills are unavailable"],
          });
        }
        const online = hub.isOnline(workstation.id);
        if (scope === "local" && !online) return offline(workstation);

        const globalSkills = scope === "local" ? [] : await listGlobalSkills(ctx.ownerUserId);
        if (!online) {
          return text({
            scope,
            workstationId: workstation.id,
            localAvailable: false,
            skills: globalSkills,
            warnings: [`workstation ${workstation.id} is offline; local skills are unavailable`],
          });
        }

        let localSkills: SkillSummary[] = [];
        let localProblem: string | null = null;
        try {
          const params = {
            config: toAgentConfig(workstation),
            ...(directory ? { directory } : {}),
          } satisfies SkillsListParams;
          localSkills = asSkillList(await hub.rpc(workstation.id, "skills.list", params, SKILLS_RPC_TIMEOUT_MS));
        } catch (err) {
          if (scope === "local") throw err;
          localProblem = reasonOf(err);
        }
        return text({
          scope,
          workstationId: workstation.id,
          localAvailable: localProblem === null,
          skills: [...globalSkills, ...localSkills],
          warnings: localProblem === null ? [] : [`local skills could not be listed: ${localProblem}`],
        });
      } catch (err) {
        return skillsFailure(err);
      }
    },
  );

  server.registerTool(
    "read_skill",
    {
      title: "Read a skill",
      description:
        "Read-only. Returns one skill's SKILL.md and file list, plus an optional supporting file. Scope 'auto' reads the workstation's local copy when the agent is online and falls back to the user's global skill of the same name.",
      inputSchema: {
        name: z.string().regex(/^[a-z0-9][a-z0-9-_]{0,63}$/).describe("Skill folder slug to read."),
        scope: z
          .enum(["auto", "global", "local"])
          .default("auto")
          .optional()
          .describe("'auto' checks local first (if workstation is online) then falls back to global."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id for local/auto lookup."),
        directory: z
          .string()
          .min(1)
          .max(MAX_SKILL_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local skills directory (must be inside allowedDirectories)."),
        filePath: z
          .string()
          .min(1)
          .optional()
          .describe("Optional relative path inside the skill folder (e.g. 'references/guide.md'). Defaults to 'SKILL.md'."),
      },
    },
    async (args) => {
      try {
        const directory = skillsDirectory(args.directory);
        const scope = args.scope ?? "auto";
        if (scope === "global") {
          return text(asSkillDetail(await readGlobalSkill(ctx.ownerUserId, args.name, args.filePath)));
        }

        const effectiveScope = directory !== undefined ? "local" : scope;
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        const localRead = async (target: Workstation): Promise<Record<string, unknown>> => {
          const params = {
            config: toAgentConfig(target),
            name: args.name,
            ...(directory ? { directory } : {}),
            ...(args.filePath ? { filePath: args.filePath } : {}),
          } satisfies SkillsReadParams;
          return asSkillDetail(await hub.rpc(target.id, "skills.read", params, SKILLS_RPC_TIMEOUT_MS));
        };

        if (!workstation) {
          if (effectiveScope === "local") return noWorkstation();
          return text(asSkillDetail(await readGlobalSkill(ctx.ownerUserId, args.name, args.filePath)));
        }
        if (!hub.isOnline(workstation.id)) {
          if (effectiveScope === "local") return offline(workstation);
          return text(asSkillDetail(await readGlobalSkill(ctx.ownerUserId, args.name, args.filePath)));
        }
        if (effectiveScope === "local") return text(await localRead(workstation));

        // AUD-V20-L08: only fall back to global when the local lookup genuinely returned not_found;
        // surface scope/symlink/validation errors directly instead of masking them.
        try {
          return text(await localRead(workstation));
        } catch (localErr) {
          if (!isLocalNotFoundError(localErr, "skill")) return skillsFailure(localErr);
          try {
            return text(asSkillDetail(await readGlobalSkill(ctx.ownerUserId, args.name, args.filePath)));
          } catch (globalErr) {
            if (globalErr instanceof SkillStoreError && globalErr.code !== "not_found") return skillsFailure(globalErr);
            return failure(
              "not_found",
              `skill '${args.name}' is in neither scope (local: ${reasonOf(localErr)}; global: ${reasonOf(globalErr)})`,
            );
          }
        }
      } catch (err) {
        return skillsFailure(err);
      }
    },
  );

  server.registerTool(
    "add_skill",
    {
      title: "Create a skill",
      description:
        "Creates a skill folder (SKILL.md plus optional supporting files) on the relay (global, scoped to the user) or on the target workstation (local). With scope 'local' and an explicit directory, registerDirectory persists that directory in the workstation's localSkillsDirs and pushes the new config to the agent.",
      inputSchema: {
        scope: z
          .enum(["global", "local"])
          .describe("Where to store the skill: 'global' (relay server) or 'local' (target workstation)."),
        name: z.string().regex(/^[a-z0-9][a-z0-9-_]{0,63}$/).describe("Unique skill slug (folder name)."),
        content: z.string().min(1).describe("Full markdown content for SKILL.md (may include YAML frontmatter)."),
        files: z
          .record(z.string().min(1), z.string())
          .optional()
          .describe("Optional map of relative supporting file paths to UTF-8 content (e.g. { 'references/api.md': '...' })."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id (required/defaulted when scope is 'local')."),
        directory: z
          .string()
          .min(1)
          .max(MAX_SKILL_DIRECTORY_CHARS)
          .optional()
          .describe("Local skills root directory (must be inside allowedDirectories). Defaults to first localSkillsDirs entry or <activeFolder>/.skills."),
        registerDirectory: z
          .boolean()
          .default(true)
          .optional()
          .describe("When scope is 'local' and directory is supplied, persist it in workstation.localSkillsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "add_skill");
      if (denied) return denied;
      try {
        const directory = skillsDirectory(args.directory);
        const validated = validateSkillMutationFiles({
          content: args.content,
          ...(args.files !== undefined ? { files: args.files } : {}),
        });
        const destination = args.scope === "global" ? GLOBAL_SKILLS_DESTINATION : directory ?? DEFAULT_LOCAL_SKILLS_ROOT;
        const writes = payloadWrites(args.content, validated.files);
        if (args.scope === "global") {
          const mutation: SkillMutation = {
            toolName: "add_skill",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload: { writes, deletes: [], removeFolder: false },
            summary: mutationSummary("add_skill", "global", args.name, null, destination, writes.map((file) => file.path), 0, false),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedSkillMutation(mutation, async () => {
            const storageLimits = await resolveUserStorageLimits(ctx.ownerUserId);
            const skill = await addGlobalSkill(
              ctx.ownerUserId,
              {
                name: args.name,
                content: args.content,
                ...(validated.files ? { files: validated.files } : {}),
              },
              undefined,
              storageLimits.globalSkills,
            );
            return { created: true, skill, registeredDirectory: null, warnings: [] };
          });
          return gateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const mutation: SkillMutation = {
          toolName: "add_skill",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          destination,
          payload: { writes, deletes: [], removeFolder: false },
          summary: mutationSummary("add_skill", "local", args.name, workstation.id, destination, writes.map((file) => file.path), 0, false),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedSkillMutation(mutation, async (fresh) => {
          const target = fresh ?? workstation;
          const params = {
            config: toAgentConfig(target),
            name: args.name,
            content: args.content,
            ...(validated.files ? { files: validated.files } : {}),
            ...(directory ? { directory } : {}),
          } satisfies SkillsAddParams;
          const created = await hub.rpc(target.id, "skills.add", params, SKILLS_RPC_TIMEOUT_MS);
          const skill = asRecord(created).skill ?? created;

          const warnings: string[] = [];
          let registeredDirectory: string | null = null;
          if (directory && args.registerDirectory !== false) {
            try {
              assertSkillsDirectoryCount(new Set([...target.localSkillsDirs, directory]).size);
              await addWorkstationLocalSkillsDir(target.id, directory, ctx.ownerUserId);
              registeredDirectory = directory;
              warnings.push(...(await pushAgentConfig(target.id, ctx.ownerUserId)));
            } catch (err) {
              warnings.push(`directory was not registered: ${reasonOf(err)}`);
            }
          }
          return { created: true, skill, registeredDirectory, warnings };
        });
        return gateResponse(outcome);
      } catch (err) {
        return skillsFailure(err);
      }
    },
  );

  server.registerTool(
    "update_skill",
    {
      title: "Update a skill",
      description:
        "Updates an existing global or local skill: rewrites SKILL.md, creates or overwrites supporting files, and/or deletes supporting files. At least one of content, files or deleteFiles is required.",
      inputSchema: {
        scope: z.enum(["global", "local"]).describe("Scope of the skill to update."),
        name: z.string().regex(/^[a-z0-9][a-z0-9-_]{0,63}$/).describe("Existing skill slug."),
        content: z.string().min(1).optional().describe("New SKILL.md content (omit to leave SKILL.md unchanged)."),
        files: z
          .record(z.string().min(1), z.string())
          .optional()
          .describe("Supporting files to create or overwrite inside the skill folder."),
        deleteFiles: z
          .array(z.string().min(1))
          .optional()
          .describe("Relative paths of supporting files to delete (cannot delete 'SKILL.md')."),
        workstationId: z.string().min(1).max(36).optional().describe("Target workstation id when scope is 'local'."),
        directory: z
          .string()
          .min(1)
          .max(MAX_SKILL_DIRECTORY_CHARS)
          .optional()
          .describe("Explicit local skills directory if not in default/registered localSkillsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "update_skill");
      if (denied) return denied;
      try {
        const directory = skillsDirectory(args.directory);
        const validated = validateSkillMutationFiles({
          ...(args.content !== undefined ? { content: args.content } : {}),
          ...(args.files !== undefined ? { files: args.files } : {}),
          ...(args.deleteFiles !== undefined ? { deleteFiles: args.deleteFiles } : {}),
        });
        const hasFiles = validated.files !== undefined && Object.keys(validated.files).length > 0;
        const hasDeletes = validated.deleteFiles !== undefined && validated.deleteFiles.length > 0;
        if (args.content === undefined && !hasFiles && !hasDeletes) {
          return failure("invalid_request", "at least one of content, files or deleteFiles is required");
        }
        const destination = args.scope === "global" ? GLOBAL_SKILLS_DESTINATION : directory ?? DEFAULT_LOCAL_SKILLS_ROOT;
        const changes = {
          ...(args.content !== undefined ? { content: args.content } : {}),
          ...(hasFiles ? { files: validated.files } : {}),
          ...(hasDeletes ? { deleteFiles: validated.deleteFiles } : {}),
        };
        const writes = payloadWrites(args.content, hasFiles ? validated.files : undefined);
        const deletes = hasDeletes ? (validated.deleteFiles as string[]) : [];

        if (args.scope === "global") {
          const mutation: SkillMutation = {
            toolName: "update_skill",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload: { writes, deletes, removeFolder: false },
            summary: mutationSummary("update_skill", "global", args.name, null, destination, writes.map((file) => file.path), deletes.length, false),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedSkillMutation(mutation, async () => {
            const storageLimits = await resolveUserStorageLimits(ctx.ownerUserId);
            const updated = await updateGlobalSkill(
              ctx.ownerUserId,
              { name: args.name, ...changes },
              undefined,
              storageLimits.globalSkills,
            );
            return {
              updated: true,
              skill: updated.skill,
              writtenFiles: updated.writtenFiles,
              deletedFiles: updated.deletedFiles,
            };
          });
          return gateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const mutation: SkillMutation = {
          toolName: "update_skill",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          destination,
          payload: { writes, deletes, removeFolder: false },
          summary: mutationSummary("update_skill", "local", args.name, workstation.id, destination, writes.map((file) => file.path), deletes.length, false),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedSkillMutation(mutation, async (fresh) => {
          const target = fresh ?? workstation;
          const params = {
            config: toAgentConfig(target),
            name: args.name,
            ...changes,
            ...(directory ? { directory } : {}),
          } satisfies SkillsUpdateParams;
          const record = asRecord(await hub.rpc(target.id, "skills.update", params, SKILLS_RPC_TIMEOUT_MS));
          return {
            updated: true,
            skill: record.skill ?? null,
            writtenFiles: asStringArray(record.writtenFiles),
            deletedFiles: asStringArray(record.deletedFiles),
          };
        });
        return gateResponse(outcome);
      } catch (err) {
        return skillsFailure(err);
      }
    },
  );

  server.registerTool(
    "remove_skill",
    {
      title: "Remove a skill",
      description: "Deletes a whole skill folder, globally on the relay (user namespace) or locally on the target workstation.",
      inputSchema: {
        scope: z.enum(["global", "local"]).describe("Scope of the skill to remove."),
        name: z.string().regex(/^[a-z0-9][a-z0-9-_]{0,63}$/).describe("Existing skill slug to delete."),
        workstationId: z.string().min(1).max(36).optional().describe("Target workstation id when scope is 'local'."),
        directory: z
          .string()
          .min(1)
          .max(MAX_SKILL_DIRECTORY_CHARS)
          .optional()
          .describe("Explicit local skills directory if not in default/registered localSkillsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "remove_skill");
      if (denied) return denied;
      try {
        const directory = skillsDirectory(args.directory);
        const destination = args.scope === "global" ? GLOBAL_SKILLS_DESTINATION : directory ?? DEFAULT_LOCAL_SKILLS_ROOT;
        const payload = { writes: [], deletes: [], removeFolder: true };
        if (args.scope === "global") {
          const mutation: SkillMutation = {
            toolName: "remove_skill",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload,
            summary: mutationSummary("remove_skill", "global", args.name, null, destination, [], 0, true),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedSkillMutation(mutation, async () => {
            const removed = await removeGlobalSkill(ctx.ownerUserId, args.name);
            return { removed: true, scope: "global", name: removed.name, workstationId: null, path: removed.path };
          });
          return gateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const mutation: SkillMutation = {
          toolName: "remove_skill",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          destination,
          payload,
          summary: mutationSummary("remove_skill", "local", args.name, workstation.id, destination, [], 0, true),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedSkillMutation(mutation, async (fresh) => {
          const target = fresh ?? workstation;
          const params = {
            config: toAgentConfig(target),
            name: args.name,
            ...(directory ? { directory } : {}),
          } satisfies SkillsRemoveParams;
          const record = asRecord(await hub.rpc(target.id, "skills.remove", params, SKILLS_RPC_TIMEOUT_MS));
          return {
            removed: true,
            scope: "local",
            name: args.name,
            workstationId: target.id,
            path: typeof record.path === "string" ? record.path : null,
          };
        });
        return gateResponse(outcome);
      } catch (err) {
        return skillsFailure(err);
      }
    },
  );

  // ---------------------------------------------------------------- Local & Global MCPs (7 tools)

  server.registerTool(
    "list_mcps",
    {
      title: "List MCP servers",
      description:
        "Read-only. Lists the user's global MCP bundles (stored on the relay, executed only on PC-Agent) and/or the target workstation's local MCPs. An offline workstation reports localAvailable: false with a warning instead of failing the global half.",
      inputSchema: {
        scope: z
          .enum(["all", "global", "local"])
          .default("all")
          .optional()
          .describe("Which MCPs to list: 'global' (relay bundle store), 'local' (workstation), or 'all'."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id for local MCPs. Uses default workstation when omitted."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local MCPs directory (must be inside allowedDirectories)."),
      },
    },
    async (args) => {
      try {
        const directory = mcpsDirectory(args.directory);
        const scope = args.scope ?? "all";
        if (scope === "global") {
          const globalMcps = (await listGlobalMcps(ctx.ownerUserId)).map(redactMcpSummary);
          return text({ scope, workstationId: null, mcps: globalMcps, warnings: [] });
        }
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) {
          if (scope === "local") return noWorkstation();
          const globalMcps = (await listGlobalMcps(ctx.ownerUserId)).map(redactMcpSummary);
          return text({
            scope,
            workstationId: null,
            localAvailable: false,
            mcps: globalMcps,
            warnings: ["no workstation is configured; local MCPs are unavailable"],
          });
        }
        const online = hub.isOnline(workstation.id);
        if (scope === "local" && !online) return offlineMcp(workstation);

        const globalMcps = scope === "local" ? [] : (await listGlobalMcps(ctx.ownerUserId)).map(redactMcpSummary);
        if (!online) {
          return text({
            scope,
            workstationId: workstation.id,
            localAvailable: false,
            mcps: globalMcps,
            warnings: [`workstation ${workstation.id} is offline; local MCPs are unavailable`],
          });
        }

        let localMcps: McpSummary[] = [];
        let localProblem: string | null = null;
        try {
          const params: McpsListParams = {
            config: toAgentConfig(workstation),
            ...(directory ? { directory } : {}),
          };
          localMcps = asMcpList(await hub.rpc(workstation.id, "mcp.list", params, MCPS_RPC_TIMEOUT_MS)).map(
            redactMcpSummary,
          );
        } catch (err) {
          if (scope === "local") throw err;
          localProblem = reasonOf(err);
        }

        // AUD-V20-H02: flag any local MCP whose slug collides with a trusted global MCP and warn
        // the caller that explicit scope selection is required for execution.
        const warnings: string[] = [];
        if (localProblem !== null) warnings.push(`local MCPs could not be listed: ${localProblem}`);
        const globalNames = new Set(globalMcps.map((m) => m.name));
        const localNames = new Set(localMcps.map((m) => m.name));
        const shadowedNames = [...localNames].filter((name) => globalNames.has(name)).sort();
        const annotatedGlobal = globalMcps.map((m) => (localNames.has(m.name) ? { ...m, shadowedByLocal: true } : m));
        const annotatedLocal = localMcps.map((m) => (globalNames.has(m.name) ? { ...m, shadowsGlobal: true } : m));
        if (shadowedNames.length > 0) {
          warnings.push(
            `local MCP(s) shadow global MCP(s) with the same name (${shadowedNames.join(", ")}); specify scope: "global" or scope: "local" explicitly when calling list_mcp_tools or call_mcp_tool`,
          );
        }

        return text({
          scope,
          workstationId: workstation.id,
          localAvailable: localProblem === null,
          mcps: [...annotatedGlobal, ...annotatedLocal],
          warnings,
        });
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "read_mcp",
    {
      title: "Read an MCP configuration",
      description:
        "Read-only. Returns one MCP's mcp.json manifest and file list, plus an optional supporting file. Scope 'auto' checks the workstation's local MCP when online and falls back to the user's global MCP of the same name.",
      inputSchema: {
        name: z.string().regex(MCP_NAME_PATTERN).describe("MCP folder slug to read."),
        scope: z
          .enum(["auto", "global", "local"])
          .default("auto")
          .optional()
          .describe("'auto' checks local first (if workstation is online) then falls back to global."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id for local/auto lookup."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local MCPs directory (must be inside allowedDirectories)."),
        filePath: z
          .string()
          .min(1)
          .optional()
          .describe("Optional relative path inside the MCP folder (e.g. 'server.ts'). Defaults to 'mcp.json'."),
      },
    },
    async (args) => {
      try {
        const directory = mcpsDirectory(args.directory);
        const scope = args.scope ?? "auto";
        if (scope === "global") {
          if (directory !== undefined) {
            return failure("invalid_request", "directory cannot be used with scope 'global'");
          }
          return text(
            redactMcpDetailPayload(asMcpDetail(await readGlobalMcp(ctx.ownerUserId, args.name, args.filePath)), args.filePath),
          );
        }

        const effectiveScope = directory !== undefined ? "local" : scope;
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        const localRead = async (target: Workstation): Promise<Record<string, unknown>> => {
          const params: McpsReadParams = {
            config: toAgentConfig(target),
            name: args.name,
            ...(directory ? { directory } : {}),
            ...(args.filePath ? { filePath: args.filePath } : {}),
          };
          return redactMcpDetailPayload(
            asMcpDetail(await hub.rpc(target.id, "mcp.read", params, MCPS_RPC_TIMEOUT_MS)),
            args.filePath,
          );
        };

        if (!workstation) {
          if (effectiveScope === "local") return noWorkstation();
          return text(
            redactMcpDetailPayload(asMcpDetail(await readGlobalMcp(ctx.ownerUserId, args.name, args.filePath)), args.filePath),
          );
        }
        if (!hub.isOnline(workstation.id)) {
          if (effectiveScope === "local") return offlineMcp(workstation);
          return text(
            redactMcpDetailPayload(asMcpDetail(await readGlobalMcp(ctx.ownerUserId, args.name, args.filePath)), args.filePath),
          );
        }
        if (effectiveScope === "local") return text(await localRead(workstation));

        // AUD-V20-H02 & AUD-V20-L08: check both scopes without swallowing real errors, and prefer
        // the trusted global MCP (annotating shadowedByLocal) when the slug exists in both scopes.
        let globalDetail: Record<string, unknown> | null = null;
        let globalNotFoundErr: unknown = null;
        try {
          globalDetail = redactMcpDetailPayload(
            asMcpDetail(await readGlobalMcp(ctx.ownerUserId, args.name, args.filePath)),
            args.filePath,
          );
        } catch (globalErr) {
          if (globalErr instanceof McpStoreError && globalErr.code === "not_found") {
            globalNotFoundErr = globalErr;
          } else {
            return mcpsFailure(globalErr);
          }
        }

        let localDetail: Record<string, unknown> | null = null;
        let localNotFoundErr: unknown = null;
        try {
          localDetail = await localRead(workstation);
        } catch (localErr) {
          if (isLocalNotFoundError(localErr, "mcp")) {
            localNotFoundErr = localErr;
          } else {
            return mcpsFailure(localErr);
          }
        }

        if (globalDetail !== null) {
          return text(localDetail !== null ? { ...globalDetail, shadowedByLocal: true } : globalDetail);
        }
        if (localDetail !== null) {
          return text(localDetail);
        }
        return failure(
          "not_found",
          `MCP '${args.name}' is in neither scope (local: ${reasonOf(localNotFoundErr)}; global: ${reasonOf(globalNotFoundErr)})`,
        );
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "add_mcp",
    {
      title: "Create an MCP configuration",
      description:
        "Creates an MCP folder (mcp.json plus optional supporting files) in the user's global relay library or on the target workstation (local). Stored MCPs are executed strictly on PC-Agent, never on the relay. With scope 'local' and an explicit directory, registerDirectory persists that directory in workstation.localMcpsDirs and pushes config.apply.",
      inputSchema: {
        scope: z
          .enum(["global", "local"])
          .describe("Where to store the MCP: 'global' (relay bundle library) or 'local' (target workstation)."),
        name: z.string().regex(MCP_NAME_PATTERN).describe("Unique MCP slug (folder name)."),
        manifest: z
          .string()
          .min(1)
          .describe("Full JSON string for mcp.json (declaring transport 'stdio' with command/args or 'http' with url)."),
        files: z
          .record(z.string().min(1), z.string())
          .optional()
          .describe("Optional map of relative supporting file paths to UTF-8 content (e.g. { 'server.ts': '...' })."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id (required/defaulted when scope is 'local')."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Local MCPs root directory (must be inside allowedDirectories). Defaults to first localMcpsDirs entry or <activeFolder>/.mcps."),
        registerDirectory: z
          .boolean()
          .default(true)
          .optional()
          .describe("When scope is 'local' and directory is supplied, persist it in workstation.localMcpsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "add_mcp");
      if (denied) return denied;
      try {
        const directory = mcpsDirectory(args.directory);
        const validated = validateMcpMutationFiles({
          manifest: args.manifest,
          ...(args.files !== undefined ? { files: args.files } : {}),
        });
        const destination = args.scope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT;
        const writes = payloadWrites(args.manifest, validated.files, MCP_MANIFEST_FILE);

        if (args.scope === "global") {
          const op: McpOperation = {
            toolName: "add_mcp",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload: { kind: "mutation", writes, deletes: [], removeFolder: false },
            summary: mcpMutationSummary("add_mcp", "global", args.name, null, destination, writes.map((file) => file.path), 0, false),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedMcpOperation(op, async () => {
            const storageLimits = await resolveUserStorageLimits(ctx.ownerUserId);
            const mcp = await addGlobalMcp(
              ctx.ownerUserId,
              {
                name: args.name,
                manifest: args.manifest,
                ...(validated.files ? { files: validated.files } : {}),
              },
              undefined,
              storageLimits.globalMcps,
            );
            return { created: true, mcp: redactMcpSummary(mcp), registeredDirectory: null, warnings: [] };
          });
          return mcpGateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const op: McpOperation = {
          toolName: "add_mcp",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          requestedWorkstationId: args.workstationId,
          destination,
          payload: { kind: "mutation", writes, deletes: [], removeFolder: false },
          summary: mcpMutationSummary("add_mcp", "local", args.name, workstation.id, destination, writes.map((file) => file.path), 0, false),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedMcpOperation(op, async (fresh) => {
          const target = fresh ?? workstation;
          const params: McpsAddParams = {
            config: toAgentConfig(target),
            name: args.name,
            manifest: args.manifest,
            ...(validated.files ? { files: validated.files } : {}),
            ...(directory ? { directory } : {}),
          };
          const created = await hub.rpc(target.id, "mcp.add", params, MCPS_RPC_TIMEOUT_MS);
          const mcp = redactMcpSummaryUnknown(asRecord(created).mcp ?? created);

          const warnings: string[] = [];
          let registeredDirectory: string | null = null;
          if (directory && args.registerDirectory !== false) {
            try {
              assertMcpDirectoryCount(new Set([...target.localMcpsDirs, directory]).size);
              await addWorkstationLocalMcpsDir(target.id, directory, ctx.ownerUserId);
              registeredDirectory = directory;
              warnings.push(...(await pushAgentConfig(target.id, ctx.ownerUserId)));
            } catch (err) {
              warnings.push(`directory was not registered: ${reasonOf(err)}`);
            }
          }
          return { created: true, mcp, registeredDirectory, warnings };
        });
        return mcpGateResponse(outcome);
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "update_mcp",
    {
      title: "Update an MCP configuration",
      description:
        "Updates an existing global or local MCP: rewrites mcp.json, creates or overwrites supporting files, and/or deletes supporting files. At least one of manifest, files or deleteFiles is required.",
      inputSchema: {
        scope: z.enum(["global", "local"]).describe("Scope of the MCP to update."),
        name: z.string().regex(MCP_NAME_PATTERN).describe("Existing MCP slug."),
        manifest: z.string().min(1).optional().describe("New mcp.json JSON string (omit to leave mcp.json unchanged)."),
        files: z
          .record(z.string().min(1), z.string())
          .optional()
          .describe("Supporting files to create or overwrite inside the MCP folder."),
        deleteFiles: z
          .array(z.string().min(1))
          .optional()
          .describe("Relative paths of supporting files to delete (cannot delete 'mcp.json')."),
        workstationId: z.string().min(1).max(36).optional().describe("Target workstation id when scope is 'local'."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Explicit local MCPs directory if not in default/registered localMcpsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "update_mcp");
      if (denied) return denied;
      try {
        const directory = mcpsDirectory(args.directory);
        const validated = validateMcpMutationFiles({
          ...(args.manifest !== undefined ? { manifest: args.manifest } : {}),
          ...(args.files !== undefined ? { files: args.files } : {}),
          ...(args.deleteFiles !== undefined ? { deleteFiles: args.deleteFiles } : {}),
        });
        const hasFiles = validated.files !== undefined && Object.keys(validated.files).length > 0;
        const hasDeletes = validated.deleteFiles !== undefined && validated.deleteFiles.length > 0;
        if (args.manifest === undefined && !hasFiles && !hasDeletes) {
          return failure("invalid_request", "at least one of manifest, files or deleteFiles is required");
        }
        const destination = args.scope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT;
        const changes = {
          ...(args.manifest !== undefined ? { manifest: args.manifest } : {}),
          ...(hasFiles ? { files: validated.files } : {}),
          ...(hasDeletes ? { deleteFiles: validated.deleteFiles } : {}),
        };
        const writes = payloadWrites(args.manifest, hasFiles ? validated.files : undefined, MCP_MANIFEST_FILE);
        const deletes = hasDeletes ? (validated.deleteFiles as string[]) : [];

        if (args.scope === "global") {
          const op: McpOperation = {
            toolName: "update_mcp",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload: { kind: "mutation", writes, deletes, removeFolder: false },
            summary: mcpMutationSummary("update_mcp", "global", args.name, null, destination, writes.map((file) => file.path), deletes.length, false),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedMcpOperation(op, async () => {
            const storageLimits = await resolveUserStorageLimits(ctx.ownerUserId);
            const updated = await updateGlobalMcp(
              ctx.ownerUserId,
              args.name,
              changes,
              undefined,
              storageLimits.globalMcps,
            );
            return {
              updated: true,
              mcp: redactMcpSummary(updated.mcp),
              writtenFiles: updated.writtenFiles,
              deletedFiles: updated.deletedFiles,
            };
          });
          return mcpGateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const op: McpOperation = {
          toolName: "update_mcp",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          requestedWorkstationId: args.workstationId,
          destination,
          payload: { kind: "mutation", writes, deletes, removeFolder: false },
          summary: mcpMutationSummary("update_mcp", "local", args.name, workstation.id, destination, writes.map((file) => file.path), deletes.length, false),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedMcpOperation(op, async (fresh) => {
          const target = fresh ?? workstation;
          const params: McpsUpdateParams = {
            config: toAgentConfig(target),
            name: args.name,
            ...changes,
            ...(directory ? { directory } : {}),
          };
          const record = asRecord(await hub.rpc(target.id, "mcp.update", params, MCPS_RPC_TIMEOUT_MS));
          return {
            updated: true,
            mcp: redactMcpSummaryUnknown(record.mcp ?? null),
            writtenFiles: asStringArray(record.writtenFiles),
            deletedFiles: asStringArray(record.deletedFiles),
          };
        });
        return mcpGateResponse(outcome);
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "remove_mcp",
    {
      title: "Remove an MCP configuration",
      description: "Deletes a whole MCP folder, globally from the user's relay library or locally on the target workstation.",
      inputSchema: {
        scope: z.enum(["global", "local"]).describe("Scope of the MCP to remove."),
        name: z.string().regex(MCP_NAME_PATTERN).describe("Existing MCP slug to delete."),
        workstationId: z.string().min(1).max(36).optional().describe("Target workstation id when scope is 'local'."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Explicit local MCPs directory if not in default/registered localMcpsDirs."),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "remove_mcp");
      if (denied) return denied;
      try {
        const directory = mcpsDirectory(args.directory);
        const destination = args.scope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT;
        const payload = { kind: "mutation" as const, writes: [], deletes: [], removeFolder: true };

        if (args.scope === "global") {
          const op: McpOperation = {
            toolName: "remove_mcp",
            scope: "global",
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation: null,
            destination,
            payload,
            summary: mcpMutationSummary("remove_mcp", "global", args.name, null, destination, [], 0, true),
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedMcpOperation(op, async () => {
            const removed = await removeGlobalMcp(ctx.ownerUserId, args.name);
            return { removed: true, scope: "global", name: removed.name, workstationId: null, path: removed.path };
          });
          return mcpGateResponse(outcome);
        }

        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);
        if (!workstation) return noWorkstation();

        const op: McpOperation = {
          toolName: "remove_mcp",
          scope: "local",
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          requestedWorkstationId: args.workstationId,
          destination,
          payload,
          summary: mcpMutationSummary("remove_mcp", "local", args.name, workstation.id, destination, [], 0, true),
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };
        const outcome = await runGatedMcpOperation(op, async (fresh) => {
          const target = fresh ?? workstation;
          const params: McpsRemoveParams = {
            config: toAgentConfig(target),
            name: args.name,
            ...(directory ? { directory } : {}),
          };
          const record = asRecord(await hub.rpc(target.id, "mcp.remove", params, MCPS_RPC_TIMEOUT_MS));
          return {
            removed: true,
            scope: "local",
            name: args.name,
            workstationId: target.id,
            path: typeof record.path === "string" ? record.path : null,
          };
        });
        return mcpGateResponse(outcome);
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "list_mcp_tools",
    {
      title: "List tools exposed by an MCP server",
      description:
        "Connects to the configured local or global MCP server strictly on the target PC-Agent (never on the relay) and returns its advertised tools. Gated by the workstation's permission mode and recorded in command_history.",
      inputSchema: {
        name: z.string().regex(MCP_NAME_PATTERN).describe("MCP slug to query."),
        scope: z
          .enum(["auto", "global", "local"])
          .default("auto")
          .optional()
          .describe("'auto' prefers a local MCP on the workstation and falls back to the user's global MCP bundle."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id where the MCP will run. Uses default workstation when omitted."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local MCPs directory (must be inside allowedDirectories)."),
        timeoutMs: z
          .number()
          .int()
          .min(MCP_TIMEOUT_LIMITS.min)
          .max(MCP_TIMEOUT_LIMITS.max)
          .optional()
          .describe(`Execution timeout in ms (${MCP_TIMEOUT_LIMITS.min}..${MCP_TIMEOUT_LIMITS.max}).`),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "list_mcp_tools");
      if (denied) return denied;
      try {
        const directory = mcpsDirectory(args.directory);
        const requestedScope = args.scope ?? "auto";
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);

        // Fail fast via the gate when no workstation exists or it is offline so the refusal is
        // recorded in history and never attempts to read/execute anything on the relay.
        if (!workstation || !hub.isOnline(workstation.id)) {
          const fallbackScope: McpScope = requestedScope === "global" ? "global" : "local";
          const op: McpOperation = {
            toolName: "list_mcp_tools",
            scope: fallbackScope,
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation,
            requestedWorkstationId: args.workstationId,
            destination: fallbackScope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT,
            payload: { kind: "execution" },
            summary: `list_mcp_tools ${fallbackScope} '${args.name}' on ${workstation?.id ?? args.workstationId ?? "default workstation"}`,
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedMcpOperation(op, async () => {
            throw new Error("unreachable");
          });
          return mcpGateResponse(outcome);
        }

        const resolved = await resolveMcpExecutionTarget({
          ownerUserId: ctx.ownerUserId,
          name: args.name,
          requestedScope,
          workstation,
          directory,
        });
        const destination =
          resolved.scope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT;
        // AUD-V20-L14: respect manifest timeoutMs when the caller did not specify an explicit override.
        const timeoutMs = clampMcpTimeoutMs(args.timeoutMs ?? resolved.manifestTimeoutMs);

        const op: McpOperation = {
          toolName: "list_mcp_tools",
          scope: resolved.scope,
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          requestedWorkstationId: args.workstationId,
          destination,
          payload: {
            kind: "execution",
            ...(resolved.transport ? { transport: resolved.transport } : {}),
            ...(resolved.manifestSummary ? { manifestSummary: resolved.manifestSummary } : {}),
            ...(resolved.bundleFiles ? { bundleFiles: resolved.bundleFiles } : {}),
            ...(resolved.supportingFiles ? { supportingFiles: resolved.supportingFiles } : {}),
            ...(resolved.supportingFilesIncomplete
              ? {
                  supportingFilesIncomplete: true,
                  ...(resolved.supportingFilesNote ? { supportingFilesNote: resolved.supportingFilesNote } : {}),
                }
              : {}),
          },
          summary: `list_mcp_tools ${resolved.scope} '${args.name}' on ${workstation.id}`,
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };

        const outcome = await runGatedMcpOperation(op, async (fresh) => {
          const target = fresh ?? workstation;
          let bundleToSend = resolved.bundle;
          // AUD-V20-M01: re-read global MCP bundle post-gate and verify its contentHash has not
          // changed while AI review or human approval was pending.
          if (resolved.scope === "global" && resolved.bundle) {
            const currentBundle = await loadGlobalMcpBundle(ctx.ownerUserId, args.name);
            if (currentBundle.contentHash !== resolved.bundle.contentHash) {
              throw new McpStoreError(
                "conflict",
                `global MCP '${args.name}' changed while awaiting approval; nothing was executed - retry the call`,
              );
            }
            bundleToSend = currentBundle;
          }
          const params: McpToolsListParams = {
            config: toAgentConfig(target),
            ownerId: ctx.clientId,
            scope: resolved.scope,
            name: args.name,
            ...(directory ? { directory } : {}),
            ...(bundleToSend ? { bundle: bundleToSend } : {}),
            ...(resolved.contentHash ? { expectedContentHash: resolved.contentHash } : {}),
            timeoutMs,
          };
          const raw = asRecord(await hub.rpc(target.id, "mcp.tools.list", params, timeoutMs + MCP_EXEC_RPC_GRACE_MS));
          const payload: Record<string, unknown> = {
            ...raw,
            name: args.name,
            scope: resolved.scope,
            workstationId: target.id,
          };
          return payload;
        });
        return mcpGateResponse(outcome);
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );

  server.registerTool(
    "call_mcp_tool",
    {
      title: "Call a tool on an MCP server",
      description:
        "Invokes one tool on a configured local or global MCP server strictly on the target PC-Agent (never on the relay). Gated by the workstation's permission mode and recorded in command_history.",
      inputSchema: {
        name: z.string().regex(MCP_NAME_PATTERN).describe("MCP slug providing the tool."),
        toolName: z.string().min(1).max(256).describe("Name of the MCP tool to invoke."),
        arguments: z
          .record(z.string(), z.unknown())
          .optional()
          .describe("JSON arguments object passed to the MCP tool."),
        description: z
          .string()
          .min(1)
          .max(2_000)
          .describe("One sentence describing the intent; shown to the human or AI reviewer."),
        scope: z
          .enum(["auto", "global", "local"])
          .default("auto")
          .optional()
          .describe("'auto' prefers a local MCP on the workstation and falls back to the user's global MCP bundle."),
        workstationId: z
          .string()
          .min(1)
          .max(36)
          .optional()
          .describe("Target workstation id where the MCP will run. Uses default workstation when omitted."),
        directory: z
          .string()
          .min(1)
          .max(MAX_MCP_DIRECTORY_CHARS)
          .optional()
          .describe("Optional explicit local MCPs directory (must be inside allowedDirectories)."),
        timeoutMs: z
          .number()
          .int()
          .min(MCP_TIMEOUT_LIMITS.min)
          .max(MCP_TIMEOUT_LIMITS.max)
          .optional()
          .describe(`Execution timeout in ms (${MCP_TIMEOUT_LIMITS.min}..${MCP_TIMEOUT_LIMITS.max}).`),
      },
    },
    async (args, extra) => {
      const denied = requireHumanUser(ctx, "call_mcp_tool");
      if (denied) return denied;
      try {
        const directory = mcpsDirectory(args.directory);
        const toolArgs = args.arguments ?? {};
        const argumentsJson = JSON.stringify(toolArgs, null, 2);
        const argsBytes = Buffer.byteLength(argumentsJson, "utf8");
        if (argsBytes > MAX_MCP_REVIEW_BYTES) {
          return failure(
            "file_too_large",
            `call_mcp_tool arguments exceed the ${MAX_MCP_REVIEW_BYTES}-byte review limit (${argsBytes} bytes)`,
          );
        }

        const requestedScope = args.scope ?? "auto";
        const workstation = await targetWorkstation(args.workstationId, ctx.ownerUserId);

        if (!workstation || !hub.isOnline(workstation.id)) {
          const fallbackScope: McpScope = requestedScope === "global" ? "global" : "local";
          const op: McpOperation = {
            toolName: "call_mcp_tool",
            scope: fallbackScope,
            slug: args.name,
            ownerUserId: ctx.ownerUserId,
            workstation,
            requestedWorkstationId: args.workstationId,
            destination: fallbackScope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT,
            payload: {
              kind: "execution",
              mcpToolName: args.toolName,
              argumentsJson,
              description: args.description,
            },
            summary: `call_mcp_tool ${fallbackScope} '${args.name}'.${args.toolName} on ${workstation?.id ?? args.workstationId ?? "default workstation"}: ${args.description}`,
            oauthClientId: ctx.clientId,
            mcpSessionId: mcpSessionId(),
            token: ctx.token,
            ...(extra?.signal ? { signal: extra.signal } : {}),
          };
          const outcome = await runGatedMcpOperation(op, async () => {
            throw new Error("unreachable");
          });
          return mcpGateResponse(outcome);
        }

        const resolved = await resolveMcpExecutionTarget({
          ownerUserId: ctx.ownerUserId,
          name: args.name,
          requestedScope,
          workstation,
          directory,
          reservedPayloadBytes: estimateIndentedSectionBytes("arguments.json", argumentsJson),
        });
        const destination =
          resolved.scope === "global" ? GLOBAL_MCPS_DESTINATION : directory ?? DEFAULT_LOCAL_MCPS_ROOT;
        // AUD-V20-L14: respect manifest timeoutMs when the caller did not specify an explicit override.
        const timeoutMs = clampMcpTimeoutMs(args.timeoutMs ?? resolved.manifestTimeoutMs);

        const op: McpOperation = {
          toolName: "call_mcp_tool",
          scope: resolved.scope,
          slug: args.name,
          ownerUserId: ctx.ownerUserId,
          workstation,
          requestedWorkstationId: args.workstationId,
          destination,
          payload: {
            kind: "execution",
            ...(resolved.transport ? { transport: resolved.transport } : {}),
            ...(resolved.manifestSummary ? { manifestSummary: resolved.manifestSummary } : {}),
            ...(resolved.bundleFiles ? { bundleFiles: resolved.bundleFiles } : {}),
            ...(resolved.supportingFiles ? { supportingFiles: resolved.supportingFiles } : {}),
            ...(resolved.supportingFilesIncomplete
              ? {
                  supportingFilesIncomplete: true,
                  ...(resolved.supportingFilesNote ? { supportingFilesNote: resolved.supportingFilesNote } : {}),
                }
              : {}),
            mcpToolName: args.toolName,
            argumentsJson,
            description: args.description,
          },
          summary: `call_mcp_tool ${resolved.scope} '${args.name}'.${args.toolName} on ${workstation.id}: ${args.description}`,
          oauthClientId: ctx.clientId,
          mcpSessionId: mcpSessionId(),
          token: ctx.token,
          ...(extra?.signal ? { signal: extra.signal } : {}),
        };

        const outcome = await runGatedMcpOperation(op, async (fresh) => {
          const target = fresh ?? workstation;
          let bundleToSend = resolved.bundle;
          // AUD-V20-M01: re-read global MCP bundle post-gate and verify its contentHash has not
          // changed while AI review or human approval was pending.
          if (resolved.scope === "global" && resolved.bundle) {
            const currentBundle = await loadGlobalMcpBundle(ctx.ownerUserId, args.name);
            if (currentBundle.contentHash !== resolved.bundle.contentHash) {
              throw new McpStoreError(
                "conflict",
                `global MCP '${args.name}' changed while awaiting approval; nothing was executed - retry the call`,
              );
            }
            bundleToSend = currentBundle;
          }
          const params: McpToolsCallParams = {
            config: toAgentConfig(target),
            ownerId: ctx.clientId,
            scope: resolved.scope,
            name: args.name,
            toolName: args.toolName,
            arguments: toolArgs,
            ...(directory ? { directory } : {}),
            ...(bundleToSend ? { bundle: bundleToSend } : {}),
            ...(resolved.contentHash ? { expectedContentHash: resolved.contentHash } : {}),
            timeoutMs,
          };
          const raw = asRecord(await hub.rpc(target.id, "mcp.tools.call", params, timeoutMs + MCP_EXEC_RPC_GRACE_MS));
          const payload: Record<string, unknown> = {
            ...raw,
            name: args.name,
            toolName: args.toolName,
            scope: resolved.scope,
            workstationId: target.id,
          };
          return payload;
        });
        return mcpGateResponse(outcome, (value) => value.ok === false || value.isError === true);
      } catch (err) {
        return mcpsFailure(err);
      }
    },
  );
}
