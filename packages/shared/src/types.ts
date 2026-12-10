/**
 * Domain model shared by the MCP relay, admin server and PC agent.
 * Every DTO here uses camelCase; the DB layer aliases snake_case columns to these names.
 */

export type PermissionMode = "request_review" | "auto" | "full_access";
export type WorkstationStatus = "online" | "offline";
export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";
export type DecisionVia = "admin_web" | "local_pc";
export type ReviewStatus =
  | "approved"
  | "rejected"
  | "auto_approved"
  | "auto_rejected"
  | "full_access"
  | "expired"
  | "blocked";
export type ExitStatus = "ok" | "error" | "timeout" | "blocked";
export type ShellKind = "pwsh" | "powershell" | "cmd" | "git-bash" | "bash" | "zsh" | "custom";

export interface ShellPreference {
  shell: ShellKind;
  customPath?: string;
  args?: string[];
}

/** The shell the agent actually resolved, fallback included, so the console stops showing a preference it silently overrode. */
export interface ResolvedShell {
  kind: ShellKind;
  executable: string;
  fallback: boolean;
}

export interface Workstation {
  id: string;
  ownerUserId: string;
  name: string;
  hostname: string;
  osPlatform: string;
  arch: string;
  agentVersion: string | null;
  status: WorkstationStatus;
  lastSeenAt: string | null;
  activeFolder: string | null;
  allowedDirectories: string[];
  /** Roots searched for local skills, in order; each entry must resolve inside allowedDirectories to be usable. */
  localSkillsDirs: string[];
  /** Roots searched for local MCPs, in order; each entry must resolve inside allowedDirectories to be usable. */
  localMcpsDirs: string[];
  blockedCommands: string[];
  /** Whether blocked-command presets, custom patterns and shape checks are enforced on this workstation (default true). */
  blockedCommandsEnabled: boolean;
  /** Whether filesystem and shell paths are restricted to activeFolder and allowedDirectories (default true). */
  directoryScopeEnabled?: boolean;
  /** Whether symlinks resolving outside activeFolder / allowedDirectories are rejected (default true). */
  symlinkGuardEnabled?: boolean;
  /** Whether glob and grep hide built-in secret files and directories such as .env and .ssh (default true). */
  secretFileFilterEnabled?: boolean;
  /** Whether caller-supplied loader/toolchain env overrides are stripped from spawned children (default true; agent credentials stay protected regardless). */
  childEnvSanitizationEnabled?: boolean;
  shellPreference: ShellPreference;
  permissionMode: PermissionMode;
  fullAccessAcknowledgedAt: string | null;
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

/** Workstation shape pushed down to the PC agent over WSS. Never carries token material. */
export type AgentConfig = Pick<
  Workstation,
  | "id"
  | "activeFolder"
  | "allowedDirectories"
  | "localSkillsDirs"
  | "localMcpsDirs"
  | "blockedCommands"
  | "blockedCommandsEnabled"
  | "directoryScopeEnabled"
  | "symlinkGuardEnabled"
  | "secretFileFilterEnabled"
  | "childEnvSanitizationEnabled"
  | "shellPreference"
  | "permissionMode"
>;

/** `get_workspace_info` payload: the workstation row plus the hub's live `online` view (never the stored status). */
export interface WorkspaceInfo {
  id: string;
  name: string;
  hostname: string;
  osPlatform: string;
  arch: string;
  agentVersion: string | null;
  online: boolean;
  activeFolder: string | null;
  allowedDirectories: string[];
  localSkillsDirs: string[];
  localMcpsDirs: string[];
  blockedCommandsEnabled: boolean;
  directoryScopeEnabled?: boolean;
  symlinkGuardEnabled?: boolean;
  secretFileFilterEnabled?: boolean;
  childEnvSanitizationEnabled?: boolean;
  permissionMode: PermissionMode;
  shellPreference: ShellPreference;
  isDefault: boolean;
  lastSeenAt: string | null;
  /** Absent for an offline workstation or a v1.3.0 agent: there is no resolved shell to report. */
  resolvedShell?: ResolvedShell;
}

export interface AdminUser {
  id: string;
  username: string;
  email: string | null;
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AdminSessionInfo {
  userId: string;
  username: string;
  email: string | null;
  isActive: boolean;
  csrfToken: string;
  expiresAt: string;
}

export interface OAuthClient {
  id: string;
  ownerUserId: string;
  clientId: string;
  name: string;
  description: string | null;
  redirectUris: string[];
  grantTypes: string[];
  scopes: string[];
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalRequest {
  id: string;
  executionId: string;
  workstationId: string;
  ownerUserId: string;
  workstationName?: string;
  oauthClientId: string | null;
  toolName: string;
  codeSnippet: string;
  /** Caller-supplied intent, shown to the human reviewer next to the code. */
  description: string | null;
  activeFolder: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedVia: DecisionVia | null;
  decisionReason: string | null;
  expiresAt: string;
  createdAt: string;
  decidedAt: string | null;
}

/** What the PC agent needs to render its native popup. */
export interface ApprovalPopupPayload {
  id: string;
  executionId: string;
  workstationId: string;
  toolName: string;
  codeSnippet: string;
  description: string | null;
  activeFolder: string;
  expiresAt: string;
}

export interface AiReviewResult {
  decision: "approve" | "reject" | "escalate";
  risk: "low" | "medium" | "high" | "critical";
  reason: string;
}

/**
 * Concern classes the reviewer can name. The first seven are hard concerns: built-in fail-closed rules
 * always override an auto-approve to `reject`, because those classes describe an escape rather than a
 * bad judgement call. `ambiguous_intent` is the only soft concern: it escalates to a human popup by
 * default, and the operator may tighten it to `reject`.
 */
export type AiReviewConcern =
  | "scope_escape"
  | "destructive"
  | "exfiltration"
  | "persistence_privilege"
  | "blocked_command"
  | "prompt_injection"
  | "resource_abuse"
  | "ambiguous_intent";

/** What the operator decided a matched concern ends in (`allow` is absent because fail-closed rules forbid it). */
export type AiReviewConcernAction = "reject" | "escalate";

/** Highest risk the reviewer may auto-approve. `high` and `critical` are absent: neither is ever auto-approved. */
export type AiReviewMaxRisk = "low" | "medium";

/**
 * Operator decision policy layered over the AI reviewer's verdict (v1.5.0 Item 6).
 *
 * The bounds below are enforced by the normaliser, not by this type: a stored row is untrusted input, so
 * `normalizeAiReviewPolicy()` clamps it rather than throwing — every rule list is cut to 50 entries of at
 * most 300 characters each, `minApproveProbability` is clamped to 0.60..0.99, and `customInstructions`
 * is cut to 2,000 characters. The defaults and that normaliser both live in config.ts
 * (`DEFAULT_AI_REVIEW_POLICY`, `normalizeAiReviewPolicy`), so this file stays type-only.
 */
export interface AiReviewPolicy {
  /** Instructions a matching call may proceed under without a human. */
  allowedRules: string[];
  /** Instructions that always reject, whatever the model returned. */
  deniedRules: string[];
  /** Instructions that always go to a human. */
  escalateRules: string[];
  maxAutoApproveRisk: AiReviewMaxRisk;
  /** Model self-reported confidence an approval needs to execute instead of escalating; 0.60..0.99. */
  minApproveProbability: number;
  /** Complete on purpose: a new concern class then has to name its action instead of silently defaulting. */
  concernActions: Record<AiReviewConcern, AiReviewConcernAction>;
  /** Operator guidance appended to the reviewer's system prompt, max 2,000 characters. */
  customInstructions: string;
}

export interface ToolCallRecord {
  name: string;
  argsJson: string;
  ok: boolean;
  error: string | null;
  durationMs: number;
  resultPreview: string | null;
}

export interface ExecuteCodeResult {
  executionId: string;
  exitStatus: ExitStatus;
  stdoutText: string;
  /** JSON text of the sandbox's top-level `return` value, when it produced one. */
  returnValueJson: string | null;
  stderrText: string;
  durationMs: number;
  toolCalls: ToolCallRecord[];
  reviewStatus: ReviewStatus;
  aiReview: AiReviewResult | null;
  blockedReason?: string;
}

export interface CommandHistoryEntry {
  id: string;
  workstationId: string;
  ownerUserId: string;
  workstationName?: string;
  oauthClientId: string | null;
  mcpSessionId: string | null;
  toolName: string;
  codeSnippet: string;
  toolCalls: ToolCallRecord[];
  activeFolder: string | null;
  permissionMode: PermissionMode | null;
  reviewStatus: ReviewStatus;
  aiReviewVerdict: string | null;
  aiReviewReason: string | null;
  humanDecisionBy: string | null;
  humanDecisionVia: DecisionVia | null;
  exitStatus: ExitStatus | null;
  stdoutText: string | null;
  resultJson: string | null;
  stderrText: string | null;
  durationMs: number | null;
  createdAt: string;
}

export interface DirEntry {
  name: string;
  path: string;
  isDir: boolean;
  sizeBytes: number | null;
}

export interface DirListing {
  path: string;
  parent: string | null;
  entries: DirEntry[];
}

/** `stopping` is a soft stop in flight; `stopped` is one that landed and `killed` is a forced end. */
export type ProcStatus = "running" | "stopping" | "exited" | "stopped" | "killed";

export interface ProcInfo {
  procId: string;
  pid: number;
  command: string;
  /** Working directory the command was spawned in; it was scope-checked at start, so it may not still be allowed. */
  cwd: string;
  status: ProcStatus;
  /** Exit code once the child is gone; null while it runs and null when it was killed. */
  exitCode: number | null;
  /** Signal that ended the child; null while it runs and null when it exited on its own. */
  signal: string | null;
  startedAt: string;
  /** Set once the child is gone, however it ended; null while it runs, so uptimeMs stays meaningful. */
  endedAt: string | null;
  uptimeMs: number;
}

/** One process snapshot behind `tools.procStatus`: identity, lifecycle and captured output in a single call. */
export interface ProcStatusResult {
  procId: string;
  pid: number;
  command: string;
  cwd: string;
  status: ProcStatus;
  exitCode: number | null;
  signal: string | null;
  startedAt: string;
  endedAt: string | null;
  uptimeMs: number;
  stdout: string;
  stderr: string;
  /** Both flags are true when the stream hit the output cap, so the text above is a tail, not the whole stream. */
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

/** Admin view of a background job: the owning OAuth client is the field a sandbox tool never sees. */
export interface AdminProcInfo extends ProcInfo {
  ownerId: string;
}

/** Admin process snapshot: the owner-scoped status plus the owning OAuth client id. */
export interface AdminProcStatusResult extends ProcStatusResult {
  ownerId: string;
}

export type SkillScope = "local" | "global";

/** One skill folder. `path` is the folder on the machine that owns it; `files` are paths relative to it. */
export interface SkillSummary {
  name: string;
  scope: SkillScope;
  /** From SKILL.md frontmatter; null when the file declares none. */
  description: string | null;
  tags: string[];
  version: string | null;
  path: string;
  files: string[];
  /** Null for global skills: only a local skill belongs to one workstation. */
  workstationId: string | null;
  updatedAt: string | null;
}

/** `read_skill` payload: the summary plus SKILL.md, and optionally one supporting file. */
export interface SkillDetail extends SkillSummary {
  content: string;
  filePath?: string;
  fileContent?: string;
}

/** Relative path to UTF-8 content, used to create or overwrite a skill's supporting files. */
export type SkillFileMap = Record<string, string>;

/** Global skill store quota, shipped with every listing so the console needs no second call. */
export interface GlobalSkillsUsage {
  folders: number;
  maxFolders: number;
  bytes: number;
  maxBytes: number;
}

export interface GlobalSkillsListResponse {
  skills: SkillSummary[];
  usage: GlobalSkillsUsage;
}

/** Result of updating a per-user global skill (`PUT /internal/users/:userId/skills/global/:name`). */
export interface GlobalSkillWriteResult {
  skill: SkillSummary;
  writtenFiles: string[];
  deletedFiles: string[];
}

/** Result of deleting a per-user global skill (`DELETE /internal/users/:userId/skills/global/:name`). */
export interface GlobalSkillDeleteResult {
  name: string;
  path: string;
}

export type McpTransport = "stdio" | "http";
export type McpScope = "local" | "global";

/** Validated `mcp.json` manifest describing one MCP server (executed strictly on PC-Agent, never on the relay). */
export interface McpManifest {
  name?: string;
  description?: string;
  version?: string;
  tags?: string[];
  transport: McpTransport;
  /** Required when `transport === "stdio"`: executable name or relative path inside the MCP folder. */
  command?: string;
  /** Optional for `stdio`: command arguments (max 64 entries, each max 1024 chars). */
  args?: string[];
  /** Optional for `stdio`: "." (MCP folder), "active_folder", or an allowed directory path. */
  cwd?: string;
  /** Optional for `stdio`: environment overrides filtered through `childEnv()` on PC-Agent. */
  env?: Record<string, string>;
  /** Required when `transport === "http"`: http:// or https:// endpoint dialed ONLY by PC-Agent. */
  url?: string;
  /** Optional for `http`: bounded non-control HTTP headers. */
  headers?: Record<string, string>;
  /** Per-call execution timeout in ms (1_000..120_000, default 30_000). */
  timeoutMs?: number;
}

/** One MCP server folder. `path` is the folder on the machine that owns it (slug-only for global); `files` are paths relative to it. */
export interface McpSummary {
  name: string;
  scope: McpScope;
  transport: McpTransport;
  /** From mcp.json; null when the manifest declares none. */
  description: string | null;
  tags: string[];
  version: string | null;
  path: string;
  files: string[];
  /** Null for global MCPs: only a local MCP belongs to one workstation. */
  workstationId: string | null;
  updatedAt: string | null;
  manifest: McpManifest;
  /** True on a global MCP when a local MCP with the same slug exists in the same listing (AUD-V20-H02). */
  shadowedByLocal?: boolean;
  /** True on a local MCP when a global MCP with the same slug exists in the same listing (AUD-V20-H02). */
  shadowsGlobal?: boolean;
}

/** `read_mcp` payload: the summary plus raw mcp.json, and optionally one supporting file. */
export interface McpDetail extends McpSummary {
  manifestRaw: string;
  /** Canonical SHA-256 content hash of the MCP folder computed via computeMcpContentHash (AUD-V20-M01). */
  contentHash?: string;
  filePath?: string;
  fileContent?: string;
}

/** Relative path to UTF-8 content, used to create or overwrite an MCP folder's supporting files. */
export type McpFileMap = Record<string, string>;

/**
 * Serialized MCP folder packaged by the relay and streamed over WSS to PC-Agent for local execution.
 * The relay only reads and hashes the stored bundle; it never spawns, imports, or connects to it.
 */
export interface McpBundle {
  name: string;
  scope: McpScope;
  contentHash: string;
  manifestRaw: string;
  manifest: McpManifest;
  files: McpFileMap;
}

export interface McpToolInfo {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

/** Result payload of the `mcp.tools.list` RPC returned by PC-Agent. */
export interface McpToolsListResult {
  tools: McpToolInfo[];
  durationMs: number;
}

/** Result payload of the `mcp.tools.call` RPC returned by PC-Agent. */
export interface McpToolCallResult {
  ok: boolean;
  isError?: boolean;
  content: unknown[];
  structuredContent?: unknown;
  durationMs: number;
  stderr?: string;
}

/** Per-user global MCP store quota, shipped with every listing so the console needs no second call. */
export interface GlobalMcpsUsage {
  folders: number;
  maxFolders: number;
  bytes: number;
  maxBytes: number;
}

export interface GlobalMcpsListResponse {
  mcps: McpSummary[];
  usage: GlobalMcpsUsage;
}

/** Result of updating a per-user global MCP (`PUT /internal/users/:userId/mcps/global/:name`). */
export interface GlobalMcpWriteResult {
  mcp: McpSummary;
  writtenFiles: string[];
  deletedFiles: string[];
}

/** Result of deleting a per-user global MCP (`DELETE /internal/users/:userId/mcps/global/:name`). */
export interface GlobalMcpDeleteResult {
  name: string;
  path: string;
}

/** Relay -> admin answer for one config push; the console reuses it for the sync badge (v1.5.0 Item 7). */
export interface ConfigSyncStatus {
  delivered: boolean;
  acknowledged: boolean;
  reason?: string;
  localSkillsDirs?: string[];
  localMcpsDirs?: string[];
}

export interface GlobalStoreLimits {
  maxFolders: number;
  maxBytes: number;
}

export interface UserStorageLimits {
  globalSkills: GlobalStoreLimits;
  globalMcps: GlobalStoreLimits;
}

export interface StorageLimitsHostCaps {
  globalSkills: GlobalStoreLimits;
  globalMcps: GlobalStoreLimits;
}

export interface AiReviewSettings {
  baseUrl: string;
  /** Optional custom decision endpoint path appended to `baseUrl` (defaults to `"/v1/systemone"`). */
  endpointPath?: string;
  apiKey: string;
  model: string;
  timeoutMs: number;
  /**
   * System-wide fallback decision policy. Optional in the stored shape on purpose: a settings row
   * written before v1.5.0 carries no policy, and `normalizeAiReviewPolicy()` turns that absence into
   * the defaults. Per-user overrides live in `user_settings`.
   */
  policy?: AiReviewPolicy;
}

export interface SystemSettings {
  aiReview: AiReviewSettings;
  approvalTimeoutMs: number;
  maxOutputBytes: number;
}

/** Per-user AI reviewer connection settings (`apiKey` is write-only masked as `""` or `"********"` in API responses). */
export interface UserAiReviewSettings {
  baseUrl: string;
  /** Optional custom decision endpoint path appended to `baseUrl` (defaults to `"/v1/systemone"`). */
  endpointPath?: string;
  apiKey: string;
  model: string;
  timeoutMs: number;
}

/** Per-user AI reviewer connection, decision policy, execution limits, and storage quotas stored in `user_settings`. */
export interface UserSettings {
  userId: string;
  aiReview: UserAiReviewSettings;
  aiReviewPolicy: AiReviewPolicy;
  approvalTimeoutMs: number;
  maxOutputBytes: number;
  storageLimits: UserStorageLimits;
  updatedAt: string;
}

/** Non-sensitive reviewer availability indicator shown to every user (never exposes any API key). */
export interface AiReviewerPublicStatus {
  configured: boolean;
  model: string;
  /** True when the relay has a fallback AI_REVIEW_API_KEY configured in its host environment (AUD-V20-L15). */
  envKeyConfigured?: boolean;
  /** Source of the active AI reviewer API key for this user, without revealing any secret. */
  source: "user" | "server" | "none";
  /** Non-secret server default base URL used when the user has not configured a personal override. */
  serverDefaultBaseUrl?: string;
  /** Non-secret server default endpoint path used when the user has not configured a personal override. */
  serverDefaultEndpointPath?: string;
  /** Non-secret server default model used when the user has not configured a personal override. */
  serverDefaultModel?: string;
  /** Non-secret server default timeout (ms) used when the user has not configured a personal override. */
  serverDefaultTimeoutMs?: number;
}

/**
 * Effective settings resolved for one user on the relay (per-user `user_settings` AI reviewer
 * connection, policy, execution limits & clamped storage quotas, falling back to `system_settings`
 * / host env defaults with same-origin API key isolation).
 */
export interface EffectiveUserSettings {
  userId: string;
  aiReview: {
    baseUrl: string;
    endpointPath: string;
    apiKey: string;
    model: string;
    timeoutMs: number;
    policy: AiReviewPolicy;
  };
  approvalTimeoutMs: number;
  maxOutputBytes: number;
  storageLimits: UserStorageLimits;
}

/**
 * Shared response shape for `GET /api/settings` and `PUT /api/settings`.
 * Identical for every user: carries personal `userSettings` (with `aiReview.apiKey` masked as `""`
 * or `"********"`), non-secret `aiReviewerStatus`, and host-configured `storageLimitsHostCaps`.
 */
export interface SettingsView {
  userSettings: UserSettings;
  aiReviewerStatus: AiReviewerPublicStatus;
  storageLimitsHostCaps: StorageLimitsHostCaps;
}

/** Non-sensitive public bootstrap payload returned by `GET /api/public/bootstrap`. */
export interface PublicBootstrapResponse {
  authenticated: boolean;
  user?: AdminUser;
  csrfToken?: string;
  registrationEnabled: boolean;
  relayMcpUrl: string;
  relayWsUrl: string;
  defaultLimits: StorageLimitsHostCaps;
}
