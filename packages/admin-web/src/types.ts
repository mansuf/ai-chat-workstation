/** DTOs mirrored from packages/shared/src/types.ts; admin-web never imports server code. */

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

/**
 * Mirrors `ResolvedShell` in packages/shared/src/types.ts: the shell the agent actually resolved on
 * its own machine, fallback included, so the console stops showing a preference the agent quietly
 * overrode (AUD-NEW-M06).
 */
export interface ResolvedShell {
  kind: ShellKind;
  executable: string;
  fallback: boolean;
}

export interface Workstation {
  id: string;
  ownerUserId?: string;
  name: string;
  hostname: string;
  osPlatform: string;
  arch: string;
  agentVersion: string | null;
  status: WorkstationStatus;
  lastSeenAt: string | null;
  activeFolder: string | null;
  allowedDirectories: string[];
  /** Roots searched for local skills, in order; each entry must resolve inside allowedDirectories. */
  localSkillsDirs: string[];
  /** Roots searched for local MCP servers, in order; each entry must resolve inside allowedDirectories. */
  localMcpsDirs?: string[];
  blockedCommands: string[];
  blockedCommandsEnabled: boolean;
  directoryScopeEnabled?: boolean;
  symlinkGuardEnabled?: boolean;
  secretFileFilterEnabled?: boolean;
  childEnvSanitizationEnabled?: boolean;
  shellPreference: ShellPreference;
  /** Absent for an offline workstation or a pre-hello agent: nothing has been resolved yet. */
  resolvedShell?: ResolvedShell | null;
  permissionMode: PermissionMode;
  fullAccessAcknowledgedAt: string | null;
  isDefault: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface LiveWorkstation extends Workstation {
  online: boolean;
}

export interface AdminUser {
  id: string;
  username: string;
  email: string | null;
  isActive: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface AdminSessionInfo {
  userId: string;
  username: string;
  email: string | null;
  isActive: boolean;
  csrfToken: string;
  expiresAt: string;
}

/** Normalized active session state used across the console shell. */
export interface ConsoleSession {
  userId: string;
  username: string;
  email: string | null;
  isActive: boolean;
  csrfToken: string;
  expiresAt?: string;
}

/** Accepts both `{ user: AdminSessionInfo }` and legacy `{ user: { id, ... }, csrfToken }`. */
export interface AuthResponsePayload {
  user: {
    id?: string;
    userId?: string;
    username: string;
    email?: string | null;
    isActive?: boolean;
    csrfToken?: string;
    expiresAt?: string;
  };
  csrfToken?: string;
}

export type OAuthGrantType = "authorization_code" | "refresh_token" | "client_credentials";

export interface OAuthClient {
  id: string;
  ownerUserId?: string;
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

/** `POST /api/oauth-clients/:id/rotate-secret` (AUD-V15-L01). */
export interface RotateSecretResponse {
  clientSecret: string;
  revokedTokens: number;
  usedAuthCodes: number;
  sessionsClosed: boolean;
  closedSessions?: number | null;
}

/** `PATCH /api/oauth-clients/:id`: includes session-close status on deactivation (AUD-V15-L01). */
export interface UpdateOAuthClientResponse {
  client: OAuthClient;
  sessionsClosed?: boolean;
  closedSessions?: number | null;
}

/** `DELETE /api/oauth-clients/:id`: optional session-close telemetry. */
export interface DeleteOAuthClientResponse {
  ok: boolean;
  sessionsClosed?: boolean;
  closedSessions?: number | null;
}

export interface ApprovalRequest {
  id: string;
  executionId: string;
  workstationId: string;
  ownerUserId?: string;
  workstationName?: string;
  oauthClientId: string | null;
  toolName: string;
  codeSnippet: string;
  /** Caller intent from `execute_code`'s `description` arg; shown to the reviewer (AUD-M04). */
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

export interface ToolCallRecord {
  name: string;
  argsJson: string;
  ok: boolean;
  error: string | null;
  durationMs: number;
  resultPreview: string | null;
}

export interface CommandHistoryEntry {
  id: string;
  workstationId: string;
  ownerUserId?: string;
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
  /** JSON text of the sandbox's top-level return value, when it produced one (AUD-C03). */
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

/* Processes */

export type ProcStatus = "running" | "stopping" | "exited" | "stopped" | "killed";
export type ProcFilter = "all" | ProcStatus;

export interface AdminProcInfo {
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
  ownerId: string;
}

export interface AdminProcStatusResult {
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
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  ownerId: string;
}

export interface ProcessRow extends AdminProcInfo {
  workstationId: string;
  workstationName: string;
}

export interface ProcessSource {
  workstationId: string;
  workstationName: string;
  online: boolean;
  error: string | null;
}

export interface ProcessesResponse {
  processes: ProcessRow[];
  workstations: ProcessSource[];
}

export interface WorkstationProcessesResponse {
  workstationId: string;
  processes: AdminProcInfo[];
}

export interface ProcessDetailResponse {
  process: AdminProcStatusResult;
}

export interface ProcessActionResult {
  procId?: string;
  status?: ProcStatus;
  stopped?: boolean;
  stillRunning?: boolean;
  message?: string;
}

/* Global skills */

export interface SkillSummary {
  name: string;
  scope: "local" | "global";
  description: string | null;
  tags: string[];
  version: string | null;
  path: string;
  files: string[];
  workstationId: string | null;
  updatedAt: string | null;
}

export interface GlobalSkillDetail extends SkillSummary {
  content: string;
  filePath?: string;
  fileContent?: string;
}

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

export type SkillFileMap = Record<string, string>;

export interface GlobalSkillMutationResponse {
  skill?: SkillSummary;
  name?: string;
}

export interface GlobalSkillWriteResult {
  skill: SkillSummary;
  writtenFiles: string[];
  deletedFiles: string[];
}

export interface GlobalSkillDeleteResult {
  name: string;
  path: string;
}

/* Global MCPs */

export type McpTransport = "stdio" | "http";
export type McpScope = "local" | "global";

export interface McpManifest {
  name?: string;
  description?: string;
  version?: string;
  tags?: string[];
  transport: McpTransport;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export interface McpSummary {
  name: string;
  scope: McpScope;
  transport: McpTransport;
  description: string | null;
  tags: string[];
  version: string | null;
  path: string;
  files: string[];
  workstationId: string | null;
  updatedAt: string | null;
  manifest: McpManifest;
}

export interface McpDetail extends McpSummary {
  manifestRaw: string;
  filePath?: string;
  fileContent?: string;
}

export type McpFileMap = Record<string, string>;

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

export interface GlobalMcpWriteResult {
  mcp: McpSummary;
  writtenFiles: string[];
  deletedFiles: string[];
}

export interface GlobalMcpDeleteResult {
  name: string;
  path: string;
}

/* Config sync */

export interface ConfigSyncStatus {
  delivered: boolean;
  acknowledged: boolean;
  reason?: string;
  localSkillsDirs?: string[];
  localMcpsDirs?: string[];
}

export interface WorkstationPatchResponse {
  workstation: Workstation;
  sync?: ConfigSyncStatus | null;
}

export interface SyncConfigResponse {
  sync: ConfigSyncStatus;
}

export interface RotateWorkstationTokenResponse {
  workstation: Workstation;
  agentToken: string;
  disconnected: boolean;
}

/* AI review policy & Settings */

export type AiReviewConcern =
  | "scope_escape"
  | "destructive"
  | "exfiltration"
  | "persistence_privilege"
  | "blocked_command"
  | "prompt_injection"
  | "resource_abuse"
  | "ambiguous_intent";

export type AiReviewConcernAction = "reject" | "escalate";
export type AiReviewMaxRisk = "low" | "medium";

export interface AiReviewPolicy {
  allowedRules: string[];
  deniedRules: string[];
  escalateRules: string[];
  maxAutoApproveRisk: AiReviewMaxRisk;
  minApproveProbability: number;
  concernActions: Record<AiReviewConcern, AiReviewConcernAction>;
  customInstructions: string;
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

export interface PublicBootstrapResponse {
  authenticated: boolean;
  user?: AuthResponsePayload["user"];
  csrfToken?: string;
  registrationEnabled: boolean;
  relayMcpUrl: string;
  relayWsUrl: string;
  defaultLimits: StorageLimitsHostCaps;
}

export interface UserAiReviewSettings {
  baseUrl: string;
  endpointPath?: string;
  /** Only ever the mask: '' when no personal key is stored, '********' when one is (GWA-I2). */
  apiKey: string;
  model: string;
  timeoutMs: number;
}

export interface SystemSettings {
  aiReview: {
    baseUrl: string;
    endpointPath?: string;
    /** Only ever the mask: '' when no key is stored, '********' when one is (GWA-I2). */
    apiKey: string;
    model: string;
    timeoutMs: number;
    policy?: AiReviewPolicy;
  };
  approvalTimeoutMs: number;
  maxOutputBytes: number;
}

export interface UserSettings {
  userId: string;
  aiReview: UserAiReviewSettings;
  aiReviewPolicy: AiReviewPolicy;
  approvalTimeoutMs: number;
  maxOutputBytes: number;
  storageLimits?: UserStorageLimits;
  updatedAt: string;
}

export interface AiReviewerPublicStatus {
  configured: boolean;
  model: string;
  envKeyConfigured?: boolean;
  source: "user" | "server" | "none";
  serverDefaultBaseUrl?: string;
  serverDefaultEndpointPath?: string;
  serverDefaultModel?: string;
  serverDefaultTimeoutMs?: number;
}

export interface SettingsView {
  userSettings: UserSettings;
  aiReviewerStatus: AiReviewerPublicStatus;
  storageLimitsHostCaps?: StorageLimitsHostCaps;
}

export interface UpdateSettingsBody {
  userSettings: {
    aiReview?: {
      baseUrl?: string;
      endpointPath?: string;
      apiKey?: string;
      clearApiKey?: boolean;
      model?: string;
      timeoutMs?: number;
    };
    aiReviewPolicy?: AiReviewPolicy;
    approvalTimeoutMs?: number;
    maxOutputBytes?: number;
    storageLimits?: {
      globalSkills?: Partial<GlobalStoreLimits>;
      globalMcps?: Partial<GlobalStoreLimits>;
    };
  };
}

export interface AgentEnvTemplate {
  relayUrl: string;
  workstationId: string;
  agentToken: string;
}

export interface CreateWorkstationResponse {
  workstation: Workstation;
  agentToken: string;
  envTemplate: AgentEnvTemplate;
  startScripts: { windows: string; unix: string };
}

export interface HistoryPage {
  entries: CommandHistoryEntry[];
  total: number;
  page: number;
  pageSize: number;
}

export interface WorkstationStatusEventPayload {
  workstationId: string;
  status: WorkstationStatus;
  lastSeenAt: string;
}

export interface EventPayloadMap {
  "approval.request": ApprovalRequest;
  "approval.closed": { id: string; status?: ApprovalStatus; decidedVia?: DecisionVia | null };
  "workstation.status": WorkstationStatusEventPayload;
}

export type SseEvent = {
  [K in keyof EventPayloadMap]: { type: K; payload: EventPayloadMap[K] };
}[keyof EventPayloadMap];

export type LoginResponse = AuthResponsePayload;
export type MeResponse = AuthResponsePayload;

export interface DeleteAccountResult {
  ok: boolean;
  deleted: boolean;
  revocation?: {
    closedSessions: number;
    disconnectedWorkstations: number;
    purgedStorage: boolean;
    expiredApprovals?: number;
  };
}

export interface AiReviewTestResult {
  ok: boolean;
  status: number;
  latencyMs: number;
  model?: string;
  error?: string;
  reply?: string | null;
}

export type TestRouterResponse = AiReviewTestResult;
