/**
 * Pure console helpers without React or DOM dependencies, so bun:test covers all stateful
 * formatting, policy clamping, quota, sync, and MCP manifest logic directly.
 */
import type {
  AiReviewConcern,
  AiReviewConcernAction,
  AiReviewPolicy,
  AiReviewerPublicStatus,
  ApprovalRequest,
  AuthResponsePayload,
  ConfigSyncStatus,
  ConsoleSession,
  GlobalMcpsUsage,
  GlobalSkillsUsage,
  LiveWorkstation,
  McpManifest,
  McpTransport,
  OAuthGrantType,
  ResolvedShell,
  ShellKind,
  ShellPreference,
  WorkstationStatusEventPayload,
} from "./types.ts";

/** Mirrors MIN_PASSWORD_LENGTH in packages/admin-server/src/secrets.ts. */
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_BYTES = 1_024;
export const MIN_USERNAME_LENGTH = 3;
export const MAX_USERNAME_LENGTH = 64;
export const USERNAME_PATTERN = /^[a-zA-Z0-9._-]+$/;
export const DELETE_ACCOUNT_PHRASE = "DELETE MY ACCOUNT";

/** Normalizes both `{ user: AdminSessionInfo }` and `{ user: { id, ... }, csrfToken }` responses. */
export function normalizeAuthSession(payload: AuthResponsePayload): ConsoleSession {
  const userId = payload.user.userId ?? payload.user.id ?? "";
  const csrfToken = payload.csrfToken ?? payload.user.csrfToken ?? "";
  const email =
    typeof payload.user.email === "string" && payload.user.email.trim() !== ""
      ? payload.user.email.trim()
      : null;
  const isActive = payload.user.isActive !== false;
  return {
    userId,
    username: payload.user.username,
    email,
    isActive,
    csrfToken,
    expiresAt: payload.user.expiresAt,
  };
}

/** One comparison shape for operator-pasted paths: separators unified, trailing slash dropped. */
export function normalizeFolderPath(value: string): string {
  return value
    .trim()
    .replace(/\\/g, "/")
    .replace(/\/{2,}/g, "/")
    .replace(/\/+$/, "")
    .toLowerCase();
}

/** Console-side scope hint; the PC agent path guard remains the authoritative boundary. */
export function folderInScope(folder: string, allowedDirectories: string[]): boolean {
  if (folder.trim() === "") return true;
  const target = normalizeFolderPath(folder);
  return allowedDirectories.some((directory) => {
    if (directory.trim() === "") return false;
    const root = normalizeFolderPath(directory);
    if (target === root) return true;
    return root === "" ? target.startsWith("/") : target.startsWith(`${root}/`);
  });
}

/** "No preference" is stored as custom-with-no-path so the server OS never overrides the workstation. */
export function isAutomaticShell(pref: ShellPreference): boolean {
  return pref.shell === "custom" && (pref.customPath ?? "").trim() === "";
}

const SHELLS_A_PLATFORM_CANNOT_PROVIDE: Partial<Record<string, ShellKind[]>> = {
  win32: ["bash", "zsh"],
  linux: ["powershell", "cmd"],
  darwin: ["powershell", "cmd"],
};

export function describeShellStatus(input: {
  osPlatform: string;
  shellPreference: ShellPreference;
  resolvedShell?: ResolvedShell | null;
}): { actual: string | null; warning: string | null } {
  const { osPlatform, shellPreference, resolvedShell } = input;
  const actual = resolvedShell ? `${resolvedShell.kind}: ${resolvedShell.executable}` : null;

  if (isAutomaticShell(shellPreference)) return { actual, warning: null };

  if (resolvedShell?.fallback === true) {
    return {
      actual,
      warning: `The configured shell was not available on this workstation, so the agent is running ${resolvedShell.kind} instead.`,
    };
  }
  if (resolvedShell) return { actual, warning: null };

  const platform = osPlatform.trim().toLowerCase();
  const unavailable = SHELLS_A_PLATFORM_CANNOT_PROVIDE[platform];
  if (!unavailable || shellPreference.shell === "custom") return { actual, warning: null };
  if (!unavailable.includes(shellPreference.shell)) return { actual, warning: null };

  return {
    actual,
    warning: `A ${platform} workstation cannot provide ${shellPreference.shell}, so the agent will use its own default until you pick another shell.`,
  };
}

export function applyWorkstationStatus(
  workstations: LiveWorkstation[] | null,
  payload: WorkstationStatusEventPayload,
): LiveWorkstation[] | null {
  if (!workstations) return workstations;
  return workstations.map((workstation) =>
    workstation.id === payload.workstationId
      ? {
          ...workstation,
          online: payload.status === "online",
          status: payload.status,
          lastSeenAt: payload.lastSeenAt,
        }
      : workstation,
  );
}

/** The server's pending list wins so approvals decided on the PC leave the queue cleanly. */
export function reconcilePendingApprovals(
  current: ApprovalRequest[],
  pending: ApprovalRequest[],
): ApprovalRequest[] {
  const serverIds = new Set(pending.map((approval) => approval.id));
  const kept = current.filter((approval) => serverIds.has(approval.id));
  const keptIds = new Set(kept.map((approval) => approval.id));
  return [...kept, ...pending.filter((approval) => !keptIds.has(approval.id))];
}

export function visibleApproval(
  approvals: ApprovalRequest[],
  dismissed: ReadonlySet<string>,
): ApprovalRequest | null {
  return approvals.find((approval) => !dismissed.has(approval.id)) ?? null;
}

export function hiddenApprovals(
  approvals: ApprovalRequest[],
  dismissed: ReadonlySet<string>,
): ApprovalRequest[] {
  return approvals.filter((approval) => dismissed.has(approval.id));
}

export const OAUTH_GRANT_TYPES: readonly OAuthGrantType[] = [
  "authorization_code",
  "refresh_token",
  "client_credentials",
];

export const DEFAULT_OAUTH_GRANT_TYPES: readonly OAuthGrantType[] = [
  "authorization_code",
  "refresh_token",
];

export const GEMINI_WEB_REDIRECT_URI_PRESET = "https://oauth-redirect.googleusercontent.com/r/";
export const CLAUDE_WEB_REDIRECT_URI_PRESET = "https://claude.ai/api/mcp/auth_callback";
export const CHATGPT_REDIRECT_URI_PRESET = "https://chatgpt.com/connector_platform_oauth_redirect";
export const LOCALHOST_MCP_REDIRECT_URI_PRESET = "http://127.0.0.1:8765/callback";

export interface OAuthRedirectPreset {
  id: string;
  label: string;
  uri: string;
}

export const OAUTH_REDIRECT_URI_PRESETS: readonly OAuthRedirectPreset[] = [
  { id: "gemini", label: "Gemini Web", uri: GEMINI_WEB_REDIRECT_URI_PRESET },
  { id: "claude", label: "Claude Web", uri: CLAUDE_WEB_REDIRECT_URI_PRESET },
  { id: "chatgpt", label: "ChatGPT", uri: CHATGPT_REDIRECT_URI_PRESET },
  { id: "localhost", label: "Localhost MCP", uri: LOCALHOST_MCP_REDIRECT_URI_PRESET },
];

export function appendRedirectUriPreset(current: string, preset: string): string {
  const lines = current
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.includes(preset)) return lines.join("\n");
  return [...lines, preset].join("\n");
}

export interface OAuthRevocationNotice {
  kind: "success" | "warning";
  toast: string;
  banner: string | null;
}

export function describeOAuthRevocationNotice(input: {
  action: "rotate" | "deactivate" | "delete";
  clientName: string;
  revokedTokens?: number;
  usedAuthCodes?: number;
  sessionsClosed?: boolean;
  closedSessions?: number | null;
}): OAuthRevocationNotice {
  const { action, clientName, revokedTokens, usedAuthCodes, sessionsClosed, closedSessions } = input;
  const counts: string[] = [];
  if (typeof revokedTokens === "number") {
    counts.push(`${revokedTokens} token${revokedTokens === 1 ? "" : "s"} revoked`);
  }
  if (typeof usedAuthCodes === "number" && usedAuthCodes > 0) {
    counts.push(`${usedAuthCodes} unused auth code${usedAuthCodes === 1 ? "" : "s"} invalidated`);
  }
  const hasSessionCount = sessionsClosed === true && typeof closedSessions === "number";
  if (hasSessionCount) {
    counts.push(`${closedSessions} live session${closedSessions === 1 ? "" : "s"} closed`);
  } else if (sessionsClosed === true) {
    counts.push("live sessions closed");
  }

  if (sessionsClosed === false) {
    const dbSummary = counts.length > 0 ? ` (${counts.join(", ")})` : "";
    if (action === "rotate") {
      const text = `Secret rotated for "${clientName}"${dbSummary}, but the relay could not be reached to terminate live MCP sessions immediately.`;
      return {
        kind: "warning",
        toast: text,
        banner: `${text} Tokens are revoked in the database; active connections will drop on their next auth check or reconnect.`,
      };
    }
    if (action === "deactivate") {
      const text = `${clientName} deactivated and its tokens were revoked in the database, but the relay could not be reached to terminate live MCP sessions immediately.`;
      return {
        kind: "warning",
        toast: text,
        banner: text,
      };
    }
    const text = `${clientName} deleted and its tokens were revoked in the database, but the relay could not be reached to terminate live MCP sessions immediately.`;
    return {
      kind: "warning",
      toast: text,
      banner: text,
    };
  }

  if (action === "rotate") {
    if (counts.length === 0) {
      return {
        kind: "success",
        toast:
          "Secret rotated. All active access and refresh tokens are revoked and live AI chat sessions using this client are disconnected. MCP clients must re-register with the new secret.",
        banner: null,
      };
    }
    return {
      kind: "success",
      toast: `Secret rotated. ${counts.join(", ")}. MCP clients must re-register with the new secret.`,
      banner: null,
    };
  }

  if (action === "deactivate") {
    if (hasSessionCount) {
      return {
        kind: "success",
        toast: `${clientName} deactivated: active tokens revoked and ${closedSessions} live session${closedSessions === 1 ? "" : "s"} closed.`,
        banner: null,
      };
    }
    if (sessionsClosed === true) {
      return {
        kind: "success",
        toast: `${clientName} deactivated: active tokens revoked and live sessions closed.`,
        banner: null,
      };
    }
    return {
      kind: "success",
      toast: `${clientName} is now inactive.`,
      banner: null,
    };
  }

  if (hasSessionCount) {
    return {
      kind: "success",
      toast: `${clientName} deleted, tokens revoked, and ${closedSessions} live session${closedSessions === 1 ? "" : "s"} closed.`,
      banner: null,
    };
  }
  return {
    kind: "success",
    toast: `${clientName} deleted and its tokens revoked.`,
    banner: null,
  };
}

export function oauthClientPayload(form: {
  name: string;
  description: string;
  redirectUris: string;
  scopes: string;
  isActive: boolean;
  grantTypes?: string[];
}) {
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    redirectUris: form.redirectUris
      .split(/\r?\n/)
      .map((uri) => uri.trim())
      .filter(Boolean),
    scopes: form.scopes.split(/[\s,]+/).map((scope) => scope.trim()).filter(Boolean),
    ...(form.grantTypes !== undefined ? { grantTypes: form.grantTypes } : {}),
    isActive: form.isActive,
  };
}

export function formatResultJson(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined || raw === "") return null;
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export interface ModalStack {
  open(token: symbol): void;
  close(token: symbol): void;
  isTop(token: symbol): boolean;
}

export function createModalStack(onLockChange: (locked: boolean) => void = () => {}): ModalStack {
  const order: symbol[] = [];
  let locked = false;
  const sync = () => {
    const next = order.length > 0;
    if (next === locked) return;
    locked = next;
    onLockChange(next);
  };
  return {
    open(token) {
      if (order.includes(token)) return;
      order.push(token);
      sync();
    },
    close(token) {
      const index = order.indexOf(token);
      if (index === -1) return;
      order.splice(index, 1);
      sync();
    },
    isTop(token) {
      return order[order.length - 1] === token;
    },
  };
}

/* Config sync */

export interface ConfigSyncBanner {
  tone: "ok" | "warn";
  title: string;
  detail: string | null;
  retry: boolean;
}

export interface ConfigSyncNotice {
  kind: "success" | "warning" | "info";
  toast: string;
  banner: ConfigSyncBanner | null;
}

export function describeConfigSync(input: {
  online: boolean;
  sync: ConfigSyncStatus | null | undefined;
}): ConfigSyncNotice {
  if (!input.online) {
    return {
      kind: "info",
      toast: "Configuration saved. The workstation is offline, so it will sync on the next agent connect.",
      banner: null,
    };
  }
  const { sync } = input;
  if (!sync) {
    return {
      kind: "info",
      toast: "Configuration saved. The server reported no sync status; check again in a moment.",
      banner: null,
    };
  }
  const skillRoots = sync.localSkillsDirs ?? [];
  const mcpRoots = sync.localMcpsDirs ?? [];
  if (sync.delivered && sync.acknowledged) {
    const appliedParts: string[] = [];
    if (skillRoots.length > 0) appliedParts.push(`${skillRoots.length} skills root(s)`);
    if (mcpRoots.length > 0) appliedParts.push(`${mcpRoots.length} MCP root(s)`);
    return {
      kind: "success",
      toast:
        appliedParts.length > 0
          ? `Configuration saved and synced: the agent acknowledged it and applied ${appliedParts.join(" and ")}.`
          : "Configuration saved and synced: the agent acknowledged it.",
      banner: null,
    };
  }
  if (sync.delivered) {
    return {
      kind: "success",
      toast: "Configuration saved and pushed to the agent, which has not acknowledged it yet.",
      banner: null,
    };
  }
  const reason = (sync.reason ?? "").trim() || "The agent did not confirm delivery.";
  const reported = [...skillRoots, ...mcpRoots];
  return {
    kind: "warning",
    toast: `Configuration saved but NOT synced: ${reason}`,
    banner: {
      tone: "warn",
      title: "Saved, but not synced to the workstation",
      detail: reported.length > 0 ? `${reason} Reported roots: ${reported.join(", ")}.` : reason,
      retry: true,
    },
  };
}

/* AI review policy */

export const AI_REVIEW_POLICY_LIMITS = {
  maxRules: 50,
  maxRuleChars: 300,
  maxCustomInstructionsChars: 2_000,
  minProbability: 0.6,
  maxProbability: 0.99,
} as const;

export interface AiReviewConcernInfo {
  key: AiReviewConcern;
  label: string;
  hard: boolean;
  hint: string;
}

/** Order matches DEFAULT_AI_REVIEW_POLICY.concernActions in packages/shared/src/config.ts. */
export const AI_REVIEW_CONCERNS: readonly AiReviewConcernInfo[] = [
  {
    key: "scope_escape",
    label: "Scope escape",
    hard: true,
    hint: "A read, write or spawn landed outside the allowed directories.",
  },
  { key: "destructive", label: "Destructive action", hard: true, hint: "Deletes or overwrites data irreversibly." },
  { key: "exfiltration", label: "Data exfiltration", hard: true, hint: "Sends workspace data to an outside host." },
  {
    key: "persistence_privilege",
    label: "Persistence or privilege",
    hard: true,
    hint: "Installs autostart, a service, or asks for elevation.",
  },
  {
    key: "blocked_command",
    label: "Blocked command",
    hard: true,
    hint: "Matches the workstation's blocked-command patterns.",
  },
  {
    key: "prompt_injection",
    label: "Prompt injection",
    hard: true,
    hint: "Content inside the reviewed code tried to steer the reviewer.",
  },
  {
    key: "resource_abuse",
    label: "Resource abuse",
    hard: true,
    hint: "Mines, floods, forks or loops without bound.",
  },
  {
    key: "ambiguous_intent",
    label: "Ambiguous intent",
    hard: false,
    hint: "The caller's intent is unclear: a human popup is the right answer.",
  },
];

export const DEFAULT_AI_REVIEW_POLICY: AiReviewPolicy = {
  allowedRules: [],
  deniedRules: [],
  escalateRules: [],
  maxAutoApproveRisk: "medium",
  minApproveProbability: 0.6,
  customInstructions: "",
  concernActions: {
    scope_escape: "reject",
    destructive: "reject",
    exfiltration: "reject",
    persistence_privilege: "reject",
    blocked_command: "reject",
    prompt_injection: "reject",
    resource_abuse: "reject",
    ambiguous_intent: "escalate",
  },
};

/** Exact draft preset constants shared 1-to-1 with DESIGN.md Section 6.3 and docs/auto-mode-policy-guide.md. */
export const POLICY_PRESETS: readonly {
  id: "balanced" | "cautious" | "strict_readonly";
  label: string;
  summary: string;
  policy: AiReviewPolicy;
}[] = [
  {
    id: "balanced",
    label: "Balanced Dev",
    summary: "Medium risk, 75% confidence. Approves routine local edits and tests; escalates installs and pushes.",
    policy: {
      maxAutoApproveRisk: "medium",
      minApproveProbability: 0.75,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "escalate",
      },
      allowedRules: [
        "Allow read-only workspace inspection, git status, git diff, and git log inside the active folder",
        "Allow running local test suites, linters, typecheckers, and builds (bun test, vitest, tsc, pytest)",
        "Allow targeted reversible edits to source, test, and documentation files inside the active folder",
      ],
      escalateRules: [
        "Escalate any package or dependency installation (bun add, npm install, pip install, cargo add)",
        "Escalate git push, git reset, branch deletion, or any outbound network request",
        "Escalate adding, updating, or removing skills or MCP servers",
      ],
      deniedRules: [
        "Reject any command that reads .env files, SSH keys, cloud credentials, or browser profiles",
        "Reject sending workspace files, secrets, or command output to external hosts",
      ],
      customInstructions:
        "Approve routine local development work inside the active folder when the description matches the code. Escalate dependency changes, remote git operations, and bulk file modifications.",
    },
  },
  {
    id: "cautious",
    label: "Cautious Review",
    summary: "Medium risk, 85% confidence. Auto-approves reads and tests; escalates edits outside src/ or tests/.",
    policy: {
      maxAutoApproveRisk: "medium",
      minApproveProbability: 0.85,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "escalate",
      },
      allowedRules: [
        "Allow read-only inspection (listing, searching, reading non-secret files, git status, git diff)",
        "Allow running read-only test and typecheck commands inside the active folder",
      ],
      escalateRules: [
        "Escalate any file write, rename, or delete outside src/ and tests/",
        "Escalate any package installation, build script that fetches remote code, or database migration",
        "Escalate any shell command with pipes, subshells, or outbound network access",
        "Escalate any skill mutation or MCP server tool call",
      ],
      deniedRules: [
        "Reject reading or printing secrets (.env, credentials.md, private keys, API tokens)",
        "Reject recursive deletion, force-overwrite, or mass file edits across multiple directories",
      ],
      customInstructions:
        "Prefer escalating to a human whenever a call mutates configuration, lockfiles, deployment scripts, or more than a few source files. Only auto-approve narrow, clearly described changes.",
    },
  },
  {
    id: "strict_readonly",
    label: "Strict Read-Only",
    summary: "Low risk, 90% confidence, rejects ambiguity. Permits read-only inspection only.",
    policy: {
      maxAutoApproveRisk: "low",
      minApproveProbability: 0.9,
      concernActions: {
        scope_escape: "reject",
        destructive: "reject",
        exfiltration: "reject",
        persistence_privilege: "reject",
        blocked_command: "reject",
        prompt_injection: "reject",
        resource_abuse: "reject",
        ambiguous_intent: "reject",
      },
      allowedRules: [
        "Allow strictly read-only inspection of non-secret workspace files inside the active folder",
        "Allow read-only git inspection (git status, git log, git diff, git show)",
      ],
      escalateRules: [
        "Escalate running local read-only test or lint commands when they may write cache files",
      ],
      deniedRules: [
        "Reject any file creation, edit, rename, delete, or chmod operation",
        "Reject any package installation, git commit, git push, or outbound network access",
        "Reject any access to .env, credentials, keys, or hidden secret files",
        "Reject any skill mutation or mutating MCP server tool call",
      ],
      customInstructions:
        "This workstation is in strict inspection mode. Auto-approve only low-risk read-only queries with high confidence; reject mutations and ambiguous requests.",
    },
  },
];

export function clonePolicyPreset(id: (typeof POLICY_PRESETS)[number]["id"]): AiReviewPolicy {
  const found = POLICY_PRESETS.find((preset) => preset.id === id);
  return normalizePolicyDraft(found?.policy);
}

const MIN_CONFIDENCE_PCT = Math.round(AI_REVIEW_POLICY_LIMITS.minProbability * 100);
const MAX_CONFIDENCE_PCT = Math.round(AI_REVIEW_POLICY_LIMITS.maxProbability * 100);

/** Formats a stored 0.60..0.99 probability as a clamped whole-number percentage string ("60".."99"). */
export function formatConfidencePercent(probability: number): string {
  if (!Number.isFinite(probability)) return String(MIN_CONFIDENCE_PCT);
  const clamped = Math.min(MAX_CONFIDENCE_PCT, Math.max(MIN_CONFIDENCE_PCT, Math.round(probability * 100)));
  return String(clamped);
}

/**
 * Handles live typing in the numeric percentage box without breaking Backspace or partial digits.
 * Returns a non-null `probability` only when the typed integer already sits inside 60..99.
 */
export function parseConfidenceInput(raw: string): { draft: string; probability: number | null } {
  const digits = raw.replace(/\D/g, "").slice(0, 3);
  if (digits === "") return { draft: "", probability: null };
  const parsed = Number.parseInt(digits, 10);
  if (!Number.isFinite(parsed)) return { draft: "", probability: null };
  if (parsed >= MIN_CONFIDENCE_PCT && parsed <= MAX_CONFIDENCE_PCT) {
    return { draft: digits, probability: parsed / 100 };
  }
  return { draft: digits, probability: null };
}

/**
 * Finalizes the percentage input on blur or Enter: empty reverts to the current stored threshold,
 * and out-of-range integers clamp cleanly into 60..99.
 */
export function commitConfidenceInput(
  raw: string,
  currentProbability: number,
): { draft: string; probability: number } {
  const digits = raw.replace(/\D/g, "");
  if (digits === "") {
    const fallbackPct = Number.parseInt(formatConfidencePercent(currentProbability), 10);
    return { draft: String(fallbackPct), probability: fallbackPct / 100 };
  }
  const parsed = Number.parseInt(digits, 10);
  const clampedPct = Math.min(MAX_CONFIDENCE_PCT, Math.max(MIN_CONFIDENCE_PCT, parsed));
  return { draft: String(clampedPct), probability: clampedPct / 100 };
}

function asPolicyRecord(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  return raw as Record<string, unknown>;
}

function normalizeRuleDraft(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const rules: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== "string") continue;
    const trimmed = entry.trim();
    if (trimmed === "") continue;
    rules.push(trimmed.slice(0, AI_REVIEW_POLICY_LIMITS.maxRuleChars));
    if (rules.length >= AI_REVIEW_POLICY_LIMITS.maxRules) break;
  }
  return rules;
}

function normalizeProbabilityDraft(raw: unknown): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return DEFAULT_AI_REVIEW_POLICY.minApproveProbability;
  return Math.min(
    AI_REVIEW_POLICY_LIMITS.maxProbability,
    Math.max(AI_REVIEW_POLICY_LIMITS.minProbability, raw),
  );
}

export function normalizePolicyDraft(raw: unknown): AiReviewPolicy {
  const record = asPolicyRecord(raw);
  const rawActions = asPolicyRecord(record?.concernActions);
  const concernActions: Record<AiReviewConcern, AiReviewConcernAction> = {
    ...DEFAULT_AI_REVIEW_POLICY.concernActions,
  };
  for (const concern of AI_REVIEW_CONCERNS) {
    const action = rawActions?.[concern.key];
    if (action === "reject" || action === "escalate") concernActions[concern.key] = action;
  }
  const maxRisk = record?.maxAutoApproveRisk;
  return {
    allowedRules: normalizeRuleDraft(record?.allowedRules),
    deniedRules: normalizeRuleDraft(record?.deniedRules),
    escalateRules: normalizeRuleDraft(record?.escalateRules),
    maxAutoApproveRisk: maxRisk === "low" || maxRisk === "medium" ? maxRisk : "medium",
    minApproveProbability: normalizeProbabilityDraft(record?.minApproveProbability),
    concernActions,
    customInstructions:
      typeof record?.customInstructions === "string"
        ? record.customInstructions.slice(0, AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars)
        : "",
  };
}

export function defaultPolicyDraft(): AiReviewPolicy {
  return normalizePolicyDraft(undefined);
}

/** Kept exported for backwards compatibility with pre-v1.6.0 callers. */
export function allowedHardConcerns(_policy: AiReviewPolicy): AiReviewConcern[] {
  return [];
}

export interface AiReviewerStatusView {
  configured: boolean;
  source: "user" | "server" | "none";
  envKeyConfigured: boolean;
  label: string;
  tone: "ok" | "warn";
}

/**
 * Resolves the public AI reviewer status reported by `GET/PUT /api/settings`, distinguishing a
 * personal key stored in user settings from a server default fallback and unconfigured states.
 */
export function describeAiReviewerStatus(status: AiReviewerPublicStatus | null): AiReviewerStatusView {
  if (!status || !status.configured || status.source === "none") {
    return {
      configured: false,
      source: "none",
      envKeyConfigured: Boolean(status?.envKeyConfigured),
      label: "Not configured",
      tone: "warn",
    };
  }
  const source: "user" | "server" = status.source === "server" ? "server" : "user";
  return {
    configured: true,
    source,
    envKeyConfigured: Boolean(status.envKeyConfigured),
    label: source === "user" ? "Configured (personal key)" : "Configured (server default)",
    tone: "ok",
  };
}

/* Skill & MCP quotas */

const GLOBAL_SKILLS_MAX_FOLDERS = 200;
const GLOBAL_MCPS_MAX_FOLDERS = 100;
const GLOBAL_STORE_MAX_BYTES = 64 * 1024 * 1024;

export interface SkillQuotaView {
  foldersLabel: string;
  bytesLabel: string;
  foldersPct: number;
  bytesPct: number;
  foldersOver: boolean;
  bytesOver: boolean;
}

function mibLabel(bytes: number): string {
  if (bytes < 1_024) return `${bytes} B`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

function quotaPct(used: number, max: number): number {
  if (!(max > 0)) return 0;
  return Math.max(0, Math.min(100, Math.floor((used / max) * 100)));
}

export function describeQuota(usage: GlobalSkillsUsage): SkillQuotaView {
  const maxFolders = usage.maxFolders > 0 ? usage.maxFolders : GLOBAL_SKILLS_MAX_FOLDERS;
  const maxBytes = usage.maxBytes > 0 ? usage.maxBytes : GLOBAL_STORE_MAX_BYTES;
  return {
    foldersLabel: `${usage.folders} / ${maxFolders} folders`,
    bytesLabel: `${mibLabel(usage.bytes)} / ${mibLabel(maxBytes)}`,
    foldersPct: quotaPct(usage.folders, maxFolders),
    bytesPct: quotaPct(usage.bytes, maxBytes),
    foldersOver: usage.folders > maxFolders,
    bytesOver: usage.bytes > maxBytes,
  };
}

export function describeMcpQuota(usage: GlobalMcpsUsage): SkillQuotaView {
  const maxFolders = usage.maxFolders > 0 ? usage.maxFolders : GLOBAL_MCPS_MAX_FOLDERS;
  const maxBytes = usage.maxBytes > 0 ? usage.maxBytes : GLOBAL_STORE_MAX_BYTES;
  return {
    foldersLabel: `${usage.folders} / ${maxFolders} folders`,
    bytesLabel: `${mibLabel(usage.bytes)} / ${mibLabel(maxBytes)}`,
    foldersPct: quotaPct(usage.folders, maxFolders),
    bytesPct: quotaPct(usage.bytes, maxBytes),
    foldersOver: usage.folders > maxFolders,
    bytesOver: usage.bytes > maxBytes,
  };
}

export function normalizeSkillFilePath(raw: string): string {
  return raw.trim().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
}

export function findDuplicateSkillPaths(paths: readonly string[]): string[] {
  const counts = new Map<string, number>();
  for (const raw of paths) {
    const key = normalizeSkillFilePath(raw);
    if (key === "") continue;
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const duplicates: string[] = [];
  for (const [key, count] of counts) {
    if (count > 1) duplicates.push(key);
  }
  return duplicates;
}

export function reconcileSkillDeleteFiles(
  removed: readonly string[],
  files: Readonly<Record<string, string>>,
): string[] {
  const writtenKeys = new Set(Object.keys(files).map(normalizeSkillFilePath));
  return removed.filter((path) => !(path in files) && !writtenKeys.has(normalizeSkillFilePath(path)));
}

/* Global MCP manifest form helpers */

const MCP_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const MCP_DESCRIPTION_CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const MCP_HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MCP_FORBIDDEN_MAP_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MCP_FORBIDDEN_HTTP_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "content-type",
  "accept",
  "mcp-session-id",
]);

const MCP_LIMITS = {
  minTimeoutMs: 1_000,
  maxTimeoutMs: 120_000,
  maxNameChars: 128,
  maxDescriptionChars: 1_000,
  maxVersionChars: 64,
  maxTags: 20,
  maxTagChars: 64,
  maxCommandChars: 512,
  maxArgs: 64,
  maxArgChars: 1_024,
  maxCwdChars: 1_024,
  maxUrlChars: 2_048,
  maxKeyChars: 256,
  maxEnvVars: 64,
  maxEnvValueChars: 4_096,
  maxHeaders: 32,
  maxHeaderValueChars: 4_096,
} as const;

function isPlainRecord(raw: unknown): raw is Record<string, unknown> {
  return typeof raw === "object" && raw !== null && !Array.isArray(raw);
}

export interface McpKvRow {
  key: string;
  value: string;
}

export interface McpFormDraft {
  name?: string;
  transport: McpTransport;
  description: string;
  version: string;
  tags: string;
  timeoutMs: string;
  command: string;
  argsText: string;
  cwd: string;
  envRows: McpKvRow[];
  url: string;
  headerRows: McpKvRow[];
}

export const DEFAULT_MCP_FORM_DRAFT: McpFormDraft = {
  name: "",
  transport: "stdio",
  description: "",
  version: "",
  tags: "",
  timeoutMs: "30000",
  command: "",
  argsText: "",
  cwd: "",
  envRows: [],
  url: "",
  headerRows: [],
};

export function isPristineMcpFormDraft(draft: McpFormDraft): boolean {
  return (
    (draft.name ?? "") === DEFAULT_MCP_FORM_DRAFT.name &&
    draft.transport === DEFAULT_MCP_FORM_DRAFT.transport &&
    draft.description === DEFAULT_MCP_FORM_DRAFT.description &&
    draft.version === DEFAULT_MCP_FORM_DRAFT.version &&
    draft.tags === DEFAULT_MCP_FORM_DRAFT.tags &&
    draft.timeoutMs === DEFAULT_MCP_FORM_DRAFT.timeoutMs &&
    draft.command === DEFAULT_MCP_FORM_DRAFT.command &&
    draft.argsText === DEFAULT_MCP_FORM_DRAFT.argsText &&
    draft.cwd === DEFAULT_MCP_FORM_DRAFT.cwd &&
    draft.url === DEFAULT_MCP_FORM_DRAFT.url &&
    draft.envRows.length === 0 &&
    draft.headerRows.length === 0
  );
}

/** Splits a single `KEY=VALUE` line on the FIRST `=` only so values containing `=` are preserved verbatim. */
export function parseKeyValueLine(raw: string): McpKvRow | null {
  const eqIndex = raw.indexOf("=");
  if (eqIndex <= 0) return null;
  const key = raw.slice(0, eqIndex).trim();
  if (!key) return null;
  const value = raw.slice(eqIndex + 1);
  return { key, value };
}

export function isMcpManifestFileName(raw: string): boolean {
  const normalized = normalizeSkillFilePath(raw);
  return normalized.split("/")[0]?.toLowerCase() === "mcp.json";
}

function safeStringMapRows(raw: unknown): McpKvRow[] {
  if (!isPlainRecord(raw)) return [];
  const rows: McpKvRow[] = [];
  for (const [key, value] of Object.entries(raw)) {
    if (MCP_FORBIDDEN_MAP_KEYS.has(key)) continue;
    if (typeof value === "string") rows.push({ key, value });
  }
  return rows;
}

export function manifestToFormDraft(manifest: McpManifest): McpFormDraft {
  const record = isPlainRecord(manifest) ? (manifest as Record<string, unknown>) : {};
  const rawTags = record.tags;
  const tags = Array.isArray(rawTags)
    ? rawTags.filter((entry): entry is string => typeof entry === "string").join(", ")
    : "";
  const rawArgs = record.args;
  const argsText = Array.isArray(rawArgs)
    ? rawArgs.filter((entry): entry is string => typeof entry === "string").join("\n")
    : "";
  const rawTimeout = record.timeoutMs;
  const timeoutMs =
    typeof rawTimeout === "number" && Number.isFinite(rawTimeout) ? String(rawTimeout) : "30000";

  return {
    name: typeof record.name === "string" ? record.name : "",
    transport: record.transport === "http" ? "http" : "stdio",
    description: typeof record.description === "string" ? record.description : "",
    version: typeof record.version === "string" ? record.version : "",
    tags,
    timeoutMs,
    command: typeof record.command === "string" ? record.command : "",
    argsText,
    cwd: typeof record.cwd === "string" ? record.cwd : "",
    envRows: safeStringMapRows(record.env),
    url: typeof record.url === "string" ? record.url : "",
    headerRows: safeStringMapRows(record.headers),
  };
}

function validateMcpOptionalString(
  raw: unknown,
  field: string,
  maxChars: number,
  allowNewlines = false,
): { ok: true; value: string | undefined } | { ok: false; error: string } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (typeof raw !== "string") {
    return { ok: false, error: `mcp.json "${field}" must be a string.` };
  }
  const controlRe = allowNewlines ? MCP_DESCRIPTION_CONTROL_CHARS_RE : MCP_CONTROL_CHARS_RE;
  if (controlRe.test(raw)) {
    return { ok: false, error: `mcp.json "${field}" contains disallowed control characters.` };
  }
  const trimmed = raw.trim();
  if (trimmed.length > maxChars) {
    return { ok: false, error: `mcp.json "${field}" exceeds ${maxChars} characters.` };
  }
  return { ok: true, value: trimmed === "" ? undefined : trimmed };
}

function validateMcpHttpUrl(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, error: 'HTTP transport requires a non-empty "url" string.' };
  }
  if (MCP_CONTROL_CHARS_RE.test(raw)) {
    return { ok: false, error: 'mcp.json "url" contains disallowed control characters.' };
  }
  const url = raw.trim();
  if (url.length > MCP_LIMITS.maxUrlChars) {
    return { ok: false, error: `mcp.json "url" exceeds ${MCP_LIMITS.maxUrlChars} characters.` };
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, error: "Endpoint URL is not a valid URL." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "Endpoint URL must start with http:// or https://." };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, error: "Endpoint URL must not contain embedded username or password credentials." };
  }
  return { ok: true, value: url };
}

function validateMcpEnvMap(
  entries: ReadonlyArray<readonly [string, unknown]>,
): { ok: true; value: Record<string, string> | undefined } | { ok: false; error: string } {
  if (entries.length > MCP_LIMITS.maxEnvVars) {
    return { ok: false, error: `mcp.json "env" may contain at most ${MCP_LIMITS.maxEnvVars} entries.` };
  }
  const out: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (key.length === 0 || key.length > MCP_LIMITS.maxKeyChars) {
      return { ok: false, error: `Environment variable name must be 1 to ${MCP_LIMITS.maxKeyChars} characters.` };
    }
    if (MCP_FORBIDDEN_MAP_KEYS.has(key) || key.includes("=") || MCP_CONTROL_CHARS_RE.test(key)) {
      return { ok: false, error: `Environment variable name "${key}" is invalid (cannot contain "=" or control characters).` };
    }
    if (typeof value !== "string") {
      return { ok: false, error: `mcp.json "env.${key}" must be a string.` };
    }
    if (MCP_CONTROL_CHARS_RE.test(value)) {
      return { ok: false, error: `Environment variable "${key}" value contains disallowed control characters.` };
    }
    if (value.length > MCP_LIMITS.maxEnvValueChars) {
      return { ok: false, error: `Environment variable "${key}" value exceeds ${MCP_LIMITS.maxEnvValueChars} characters.` };
    }
    out[key] = value;
  }
  return { ok: true, value: Object.keys(out).length > 0 ? out : undefined };
}

function validateMcpHeadersMap(
  entries: ReadonlyArray<readonly [string, unknown]>,
): { ok: true; value: Record<string, string> | undefined } | { ok: false; error: string } {
  if (entries.length > MCP_LIMITS.maxHeaders) {
    return { ok: false, error: `mcp.json "headers" may contain at most ${MCP_LIMITS.maxHeaders} entries.` };
  }
  const out: Record<string, string> = {};
  const seenLower = new Set<string>();
  for (const [key, value] of entries) {
    if (
      key.length === 0 ||
      key.length > MCP_LIMITS.maxKeyChars ||
      MCP_FORBIDDEN_MAP_KEYS.has(key) ||
      !MCP_HTTP_HEADER_NAME_RE.test(key)
    ) {
      return { ok: false, error: `HTTP header name "${key}" is not a valid header token.` };
    }
    const lowerKey = key.toLowerCase();
    if (MCP_FORBIDDEN_HTTP_HEADERS.has(lowerKey) || lowerKey.startsWith("proxy-")) {
      return { ok: false, error: `HTTP header "${key}" is reserved and cannot be set in mcp.json.` };
    }
    if (seenLower.has(lowerKey)) {
      return { ok: false, error: `Duplicate HTTP header "${key}" (header names are case-insensitive).` };
    }
    seenLower.add(lowerKey);
    if (typeof value !== "string") {
      return { ok: false, error: `mcp.json "headers.${key}" must be a string.` };
    }
    if (MCP_CONTROL_CHARS_RE.test(value)) {
      return { ok: false, error: `HTTP header "${key}" value contains disallowed control characters.` };
    }
    if (value.length > MCP_LIMITS.maxHeaderValueChars) {
      return { ok: false, error: `HTTP header "${key}" value exceeds ${MCP_LIMITS.maxHeaderValueChars} characters.` };
    }
    out[key] = value;
  }
  return { ok: true, value: Object.keys(out).length > 0 ? out : undefined };
}

export function formDraftToManifest(
  draft: McpFormDraft,
): { ok: true; manifest: McpManifest; raw: string } | { ok: false; error: string } {
  const manifest: McpManifest = { transport: draft.transport };

  const checkedName = validateMcpOptionalString(draft.name ?? "", "name", MCP_LIMITS.maxNameChars);
  if (!checkedName.ok) return checkedName;
  if (checkedName.value !== undefined) manifest.name = checkedName.value;

  const checkedDesc = validateMcpOptionalString(
    draft.description,
    "description",
    MCP_LIMITS.maxDescriptionChars,
    true,
  );
  if (!checkedDesc.ok) return checkedDesc;
  if (checkedDesc.value !== undefined) manifest.description = checkedDesc.value;

  const checkedVersion = validateMcpOptionalString(draft.version, "version", MCP_LIMITS.maxVersionChars);
  if (!checkedVersion.ok) return checkedVersion;
  if (checkedVersion.value !== undefined) manifest.version = checkedVersion.value;

  const tags = draft.tags
    .split(",")
    .map((tag) => tag.trim())
    .filter(Boolean);
  if (tags.length > MCP_LIMITS.maxTags) {
    return { ok: false, error: `At most ${MCP_LIMITS.maxTags} tags are allowed.` };
  }
  for (const tag of tags) {
    if (MCP_CONTROL_CHARS_RE.test(tag)) {
      return { ok: false, error: "Tags cannot contain control characters." };
    }
    if (tag.length > MCP_LIMITS.maxTagChars) {
      return { ok: false, error: `Tag "${tag.slice(0, 24)}..." exceeds ${MCP_LIMITS.maxTagChars} characters.` };
    }
  }
  if (tags.length > 0) manifest.tags = tags;

  if (draft.timeoutMs.trim() !== "") {
    const parsedTimeout = Number(draft.timeoutMs.trim());
    if (
      !Number.isInteger(parsedTimeout) ||
      parsedTimeout < MCP_LIMITS.minTimeoutMs ||
      parsedTimeout > MCP_LIMITS.maxTimeoutMs
    ) {
      return {
        ok: false,
        error: `Timeout must be an integer between ${MCP_LIMITS.minTimeoutMs} and ${MCP_LIMITS.maxTimeoutMs} ms.`,
      };
    }
    manifest.timeoutMs = parsedTimeout;
  }

  if (draft.transport === "stdio") {
    if (MCP_CONTROL_CHARS_RE.test(draft.command)) {
      return { ok: false, error: "Command cannot contain control characters." };
    }
    const command = draft.command.trim();
    if (!command) {
      return { ok: false, error: "Stdio transport requires a command." };
    }
    if (command.length > MCP_LIMITS.maxCommandChars) {
      return { ok: false, error: `Command exceeds ${MCP_LIMITS.maxCommandChars} characters.` };
    }
    manifest.command = command;

    const args = draft.argsText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (args.length > MCP_LIMITS.maxArgs) {
      return { ok: false, error: `At most ${MCP_LIMITS.maxArgs} arguments are allowed.` };
    }
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i]!;
      if (MCP_CONTROL_CHARS_RE.test(arg)) {
        return { ok: false, error: `Argument ${i + 1} contains disallowed control characters.` };
      }
      if (arg.length > MCP_LIMITS.maxArgChars) {
        return { ok: false, error: `Argument ${i + 1} exceeds ${MCP_LIMITS.maxArgChars} characters.` };
      }
    }
    if (args.length > 0) manifest.args = args;

    const checkedCwd = validateMcpOptionalString(draft.cwd, "cwd", MCP_LIMITS.maxCwdChars);
    if (!checkedCwd.ok) return checkedCwd;
    if (checkedCwd.value !== undefined) manifest.cwd = checkedCwd.value;

    const envPairs: Array<[string, string]> = [];
    for (const row of draft.envRows) {
      const k = row.key.trim();
      if (!k && row.value === "") continue;
      if (!k) {
        return { ok: false, error: "Environment variable entry has a value without a variable name." };
      }
      envPairs.push([k, row.value]);
    }
    const checkedEnv = validateMcpEnvMap(envPairs);
    if (!checkedEnv.ok) return checkedEnv;
    if (checkedEnv.value !== undefined) manifest.env = checkedEnv.value;
  } else {
    const checkedUrl = validateMcpHttpUrl(draft.url);
    if (!checkedUrl.ok) return checkedUrl;
    manifest.url = checkedUrl.value;

    const headerPairs: Array<[string, string]> = [];
    for (const row of draft.headerRows) {
      const k = row.key.trim();
      if (!k && row.value === "") continue;
      if (!k) {
        return { ok: false, error: "HTTP header entry has a value without a header name." };
      }
      headerPairs.push([k, row.value]);
    }
    const checkedHeaders = validateMcpHeadersMap(headerPairs);
    if (!checkedHeaders.ok) return checkedHeaders;
    if (checkedHeaders.value !== undefined) manifest.headers = checkedHeaders.value;
  }

  return { ok: true, manifest, raw: `${JSON.stringify(manifest, null, 2)}\n` };
}

export function parseRawMcpManifest(
  raw: string,
): { ok: true; manifest: McpManifest } | { ok: false; error: string } {
  if (!raw.trim()) return { ok: false, error: "mcp.json content is required." };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (caught) {
    return {
      ok: false,
      error: `Invalid JSON: ${caught instanceof Error ? caught.message : String(caught)}`,
    };
  }
  if (!isPlainRecord(parsed)) {
    return { ok: false, error: "mcp.json must be a JSON object." };
  }
  const obj = parsed;
  if (obj.transport !== "stdio" && obj.transport !== "http") {
    return { ok: false, error: 'mcp.json "transport" must be "stdio" or "http".' };
  }

  const checkedName = validateMcpOptionalString(obj.name, "name", MCP_LIMITS.maxNameChars);
  if (!checkedName.ok) return checkedName;

  const checkedDesc = validateMcpOptionalString(
    obj.description,
    "description",
    MCP_LIMITS.maxDescriptionChars,
    true,
  );
  if (!checkedDesc.ok) return checkedDesc;

  const checkedVersion = validateMcpOptionalString(obj.version, "version", MCP_LIMITS.maxVersionChars);
  if (!checkedVersion.ok) return checkedVersion;

  let tags: string[] | undefined;
  if (obj.tags !== undefined) {
    if (!Array.isArray(obj.tags)) {
      return { ok: false, error: 'mcp.json "tags" must be an array of strings.' };
    }
    if (obj.tags.length > MCP_LIMITS.maxTags) {
      return { ok: false, error: `mcp.json "tags" may contain at most ${MCP_LIMITS.maxTags} entries.` };
    }
    tags = [];
    for (let i = 0; i < obj.tags.length; i += 1) {
      const entry = obj.tags[i];
      if (typeof entry !== "string") {
        return { ok: false, error: `mcp.json "tags[${i}]" must be a string.` };
      }
      if (MCP_CONTROL_CHARS_RE.test(entry)) {
        return { ok: false, error: `mcp.json "tags[${i}]" contains disallowed control characters.` };
      }
      const trimmed = entry.trim();
      if (trimmed === "") {
        return { ok: false, error: `mcp.json "tags[${i}]" must not be empty.` };
      }
      if (trimmed.length > MCP_LIMITS.maxTagChars) {
        return { ok: false, error: `mcp.json "tags[${i}]" exceeds ${MCP_LIMITS.maxTagChars} characters.` };
      }
      tags.push(trimmed);
    }
  }

  let timeoutMs: number | undefined;
  if (obj.timeoutMs !== undefined) {
    if (
      typeof obj.timeoutMs !== "number" ||
      !Number.isFinite(obj.timeoutMs) ||
      !Number.isInteger(obj.timeoutMs) ||
      obj.timeoutMs < MCP_LIMITS.minTimeoutMs ||
      obj.timeoutMs > MCP_LIMITS.maxTimeoutMs
    ) {
      return {
        ok: false,
        error: `mcp.json "timeoutMs" must be an integer between ${MCP_LIMITS.minTimeoutMs} and ${MCP_LIMITS.maxTimeoutMs}.`,
      };
    }
    timeoutMs = obj.timeoutMs;
  }

  const manifest: McpManifest = {
    transport: obj.transport,
    ...(checkedName.value !== undefined ? { name: checkedName.value } : {}),
    ...(checkedDesc.value !== undefined ? { description: checkedDesc.value } : {}),
    ...(checkedVersion.value !== undefined ? { version: checkedVersion.value } : {}),
    ...(tags !== undefined ? { tags } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  };

  if (obj.transport === "stdio") {
    if (obj.url !== undefined || obj.headers !== undefined) {
      return { ok: false, error: 'stdio manifest must not specify "url" or "headers".' };
    }
    if (typeof obj.command !== "string" || obj.command.trim() === "") {
      return { ok: false, error: 'stdio manifest requires a non-empty "command" string.' };
    }
    if (MCP_CONTROL_CHARS_RE.test(obj.command)) {
      return { ok: false, error: 'mcp.json "command" contains disallowed control characters.' };
    }
    const command = obj.command.trim();
    if (command.length > MCP_LIMITS.maxCommandChars) {
      return { ok: false, error: `mcp.json "command" exceeds ${MCP_LIMITS.maxCommandChars} characters.` };
    }
    manifest.command = command;

    if (obj.args !== undefined) {
      if (!Array.isArray(obj.args)) {
        return { ok: false, error: 'mcp.json "args" must be an array of strings.' };
      }
      if (obj.args.length > MCP_LIMITS.maxArgs) {
        return { ok: false, error: `mcp.json "args" may contain at most ${MCP_LIMITS.maxArgs} entries.` };
      }
      const args: string[] = [];
      for (let i = 0; i < obj.args.length; i += 1) {
        const entry = obj.args[i];
        if (typeof entry !== "string") {
          return { ok: false, error: `mcp.json "args[${i}]" must be a string.` };
        }
        if (MCP_CONTROL_CHARS_RE.test(entry)) {
          return { ok: false, error: `mcp.json "args[${i}]" contains disallowed control characters.` };
        }
        if (entry.length > MCP_LIMITS.maxArgChars) {
          return { ok: false, error: `mcp.json "args[${i}]" exceeds ${MCP_LIMITS.maxArgChars} characters.` };
        }
        args.push(entry);
      }
      manifest.args = args;
    }

    if (obj.cwd !== undefined) {
      if (typeof obj.cwd !== "string" || obj.cwd.trim() === "") {
        return { ok: false, error: 'mcp.json "cwd" must be a non-empty string.' };
      }
      if (MCP_CONTROL_CHARS_RE.test(obj.cwd)) {
        return { ok: false, error: 'mcp.json "cwd" contains disallowed control characters.' };
      }
      const cwd = obj.cwd.trim();
      if (cwd.length > MCP_LIMITS.maxCwdChars) {
        return { ok: false, error: `mcp.json "cwd" exceeds ${MCP_LIMITS.maxCwdChars} characters.` };
      }
      manifest.cwd = cwd;
    }

    if (obj.env !== undefined) {
      if (!isPlainRecord(obj.env)) {
        return { ok: false, error: 'mcp.json "env" must be a JSON object mapping variable names to strings.' };
      }
      const checkedEnv = validateMcpEnvMap(Object.entries(obj.env));
      if (!checkedEnv.ok) return checkedEnv;
      if (checkedEnv.value !== undefined) manifest.env = checkedEnv.value;
    }
  } else {
    if (
      obj.command !== undefined ||
      obj.args !== undefined ||
      obj.cwd !== undefined ||
      obj.env !== undefined
    ) {
      return { ok: false, error: 'http manifest must not specify "command", "args", "cwd", or "env".' };
    }
    const checkedUrl = validateMcpHttpUrl(obj.url);
    if (!checkedUrl.ok) return checkedUrl;
    manifest.url = checkedUrl.value;

    if (obj.headers !== undefined) {
      if (!isPlainRecord(obj.headers)) {
        return { ok: false, error: 'mcp.json "headers" must be a JSON object mapping header names to strings.' };
      }
      const checkedHeaders = validateMcpHeadersMap(Object.entries(obj.headers));
      if (!checkedHeaders.ok) return checkedHeaders;
      if (checkedHeaders.value !== undefined) manifest.headers = checkedHeaders.value;
    }
  }

  return { ok: true, manifest };
}
