/** Per-user settings (`user_settings`: AI reviewer connection, Auto Mode policy, execution & storage limits) and live reviewer probe. */
import {
  AI_REVIEW_POLICY_LIMITS,
  DEFAULT_AI_REVIEW_POLICY,
  DEFAULTS,
  RELAY_INTERNAL_PATHS,
  SETTINGS_LIMITS,
  STORAGE_LIMIT_BOUNDS,
  execute,
  normalizeAiReviewEndpointPath,
  normalizeAiReviewPolicy,
  normalizeUserStorageLimits,
  parseAllowedHttpOrigins,
  parseJsonColumn,
  query,
  queryOne,
  toIso,
  toMysqlDate,
  validateSafeAiReviewUrl,
  type AiReviewConcern,
  type AiReviewerPublicStatus,
  type GlobalStoreLimits,
  type RelayAiReviewStatus,
  type SettingsView,
  type StorageLimitsHostCaps,
  type SystemSettings,
  type UserAiReviewSettings,
  type UserSettings,
  type UserStorageLimits,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, json, parseBody, type Ctx } from "../http.ts";
import type { AdminSession } from "../auth/session.ts";
import { relayCall, relayClient, type RelayCallFn } from "../relay-client.ts";
import type { RelayCaller } from "./workstations.ts";

export { parseAllowedHttpOrigins };

const SETTING_KEYS = ["ai_review", "approval_timeout_ms", "max_output_bytes"] as const;

// Exported for tests/settings-masking.test.ts: the default policy is part of the API's contract.
export const DEFAULT_SETTINGS: SystemSettings = {
  aiReview: {
    baseUrl: DEFAULTS.aiReviewBaseUrl,
    endpointPath: DEFAULTS.aiReviewEndpointPath,
    apiKey: "",
    model: DEFAULTS.aiReviewModel,
    timeoutMs: DEFAULTS.aiReviewTimeoutMs,
    // Through the normaliser so this default is a fresh object with fresh arrays: sharing
    // DEFAULT_AI_REVIEW_POLICY by reference would let one request's edit rewrite it for every later one.
    policy: normalizeAiReviewPolicy(undefined),
  },
  approvalTimeoutMs: DEFAULTS.approvalTimeoutMs,
  maxOutputBytes: DEFAULTS.maxOutputBytes,
};

const PROBE_RELAY_TIMEOUT_MS = 35_000;

/**
 * The AI reviewer API key is write-only for the console (GWA-I2): a read answers this fixed sentinel when a
 * key is stored and "" when it is not, so the secret never leaves the server in a response or a log.
 */
export const API_KEY_SENTINEL = "********";

/**
 * Shared AI review timeout bounds from `@ai-chat-workstation/shared` `SETTINGS_LIMITS` so admin-server and
 * mcp-relay never drift apart (AUD-V20-L06, AUD-V20-I06).
 */
export const AI_TIMEOUT_MIN_MS = SETTINGS_LIMITS.aiReviewTimeoutMs.min;
export const AI_TIMEOUT_MAX_MS = SETTINGS_LIMITS.aiReviewTimeoutMs.max;

/**
 * Strict SSRF guard for `aiReview.baseUrl` backed by `@ai-chat-workstation/shared`'s `validateSafeAiReviewUrl`
 * so admin-server and mcp-relay enforce the exact same IPv4/IPv6/hostname blocklist and opt-in
 * origin parsing (AUD-V15-H02, AUD-V20-L06).
 */
export function aiReviewBaseUrlProblem(
  rawUrl: string,
  allowedOrigins: ReadonlySet<string> = parseAllowedHttpOrigins(),
): string | null {
  const checked = validateSafeAiReviewUrl(rawUrl, allowedOrigins);
  return checked.ok ? null : checked.reason;
}

export function validateAiReviewBaseUrl(
  rawUrl: string,
  allowedOrigins: ReadonlySet<string> = parseAllowedHttpOrigins(),
): string {
  const checked = validateSafeAiReviewUrl(rawUrl, allowedOrigins);
  if (!checked.ok) throw new ApiError(422, "invalid_settings", checked.reason);
  return checked.url.href.replace(/\/+$/, "");
}

export function validateAiReviewEndpointPath(raw: unknown, fallback = ""): string {
  const checked = normalizeAiReviewEndpointPath(raw, fallback);
  if (!checked.ok) throw new ApiError(422, "invalid_ai_review_endpoint_path", checked.error);
  return checked.value;
}

function resolveStoredEndpointPath(raw: unknown, fallback: string): string {
  const checkedFallback = normalizeAiReviewEndpointPath(fallback, DEFAULTS.aiReviewEndpointPath);
  const safeFallback =
    checkedFallback.ok && checkedFallback.value !== "" ? checkedFallback.value : DEFAULTS.aiReviewEndpointPath;
  if (typeof raw !== "string" || raw.trim() === "") return safeFallback;
  const checked = normalizeAiReviewEndpointPath(raw, safeFallback);
  return checked.ok && checked.value !== "" ? checked.value : safeFallback;
}

export interface UserStorageLimitsPatch {
  globalSkills?: Partial<GlobalStoreLimits>;
  globalMcps?: Partial<GlobalStoreLimits>;
}

function validateStorageLimitField(
  fieldPath: string,
  value: unknown,
  min: number,
  absoluteMax: number,
  hostCap: number,
): number {
  const effectiveMax = Math.max(min, Math.min(absoluteMax, Math.trunc(hostCap)));
  if (typeof value !== "number" || !Number.isFinite(value) || !Number.isInteger(value)) {
    throw new ApiError(
      422,
      "invalid_storage_limits",
      `${fieldPath} must be a finite integer between ${min} and ${effectiveMax}`,
    );
  }
  if (value < min || value > effectiveMax) {
    throw new ApiError(
      422,
      "invalid_storage_limits",
      `${fieldPath} must be between ${min} and ${effectiveMax} (received ${value})`,
    );
  }
  return value;
}

export function validateUserStorageLimits(
  incoming: UserStorageLimitsPatch,
  existing: UserStorageLimits,
  hostCaps: StorageLimitsHostCaps,
): UserStorageLimits {
  return {
    globalSkills: {
      maxFolders:
        incoming.globalSkills?.maxFolders !== undefined
          ? validateStorageLimitField(
              "storageLimits.globalSkills.maxFolders",
              incoming.globalSkills.maxFolders,
              STORAGE_LIMIT_BOUNDS.globalSkillsMaxFolders.min,
              STORAGE_LIMIT_BOUNDS.globalSkillsMaxFolders.max,
              hostCaps.globalSkills.maxFolders,
            )
          : existing.globalSkills.maxFolders,
      maxBytes:
        incoming.globalSkills?.maxBytes !== undefined
          ? validateStorageLimitField(
              "storageLimits.globalSkills.maxBytes",
              incoming.globalSkills.maxBytes,
              STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes.min,
              STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes.max,
              hostCaps.globalSkills.maxBytes,
            )
          : existing.globalSkills.maxBytes,
    },
    globalMcps: {
      maxFolders:
        incoming.globalMcps?.maxFolders !== undefined
          ? validateStorageLimitField(
              "storageLimits.globalMcps.maxFolders",
              incoming.globalMcps.maxFolders,
              STORAGE_LIMIT_BOUNDS.globalMcpsMaxFolders.min,
              STORAGE_LIMIT_BOUNDS.globalMcpsMaxFolders.max,
              hostCaps.globalMcps.maxFolders,
            )
          : existing.globalMcps.maxFolders,
      maxBytes:
        incoming.globalMcps?.maxBytes !== undefined
          ? validateStorageLimitField(
              "storageLimits.globalMcps.maxBytes",
              incoming.globalMcps.maxBytes,
              STORAGE_LIMIT_BOUNDS.globalMcpsMaxBytes.min,
              STORAGE_LIMIT_BOUNDS.globalMcpsMaxBytes.max,
              hostCaps.globalMcps.maxBytes,
            )
          : existing.globalMcps.maxBytes,
    },
  };
}

function originOf(rawUrl: string): string | null {
  try {
    const origin = new URL(rawUrl.trim()).origin;
    return origin === "null" ? null : origin;
  } catch {
    return null;
  }
}

export function maskApiKey(apiKey: string): string {
  return apiKey === "" ? "" : API_KEY_SENTINEL;
}

/**
 * PUT keeps the stored key unless the body carries a different real value. "", null, undefined and
 * the sentinel all mean "unchanged" — an untouched console form submits one of them, and the server
 * is the only place that ever holds the plaintext.
 */
export function mergeApiKey(incoming: string | null | undefined, stored: string): string {
  if (incoming === undefined || incoming === null || incoming === "" || incoming === API_KEY_SENTINEL) return stored;
  return incoming;
}

export interface ApiKeyInput {
  apiKey?: string | null;
  clearApiKey?: boolean;
}

/**
 * The only way to forget a stored key (AUD-C05): an explicit `clearApiKey` flag, never an empty
 * string, because "" is what an untouched form submits and must keep the stored key.
 *
 * When `originChanged` or `endpointPathChanged` is true (AUD-V15-H02), the stored key is NEVER
 * carried over to the new target: pointing `baseUrl` at another host or changing `endpointPath`
 * without supplying a fresh key clears the stored key instead of forwarding the write-only secret
 * on the next probe or review.
 */
export function resolveApiKey(
  input: ApiKeyInput,
  stored: string,
  options?: { originChanged?: boolean; endpointPathChanged?: boolean },
): string {
  if (input.clearApiKey === true) return "";
  if (options?.originChanged === true || options?.endpointPathChanged === true) {
    return mergeApiKey(input.apiKey, "");
  }
  return mergeApiKey(input.apiKey, stored);
}

/**
 * What goes into stored `ai_review_json`: an empty key, baseUrl, or endpointPath is omitted rather
 * than stored as "". The relay reads a stored string as an explicit override and a missing field
 * as "use server/env fallback if configured", so persisting "" never masks fallback detection
 * (AUD-C05).
 */
export function aiReviewForStorage<T extends { apiKey: string; baseUrl?: string; endpointPath?: string }>(
  aiReview: T,
): Omit<T, "apiKey" | "baseUrl" | "endpointPath"> & { apiKey?: string; baseUrl?: string; endpointPath?: string } {
  const { apiKey, baseUrl, endpointPath, ...rest } = aiReview;
  const out: Record<string, unknown> = { ...rest };
  if (typeof baseUrl === "string" && baseUrl.trim() !== "") out.baseUrl = baseUrl.trim().replace(/\/+$/, "");
  if (typeof endpointPath === "string" && endpointPath.trim() !== "") out.endpointPath = endpointPath.trim();
  if (apiKey !== "") out.apiKey = apiKey;
  return out as Omit<T, "apiKey" | "baseUrl" | "endpointPath"> & {
    apiKey?: string;
    baseUrl?: string;
    endpointPath?: string;
  };
}

/** Masks the API key on a `SystemSettings` snapshot so plaintext secrets are never serialized. */
export function maskSettings(settings: SystemSettings): SystemSettings {
  return { ...settings, aiReview: { ...settings.aiReview, apiKey: maskApiKey(settings.aiReview.apiKey) } };
}

/** The only per-user settings shape that may be serialised back to the browser. */
export function maskUserSettings(settings: UserSettings): UserSettings {
  return { ...settings, aiReview: { ...settings.aiReview, apiKey: maskApiKey(settings.aiReview.apiKey) } };
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const integer = Math.trunc(Number(value));
  if (!Number.isFinite(integer)) return fallback;
  return Math.min(max, Math.max(min, integer));
}

/** Read and write share this clamp, so a stored value can never land outside the range. */
export function clampAiReviewTimeout(value: unknown): number {
  return clampInt(
    value,
    SETTINGS_LIMITS.aiReviewTimeoutMs.min,
    SETTINGS_LIMITS.aiReviewTimeoutMs.max,
    SETTINGS_LIMITS.aiReviewTimeoutMs.default,
  );
}

async function getSettingsWithMeta(): Promise<{ settings: SystemSettings; hasStoredModel: boolean }> {
  const rows = await query<{ key: string; value_json: unknown }>(
    "SELECT `key`, value_json FROM system_settings WHERE `key` IN (?, ?, ?)",
    [...SETTING_KEYS],
  );
  const stored = new Map(rows.map((row) => [row.key, row.value_json]));
  const aiReview = parseJsonColumn<Partial<SystemSettings["aiReview"]>>(stored.get("ai_review"), {});
  const baseUrl =
    typeof aiReview.baseUrl === "string" && aiReview.baseUrl.trim() !== ""
      ? aiReview.baseUrl.trim().replace(/\/+$/, "")
      : DEFAULT_SETTINGS.aiReview.baseUrl;
  const endpointPath = resolveStoredEndpointPath(aiReview.endpointPath, DEFAULTS.aiReviewEndpointPath);
  const hasStoredModel = typeof aiReview.model === "string" && aiReview.model.trim() !== "";

  return {
    hasStoredModel,
    settings: {
      aiReview: {
        baseUrl,
        endpointPath,
        apiKey: typeof aiReview.apiKey === "string" ? aiReview.apiKey : "",
        model: hasStoredModel ? aiReview.model!.trim() : DEFAULT_SETTINGS.aiReview.model,
        timeoutMs: clampAiReviewTimeout(aiReview.timeoutMs),
        // A row written before v1.5.0 carries no policy and a garbage one degrades to the defaults, so
        // every reader gets a concrete policy without having to know either happened.
        policy: normalizeAiReviewPolicy(aiReview.policy),
      },
      approvalTimeoutMs: clampInt(
        parseJsonColumn<unknown>(stored.get("approval_timeout_ms"), SETTINGS_LIMITS.approvalTimeoutMs.default),
        SETTINGS_LIMITS.approvalTimeoutMs.min,
        SETTINGS_LIMITS.approvalTimeoutMs.max,
        SETTINGS_LIMITS.approvalTimeoutMs.default,
      ),
      maxOutputBytes: clampInt(
        parseJsonColumn<unknown>(stored.get("max_output_bytes"), SETTINGS_LIMITS.maxOutputBytes.default),
        SETTINGS_LIMITS.maxOutputBytes.min,
        SETTINGS_LIMITS.maxOutputBytes.max,
        SETTINGS_LIMITS.maxOutputBytes.default,
      ),
    },
  };
}

export async function getSettings(): Promise<SystemSettings> {
  return (await getSettingsWithMeta()).settings;
}

interface UserSettingsRow {
  user_id: string;
  ai_review_json: unknown;
  ai_review_policy_json: unknown;
  approval_timeout_ms: number | null;
  max_output_bytes: number | null;
  storage_limits_json?: unknown;
  updated_at: string;
}

interface LoadedUserSettings {
  userSettings: UserSettings;
  hasRawAiReview: boolean;
  rawAiReview: Partial<UserAiReviewSettings>;
  hasRawStorageLimits: boolean;
  rawStorageLimits: unknown;
}

async function loadUserSettingsWithRaw(
  userId: string,
  systemFallback?: SystemSettings,
  storageLimitsHostCaps?: StorageLimitsHostCaps,
): Promise<LoadedUserSettings> {
  const system = systemFallback ?? (await getSettings());
  const row = await queryOne<UserSettingsRow>(
    "SELECT user_id, ai_review_json, ai_review_policy_json, approval_timeout_ms, max_output_bytes, storage_limits_json, updated_at FROM user_settings WHERE user_id = ? LIMIT 1",
    [userId],
  );
  const hasRawAiReview =
    row !== null && row.ai_review_json !== null && row.ai_review_json !== undefined;
  const rawAiReview = hasRawAiReview
    ? parseJsonColumn<Partial<UserAiReviewSettings>>(row.ai_review_json, {})
    : {};
  const rawPolicy =
    row && row.ai_review_policy_json !== null && row.ai_review_policy_json !== undefined
      ? parseJsonColumn<unknown>(row.ai_review_policy_json, undefined)
      : system.aiReview.policy;
  const hasRawStorageLimits =
    row !== null && row.storage_limits_json !== null && row.storage_limits_json !== undefined;
  const rawStorageLimits = hasRawStorageLimits
    ? parseJsonColumn<unknown>(row.storage_limits_json, undefined)
    : undefined;

  const baseUrl =
    typeof rawAiReview.baseUrl === "string" && rawAiReview.baseUrl.trim() !== ""
      ? rawAiReview.baseUrl.trim().replace(/\/+$/, "")
      : system.aiReview.baseUrl;
  const endpointPath = resolveStoredEndpointPath(
    rawAiReview.endpointPath,
    system.aiReview.endpointPath ?? DEFAULTS.aiReviewEndpointPath,
  );
  // Personal API key comes strictly from the user's own row; NEVER inherit system.aiReview.apiKey here.
  const apiKey = typeof rawAiReview.apiKey === "string" ? rawAiReview.apiKey : "";
  const model =
    typeof rawAiReview.model === "string" && rawAiReview.model.trim() !== ""
      ? rawAiReview.model.trim()
      : system.aiReview.model;
  const timeoutMs =
    rawAiReview.timeoutMs !== undefined && rawAiReview.timeoutMs !== null
      ? clampAiReviewTimeout(rawAiReview.timeoutMs)
      : system.aiReview.timeoutMs;
  const storageLimits = normalizeUserStorageLimits(rawStorageLimits, storageLimitsHostCaps);

  return {
    hasRawAiReview,
    rawAiReview,
    hasRawStorageLimits,
    rawStorageLimits,
    userSettings: {
      userId,
      aiReview: {
        baseUrl,
        endpointPath,
        apiKey,
        model,
        timeoutMs,
      },
      aiReviewPolicy: normalizeAiReviewPolicy(rawPolicy),
      approvalTimeoutMs:
        row?.approval_timeout_ms !== null && row?.approval_timeout_ms !== undefined
          ? clampInt(
              row.approval_timeout_ms,
              SETTINGS_LIMITS.approvalTimeoutMs.min,
              SETTINGS_LIMITS.approvalTimeoutMs.max,
              system.approvalTimeoutMs,
            )
          : system.approvalTimeoutMs,
      maxOutputBytes:
        row?.max_output_bytes !== null && row?.max_output_bytes !== undefined
          ? clampInt(
              row.max_output_bytes,
              SETTINGS_LIMITS.maxOutputBytes.min,
              SETTINGS_LIMITS.maxOutputBytes.max,
              system.maxOutputBytes,
            )
          : system.maxOutputBytes,
      storageLimits,
      updatedAt: toIso(row?.updated_at) ?? "",
    },
  };
}

export async function getUserSettings(
  userId: string,
  systemFallback?: SystemSettings,
  storageLimitsHostCaps?: StorageLimitsHostCaps,
): Promise<UserSettings> {
  return (await loadUserSettingsWithRaw(userId, systemFallback, storageLimitsHostCaps)).userSettings;
}

/**
 * Derived from the default's key order and never retyped: the console renders its concern matrix in
 * exactly this order, so a second hand-maintained list would drift from the object it describes.
 */
export const AI_REVIEW_CONCERNS: readonly AiReviewConcern[] = Object.keys(
  DEFAULT_AI_REVIEW_POLICY.concernActions,
) as AiReviewConcern[];

const aiReviewRuleListSchema = z
  .array(z.string().trim().min(1).max(AI_REVIEW_POLICY_LIMITS.maxRuleChars))
  .max(AI_REVIEW_POLICY_LIMITS.maxRules);

/**
 * The caps are read from AI_REVIEW_POLICY_LIMITS, never retyped, so the console's maxLength, this
 * schema and the normaliser cannot disagree. A policy outside them is a 422 rather than a silent
 * clamp: the operator has to see that the server will not store what they typed (AUD-V15-L05).
 */
export const aiReviewPolicySchema = z.object({
  allowedRules: aiReviewRuleListSchema,
  deniedRules: aiReviewRuleListSchema,
  escalateRules: aiReviewRuleListSchema,
  maxAutoApproveRisk: z.enum(["low", "medium"]),
  minApproveProbability: z
    .number()
    .min(AI_REVIEW_POLICY_LIMITS.minProbability)
    .max(AI_REVIEW_POLICY_LIMITS.maxProbability),
  // Partial on purpose: a console may post only the concerns it changed, and the normaliser fills
  // every gap from DEFAULT_AI_REVIEW_POLICY.
  concernActions: z.partialRecord(z.enum(AI_REVIEW_CONCERNS), z.enum(["reject", "escalate"])),
  customInstructions: z.string().max(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars),
});

// Exported for tests/settings-masking.test.ts, the same way the other route schemas are.
export const settingsSchema = z.object({
  aiReview: z.object({
    baseUrl: z.string().trim().min(1).max(512),
    // null/undefined = "keep the stored key": the console never receives the plaintext to echo back.
    apiKey: z.string().max(512).nullish(),
    // The only way to forget the key: an empty apiKey means "unchanged", never "delete".
    clearApiKey: z.boolean().optional(),
    model: z.string().trim().min(1).max(128),
    timeoutMs: z.number().int().nonnegative(),
    // Optional so a console that sends no policy still saves; a policy that IS present is validated,
    // so an out-of-range cap answers 422 instead of being quietly clamped away.
    policy: aiReviewPolicySchema.optional(),
  }),
  approvalTimeoutMs: z.number().int().nonnegative(),
  maxOutputBytes: z.number().int().nonnegative(),
});

export const userAiReviewPatchSchema = z.object({
  // Blank/empty baseUrl is allowed so users can clear a custom override and revert to server defaults.
  baseUrl: z.string().trim().max(512).optional(),
  // Validated explicitly via normalizeAiReviewEndpointPath so errors surface as 422 invalid_ai_review_endpoint_path.
  endpointPath: z.string().nullish(),
  apiKey: z.string().max(512).nullish(),
  clearApiKey: z.boolean().optional(),
  model: z.string().trim().min(1).max(128).optional(),
  timeoutMs: z.number().int().nonnegative().optional(),
});

export const globalStoreLimitsPatchSchema = z
  .object({
    // Bounds & integer checks run against live hostCaps in validateUserStorageLimits (422 invalid_storage_limits).
    maxFolders: z.number().optional(),
    maxBytes: z.number().optional(),
  })
  .strict();

export const userStorageLimitsPatchSchema = z
  .object({
    globalSkills: globalStoreLimitsPatchSchema.optional(),
    globalMcps: globalStoreLimitsPatchSchema.optional(),
  })
  .strict();

export const userSettingsPatchSchema = z.object({
  aiReview: userAiReviewPatchSchema.optional(),
  aiReviewPolicy: aiReviewPolicySchema.optional(),
  approvalTimeoutMs: z.number().int().nonnegative().optional(),
  maxOutputBytes: z.number().int().nonnegative().optional(),
  storageLimits: userStorageLimitsPatchSchema.optional(),
});

export const updateSettingsSchema = z
  .object({
    userSettings: userSettingsPatchSchema,
  })
  .strict();

/**
 * Queries the relay for non-secret server/env fallback metadata (`AI_REVIEW_API_KEY` /
 * `AI_REVIEW_MODEL` / effective server defaults) so every user sees accurate availability when the
 * key lives in the relay `.env` or read-only `system_settings` (AUD-V20-L15, PROD-V20-05).
 * Fails gracefully to `{ envKeyConfigured: false }` if unreachable.
 */
async function fetchRelayAiReviewStatus(call: RelayCallFn = relayCall): Promise<RelayAiReviewStatus> {
  try {
    const raw = await relayClient.getAiReviewStatus(call);
    if (!raw || typeof raw !== "object") return { envKeyConfigured: false };
    const envModel = typeof raw.envModel === "string" && raw.envModel.trim() !== "" ? raw.envModel.trim() : undefined;
    const serverDefaultBaseUrl =
      typeof raw.serverDefaultBaseUrl === "string" && raw.serverDefaultBaseUrl.trim() !== ""
        ? raw.serverDefaultBaseUrl.trim().replace(/\/+$/, "")
        : undefined;
    let serverDefaultEndpointPath: string | undefined;
    if (typeof raw.serverDefaultEndpointPath === "string" && raw.serverDefaultEndpointPath.trim() !== "") {
      const checkedPath = normalizeAiReviewEndpointPath(
        raw.serverDefaultEndpointPath,
        DEFAULTS.aiReviewEndpointPath,
      );
      if (checkedPath.ok && checkedPath.value !== "") {
        serverDefaultEndpointPath = checkedPath.value;
      }
    }
    const serverDefaultModel =
      typeof raw.serverDefaultModel === "string" && raw.serverDefaultModel.trim() !== ""
        ? raw.serverDefaultModel.trim()
        : undefined;
    const serverDefaultTimeoutMs =
      typeof raw.serverDefaultTimeoutMs === "number" && Number.isFinite(raw.serverDefaultTimeoutMs)
        ? clampAiReviewTimeout(raw.serverDefaultTimeoutMs)
        : undefined;
    return {
      envKeyConfigured: raw.envKeyConfigured === true,
      ...(typeof raw.envBaseUrlConfigured === "boolean" ? { envBaseUrlConfigured: raw.envBaseUrlConfigured } : {}),
      ...(envModel !== undefined ? { envModel } : {}),
      ...(typeof raw.serverKeyConfigured === "boolean" ? { serverKeyConfigured: raw.serverKeyConfigured } : {}),
      ...(serverDefaultBaseUrl !== undefined ? { serverDefaultBaseUrl } : {}),
      ...(serverDefaultEndpointPath !== undefined ? { serverDefaultEndpointPath } : {}),
      ...(serverDefaultModel !== undefined ? { serverDefaultModel } : {}),
      ...(serverDefaultTimeoutMs !== undefined ? { serverDefaultTimeoutMs } : {}),
    };
  } catch {
    return { envKeyConfigured: false };
  }
}

interface ResolvedServerDefaults {
  serverDefaultBaseUrl: string;
  serverDefaultEndpointPath: string;
  serverDefaultModel: string;
  serverDefaultTimeoutMs: number;
  envKeyConfigured: boolean;
  serverKeyConfigured: boolean;
  serverFallback: SystemSettings;
}

function resolveServerDefaults(
  system: SystemSettings,
  hasStoredModel: boolean,
  relayStatus: RelayAiReviewStatus,
): ResolvedServerDefaults {
  const dbKeyConfigured = system.aiReview.apiKey.trim() !== "";
  const envKeyConfigured = Boolean(relayStatus.envKeyConfigured);
  const serverKeyConfigured =
    typeof relayStatus.serverKeyConfigured === "boolean"
      ? relayStatus.serverKeyConfigured
      : dbKeyConfigured || envKeyConfigured;
  const serverDefaultBaseUrl = relayStatus.serverDefaultBaseUrl ?? system.aiReview.baseUrl;
  const serverDefaultEndpointPath =
    relayStatus.serverDefaultEndpointPath ??
    resolveStoredEndpointPath(system.aiReview.endpointPath, DEFAULTS.aiReviewEndpointPath);
  const serverDefaultModel =
    relayStatus.serverDefaultModel ??
    (hasStoredModel ? system.aiReview.model : relayStatus.envModel || system.aiReview.model);
  const serverDefaultTimeoutMs = relayStatus.serverDefaultTimeoutMs ?? system.aiReview.timeoutMs;
  const serverFallback: SystemSettings = {
    ...system,
    aiReview: {
      ...system.aiReview,
      baseUrl: serverDefaultBaseUrl,
      endpointPath: serverDefaultEndpointPath,
      // Never copy the server's API key into per-user settings.
      apiKey: "",
      model: serverDefaultModel,
      timeoutMs: serverDefaultTimeoutMs,
    },
  };
  return {
    serverDefaultBaseUrl,
    serverDefaultEndpointPath,
    serverDefaultModel,
    serverDefaultTimeoutMs,
    envKeyConfigured,
    serverKeyConfigured,
    serverFallback,
  };
}

async function buildSettingsView(
  session: AdminSession,
  preloaded?: {
    systemMeta: { settings: SystemSettings; hasStoredModel: boolean };
    relayStatus: RelayAiReviewStatus;
    storageLimitsHostCaps: StorageLimitsHostCaps;
  },
): Promise<SettingsView> {
  const [systemMeta, relayStatus, storageLimitsHostCaps] = preloaded
    ? [preloaded.systemMeta, preloaded.relayStatus, preloaded.storageLimitsHostCaps]
    : await Promise.all([
        getSettingsWithMeta(),
        fetchRelayAiReviewStatus(relayCall),
        relayClient.getStorageLimitsCaps(relayCall),
      ]);
  const {
    serverDefaultBaseUrl,
    serverDefaultEndpointPath,
    serverDefaultModel,
    serverDefaultTimeoutMs,
    envKeyConfigured,
    serverKeyConfigured,
    serverFallback,
  } = resolveServerDefaults(systemMeta.settings, systemMeta.hasStoredModel, relayStatus);

  const userSettings = await getUserSettings(session.userId, serverFallback, storageLimitsHostCaps);
  const hasBaseUrl = userSettings.aiReview.baseUrl.trim() !== "";
  const userHasPersonalKey = userSettings.aiReview.apiKey.trim() !== "";
  const userOrigin = originOf(userSettings.aiReview.baseUrl);
  const serverOrigin = originOf(serverDefaultBaseUrl);
  const sameOriginAsServer = userOrigin !== null && serverOrigin !== null && userOrigin === serverOrigin;
  const userEndpointPath = resolveStoredEndpointPath(
    userSettings.aiReview.endpointPath,
    serverDefaultEndpointPath,
  );
  const sameEndpointPathAsServer = userEndpointPath === serverDefaultEndpointPath;
  const source: AiReviewerPublicStatus["source"] = !hasBaseUrl
    ? "none"
    : userHasPersonalKey
      ? "user"
      : serverKeyConfigured && sameOriginAsServer && sameEndpointPathAsServer
        ? "server"
        : "none";

  const aiReviewerStatus: AiReviewerPublicStatus = {
    configured: source !== "none",
    model: userSettings.aiReview.model,
    envKeyConfigured,
    source,
    serverDefaultBaseUrl,
    serverDefaultEndpointPath,
    serverDefaultModel,
    serverDefaultTimeoutMs,
  };
  return {
    userSettings: maskUserSettings(userSettings),
    aiReviewerStatus,
    storageLimitsHostCaps,
  };
}

export async function readSettings(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  return json(await buildSettingsView(session));
}

/**
 * The relay caches settings for 5 s, so a policy saved here is not live there until something makes
 * it reload. Best effort on purpose: the save is already committed, so an unanswered invalidation is
 * a log line and never a failed request.
 */
export async function invalidateRelaySettings(call: RelayCaller = relayCall): Promise<boolean> {
  try {
    await call("POST", RELAY_INTERNAL_PATHS.settingsInvalidate, {});
    return true;
  } catch (err) {
    console.warn(`[admin] settings cache invalidation failed: ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
}

export async function invalidateRelayUserSettings(userId: string, call: RelayCaller = relayCall): Promise<boolean> {
  try {
    await call("POST", RELAY_INTERNAL_PATHS.userSettingsInvalidate(userId), {});
    return true;
  } catch (err) {
    console.warn(
      `[admin] user settings cache invalidation failed for ${userId}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return false;
  }
}

export async function replaceSettings(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const body = await parseBody(ctx, updateSettingsSchema);
  const incomingUser = body.userSettings;
  const now = toMysqlDate(new Date());

  const [systemMeta, relayStatus, storageLimitsHostCaps] = await Promise.all([
    getSettingsWithMeta(),
    fetchRelayAiReviewStatus(relayCall),
    relayClient.getStorageLimitsCaps(relayCall),
  ]);
  const { serverDefaultBaseUrl, serverDefaultEndpointPath, serverFallback } = resolveServerDefaults(
    systemMeta.settings,
    systemMeta.hasStoredModel,
    relayStatus,
  );
  const {
    userSettings: existingUser,
    hasRawAiReview,
    rawAiReview,
    hasRawStorageLimits,
    rawStorageLimits,
  } = await loadUserSettingsWithRaw(session.userId, serverFallback, storageLimitsHostCaps);

  let serializedAiReview: string | null = hasRawAiReview ? JSON.stringify(rawAiReview) : null;
  if (incomingUser.aiReview !== undefined) {
    const incomingAi = incomingUser.aiReview;
    const existingStoredBaseUrl =
      typeof rawAiReview.baseUrl === "string" && rawAiReview.baseUrl.trim() !== ""
        ? rawAiReview.baseUrl.trim().replace(/\/+$/, "")
        : "";
    const existingStoredEndpointCheck =
      typeof rawAiReview.endpointPath === "string" && rawAiReview.endpointPath.trim() !== ""
        ? normalizeAiReviewEndpointPath(rawAiReview.endpointPath, "")
        : null;
    const existingStoredEndpointPath = existingStoredEndpointCheck?.ok ? existingStoredEndpointCheck.value : "";
    const existingEffectiveEndpointPath = resolveStoredEndpointPath(
      existingUser.aiReview.endpointPath,
      serverDefaultEndpointPath,
    );

    let storedBaseUrl: string;
    let nextEffectiveBaseUrl: string;
    if (incomingAi.baseUrl !== undefined) {
      const trimmedBaseUrl = incomingAi.baseUrl.trim();
      if (trimmedBaseUrl === "") {
        storedBaseUrl = "";
        nextEffectiveBaseUrl = serverDefaultBaseUrl;
      } else {
        storedBaseUrl = validateAiReviewBaseUrl(trimmedBaseUrl);
        nextEffectiveBaseUrl = storedBaseUrl;
      }
    } else {
      storedBaseUrl = existingStoredBaseUrl;
      nextEffectiveBaseUrl = existingUser.aiReview.baseUrl;
    }

    let storedEndpointPath: string;
    let nextEffectiveEndpointPath: string;
    if (incomingAi.endpointPath !== undefined) {
      storedEndpointPath = validateAiReviewEndpointPath(incomingAi.endpointPath, "");
      nextEffectiveEndpointPath = storedEndpointPath === "" ? serverDefaultEndpointPath : storedEndpointPath;
    } else {
      storedEndpointPath = existingStoredEndpointPath;
      nextEffectiveEndpointPath = existingEffectiveEndpointPath;
    }

    const originChanged = originOf(nextEffectiveBaseUrl) !== originOf(existingUser.aiReview.baseUrl);
    const endpointPathChanged = nextEffectiveEndpointPath !== existingEffectiveEndpointPath;
    const nextAiReview: UserAiReviewSettings = {
      baseUrl: storedBaseUrl,
      endpointPath: storedEndpointPath,
      apiKey: resolveApiKey(incomingAi, existingUser.aiReview.apiKey, {
        originChanged,
        endpointPathChanged,
      }),
      model: incomingAi.model ?? existingUser.aiReview.model,
      timeoutMs:
        incomingAi.timeoutMs !== undefined
          ? clampAiReviewTimeout(incomingAi.timeoutMs)
          : existingUser.aiReview.timeoutMs,
    };
    serializedAiReview = JSON.stringify(aiReviewForStorage(nextAiReview));
  }

  let serializedStorageLimits: string | null = hasRawStorageLimits ? JSON.stringify(rawStorageLimits) : null;
  if (incomingUser.storageLimits !== undefined) {
    const nextStorageLimits = validateUserStorageLimits(
      incomingUser.storageLimits,
      existingUser.storageLimits,
      storageLimitsHostCaps,
    );
    serializedStorageLimits = JSON.stringify(nextStorageLimits);
  }

  const nextPolicy =
    incomingUser.aiReviewPolicy !== undefined
      ? normalizeAiReviewPolicy(incomingUser.aiReviewPolicy)
      : normalizeAiReviewPolicy(existingUser.aiReviewPolicy);
  const nextApprovalTimeoutMs =
    incomingUser.approvalTimeoutMs !== undefined
      ? clampInt(
          incomingUser.approvalTimeoutMs,
          SETTINGS_LIMITS.approvalTimeoutMs.min,
          SETTINGS_LIMITS.approvalTimeoutMs.max,
          existingUser.approvalTimeoutMs,
        )
      : existingUser.approvalTimeoutMs;
  const nextMaxOutputBytes =
    incomingUser.maxOutputBytes !== undefined
      ? clampInt(
          incomingUser.maxOutputBytes,
          SETTINGS_LIMITS.maxOutputBytes.min,
          SETTINGS_LIMITS.maxOutputBytes.max,
          existingUser.maxOutputBytes,
        )
      : existingUser.maxOutputBytes;
  const serializedPolicy = JSON.stringify(nextPolicy);

  await execute(
    `INSERT INTO user_settings (user_id, ai_review_json, ai_review_policy_json, approval_timeout_ms, max_output_bytes, updated_at, storage_limits_json)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       ai_review_json = ?,
       ai_review_policy_json = ?,
       approval_timeout_ms = ?,
       max_output_bytes = ?,
       updated_at = ?,
       storage_limits_json = ?`,
    [
      session.userId,
      serializedAiReview,
      serializedPolicy,
      nextApprovalTimeoutMs,
      nextMaxOutputBytes,
      now,
      serializedStorageLimits,
      serializedAiReview,
      serializedPolicy,
      nextApprovalTimeoutMs,
      nextMaxOutputBytes,
      now,
      serializedStorageLimits,
    ],
  );

  await invalidateRelayUserSettings(session.userId);

  return json(await buildSettingsView(session, { systemMeta, relayStatus, storageLimitsHostCaps }));
}

/**
 * Delegates the probe to the relay so it exercises the calling user's exact effective AI review
 * config (personal overrides + same-origin server/env fallback) and network path.
 * Never throws so the UI renders diagnostic results even when the relay or upstream is unreachable.
 */
export async function testAiReview(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const startedAt = Date.now();
  try {
    const result = await relayClient.testAiReview(PROBE_RELAY_TIMEOUT_MS, relayCall, session.userId);
    return json(result);
  } catch (err) {
    return json({
      ok: false,
      status: 0,
      latencyMs: Date.now() - startedAt,
      error: err instanceof Error ? err.message : "AI reviewer probe failed",
    });
  }
}

/** Kept as an alias for the legacy /api/settings/test-9router route. */
export const testNineRouter = testAiReview;
