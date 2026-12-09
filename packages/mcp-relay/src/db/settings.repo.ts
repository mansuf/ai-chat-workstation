import type {
  EffectiveUserSettings,
  RelayAiReviewStatus,
  StorageLimitsHostCaps,
  SystemSettings,
} from "@ai-chat-workstation/shared";
import {
  DEFAULT_AI_REVIEW_POLICY,
  DEFAULTS,
  execute,
  normalizeAiReviewEndpointPath,
  normalizeAiReviewPolicy,
  normalizeUserStorageLimits,
  parseJsonColumn,
  query,
  queryOne,
  SETTINGS_LIMITS,
  toMysqlDate,
} from "@ai-chat-workstation/shared";
import {
  AI_REVIEW_API_KEY,
  AI_REVIEW_BASE_URL,
  AI_REVIEW_ENDPOINT_PATH,
  AI_REVIEW_MODEL,
  AI_REVIEW_TIMEOUT_MS,
  APPROVAL_TIMEOUT_MS,
  getStorageLimitsHostCaps,
  MAX_OUTPUT_BYTES,
} from "../env.ts";

export const SETTING_KEYS = ["ai_review", "approval_timeout_ms", "max_output_bytes"] as const;
export type SettingKey = (typeof SETTING_KEYS)[number];

const CACHE_TTL_MS = 5_000;
const MAX_USER_SETTINGS_CACHE = 4_096;
let cache: { at: number; value: SystemSettings } | null = null;
const userSettingsCache = new Map<string, { at: number; value: EffectiveUserSettings }>();
/**
 * Monotonic invalidation epochs prevent an in-flight DB read that started before an invalidation
 * call from writing stale settings back into the 5 s cache (AUD-V20-L12).
 */
let systemCacheEpoch = 0;
let globalUserCacheEpoch = 0;
const userCacheEpochs = new Map<string, number>();

function normalizeUserCacheKey(userId: string): string {
  return userId.trim().toLowerCase();
}

export interface UserSettingsDbRow {
  user_id?: string;
  ai_review_json?: unknown;
  ai_review_policy_json: unknown;
  approval_timeout_ms: unknown;
  max_output_bytes: unknown;
  storage_limits_json?: unknown;
}

function resolveEndpointPath(raw: unknown, fallback: string): string {
  const checked = normalizeAiReviewEndpointPath(raw, fallback);
  return checked.ok ? checked.value : fallback;
}

function boundedInt(value: unknown, fallback: number, min: number, max: number): number {
  const safeFallback = Math.min(max, Math.max(min, Math.floor(fallback)));
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return safeFallback;
  return Math.min(max, Math.max(min, Math.floor(parsed)));
}

export function defaultSettings(): SystemSettings {
  return {
    aiReview: {
      baseUrl: AI_REVIEW_BASE_URL || DEFAULTS.aiReviewBaseUrl,
      endpointPath: AI_REVIEW_ENDPOINT_PATH || DEFAULTS.aiReviewEndpointPath,
      apiKey: AI_REVIEW_API_KEY,
      model: AI_REVIEW_MODEL || DEFAULTS.aiReviewModel,
      timeoutMs: boundedInt(
        AI_REVIEW_TIMEOUT_MS,
        SETTINGS_LIMITS.aiReviewTimeoutMs.default,
        SETTINGS_LIMITS.aiReviewTimeoutMs.min,
        SETTINGS_LIMITS.aiReviewTimeoutMs.max,
      ),
      // Normalised, so this is a fresh object per call: DEFAULT_AI_REVIEW_POLICY is shared module
      // state, and one caller's edit must not rewrite the default for every later request.
      policy: normalizeAiReviewPolicy(DEFAULT_AI_REVIEW_POLICY),
    },
    approvalTimeoutMs: boundedInt(
      APPROVAL_TIMEOUT_MS,
      SETTINGS_LIMITS.approvalTimeoutMs.default,
      SETTINGS_LIMITS.approvalTimeoutMs.min,
      SETTINGS_LIMITS.approvalTimeoutMs.max,
    ),
    maxOutputBytes: boundedInt(
      MAX_OUTPUT_BYTES,
      SETTINGS_LIMITS.maxOutputBytes.default,
      SETTINGS_LIMITS.maxOutputBytes.min,
      SETTINGS_LIMITS.maxOutputBytes.max,
    ),
  };
}

/** Extracts an unambiguous URL origin, or null for malformed / opaque URLs. */
function urlOrigin(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    return parsed.origin === "null" ? null : parsed.origin;
  } catch {
    return null;
  }
}

/** Exported for the C05 / H02 regression tests: the merge is pure, the cache and the query are not. */
export function mergeSettings(raw: Map<string, unknown>): SystemSettings {
  const base = defaultSettings();
  const baseEndpointPath = resolveEndpointPath(
    base.aiReview.endpointPath,
    AI_REVIEW_ENDPOINT_PATH || DEFAULTS.aiReviewEndpointPath,
  );
  const ai = parseJsonColumn<Record<string, unknown>>(raw.get("ai_review"), {});
  const baseUrl = typeof ai.baseUrl === "string" && ai.baseUrl.trim() !== "" ? ai.baseUrl.trim() : base.aiReview.baseUrl;
  const rawEndpointPath = typeof ai.endpointPath === "string" ? ai.endpointPath.trim() : "";
  let endpointPath = baseEndpointPath;
  let sameEndpointPath = true;
  if (rawEndpointPath !== "") {
    const checked = normalizeAiReviewEndpointPath(rawEndpointPath, baseEndpointPath);
    if (checked.ok) {
      endpointPath = checked.value;
      sameEndpointPath = endpointPath === baseEndpointPath;
    } else {
      endpointPath = rawEndpointPath;
      sameEndpointPath = false;
    }
  }
  const model = typeof ai.model === "string" && ai.model.trim() !== "" ? ai.model.trim() : base.aiReview.model;
  // AUD-C05 + AUD-V15-H02: a blank stored key falls back to AI_REVIEW_API_KEY from the environment
  // ONLY when the configured baseUrl shares the exact origin of the env/default AI_REVIEW_BASE_URL
  // AND the resolved endpointPath matches the env/default AI_REVIEW_ENDPOINT_PATH.
  // Pointing baseUrl at a different origin or overriding endpointPath without providing a key must
  // leave apiKey empty rather than forwarding the host environment key to an arbitrary target.
  const storedApiKey = typeof ai.apiKey === "string" ? ai.apiKey.trim() : "";
  const baseOrigin = urlOrigin(base.aiReview.baseUrl);
  const configuredOrigin = urlOrigin(baseUrl);
  const sameOrigin = baseOrigin !== null && configuredOrigin !== null && configuredOrigin === baseOrigin;
  const apiKey = storedApiKey !== "" ? storedApiKey : sameOrigin && sameEndpointPath ? base.aiReview.apiKey : "";
  return {
    aiReview: {
      baseUrl: baseUrl.replace(/\/+$/, ""),
      endpointPath,
      apiKey,
      model,
      timeoutMs: boundedInt(
        ai.timeoutMs,
        base.aiReview.timeoutMs,
        SETTINGS_LIMITS.aiReviewTimeoutMs.min,
        SETTINGS_LIMITS.aiReviewTimeoutMs.max,
      ),
      // A row written before v1.5.0 carries no policy and a hand-edited one may carry garbage; the
      // normaliser turns either into the defaults instead of throwing inside an approval path.
      policy: normalizeAiReviewPolicy(ai.policy),
    },
    approvalTimeoutMs: boundedInt(
      raw.get("approval_timeout_ms"),
      base.approvalTimeoutMs,
      SETTINGS_LIMITS.approvalTimeoutMs.min,
      SETTINGS_LIMITS.approvalTimeoutMs.max,
    ),
    maxOutputBytes: boundedInt(
      raw.get("max_output_bytes"),
      base.maxOutputBytes,
      SETTINGS_LIMITS.maxOutputBytes.min,
      SETTINGS_LIMITS.maxOutputBytes.max,
    ),
  };
}

/**
 * Pure merge of server/system reviewer fallback config with per-user AI reviewer connection,
 * decision policy, execution limits, and storage quotas.
 *
 * AUD-V15-H02: a user who configures a custom `baseUrl` on a different origin OR overrides
 * `endpointPath` away from the server default without providing a personal `apiKey` MUST receive
 * `apiKey: ""` rather than inheriting the server/env API key.
 */
export function mergeEffectiveUserSettings(
  ownerUserId: string,
  system: SystemSettings,
  userRow: UserSettingsDbRow | null,
  hostCaps?: Partial<StorageLimitsHostCaps> | null,
): EffectiveUserSettings {
  const systemBaseUrl = system.aiReview.baseUrl.trim().replace(/\/+$/, "");
  const systemEndpointPath = resolveEndpointPath(
    system.aiReview.endpointPath,
    AI_REVIEW_ENDPOINT_PATH || DEFAULTS.aiReviewEndpointPath,
  );
  const rawUserAi =
    userRow && userRow.ai_review_json !== null && userRow.ai_review_json !== undefined
      ? parseJsonColumn<unknown>(userRow.ai_review_json, null)
      : null;
  const userAi =
    rawUserAi !== null && typeof rawUserAi === "object" && !Array.isArray(rawUserAi)
      ? (rawUserAi as Record<string, unknown>)
      : {};

  const userBaseUrl = typeof userAi.baseUrl === "string" ? userAi.baseUrl.trim().replace(/\/+$/, "") : "";
  const baseUrl = userBaseUrl !== "" ? userBaseUrl : systemBaseUrl;

  const rawUserEndpointPath = typeof userAi.endpointPath === "string" ? userAi.endpointPath.trim() : "";
  let endpointPath = systemEndpointPath;
  let sameEndpointPath = true;
  if (rawUserEndpointPath !== "") {
    const checked = normalizeAiReviewEndpointPath(rawUserEndpointPath, systemEndpointPath);
    if (checked.ok) {
      endpointPath = checked.value;
      sameEndpointPath = endpointPath === systemEndpointPath;
    } else {
      endpointPath = rawUserEndpointPath;
      sameEndpointPath = false;
    }
  }

  const userModel = typeof userAi.model === "string" ? userAi.model.trim() : "";
  const model = userModel !== "" ? userModel : system.aiReview.model;

  const rawUserTimeout =
    typeof userAi.timeoutMs === "number" || typeof userAi.timeoutMs === "string" ? userAi.timeoutMs : undefined;
  const timeoutMs =
    rawUserTimeout !== undefined && rawUserTimeout !== ""
      ? boundedInt(
          rawUserTimeout,
          system.aiReview.timeoutMs,
          SETTINGS_LIMITS.aiReviewTimeoutMs.min,
          SETTINGS_LIMITS.aiReviewTimeoutMs.max,
        )
      : boundedInt(
          system.aiReview.timeoutMs,
          SETTINGS_LIMITS.aiReviewTimeoutMs.default,
          SETTINGS_LIMITS.aiReviewTimeoutMs.min,
          SETTINGS_LIMITS.aiReviewTimeoutMs.max,
        );

  // AUD-V15-H02: inherit system/env apiKey ONLY when the effective baseUrl shares the exact origin
  // of system.aiReview.baseUrl AND the effective endpointPath matches system.aiReview.endpointPath;
  // overriding either origin or endpointPath without a personal user apiKey leaves apiKey blank.
  const userApiKey = typeof userAi.apiKey === "string" ? userAi.apiKey.trim() : "";
  const systemOrigin = urlOrigin(systemBaseUrl);
  const effectiveOrigin = urlOrigin(baseUrl);
  const sameOrigin = systemOrigin !== null && effectiveOrigin !== null && effectiveOrigin === systemOrigin;
  const apiKey = userApiKey !== "" ? userApiKey : sameOrigin && sameEndpointPath ? system.aiReview.apiKey : "";

  const systemPolicy = normalizeAiReviewPolicy(system.aiReview.policy);
  let policy = systemPolicy;
  if (userRow && userRow.ai_review_policy_json !== null && userRow.ai_review_policy_json !== undefined) {
    const parsed = parseJsonColumn<unknown>(userRow.ai_review_policy_json, null);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      policy = normalizeAiReviewPolicy(parsed);
    }
  }
  const approvalTimeoutMs =
    userRow && userRow.approval_timeout_ms !== null && userRow.approval_timeout_ms !== undefined
      ? boundedInt(
          userRow.approval_timeout_ms,
          system.approvalTimeoutMs,
          SETTINGS_LIMITS.approvalTimeoutMs.min,
          SETTINGS_LIMITS.approvalTimeoutMs.max,
        )
      : boundedInt(
          system.approvalTimeoutMs,
          SETTINGS_LIMITS.approvalTimeoutMs.default,
          SETTINGS_LIMITS.approvalTimeoutMs.min,
          SETTINGS_LIMITS.approvalTimeoutMs.max,
        );
  const maxOutputBytes =
    userRow && userRow.max_output_bytes !== null && userRow.max_output_bytes !== undefined
      ? boundedInt(
          userRow.max_output_bytes,
          system.maxOutputBytes,
          SETTINGS_LIMITS.maxOutputBytes.min,
          SETTINGS_LIMITS.maxOutputBytes.max,
        )
      : boundedInt(
          system.maxOutputBytes,
          SETTINGS_LIMITS.maxOutputBytes.default,
          SETTINGS_LIMITS.maxOutputBytes.min,
          SETTINGS_LIMITS.maxOutputBytes.max,
        );
  const parsedStorageLimits =
    userRow && userRow.storage_limits_json !== null && userRow.storage_limits_json !== undefined
      ? parseJsonColumn<unknown>(userRow.storage_limits_json, null)
      : null;
  const storageLimits = normalizeUserStorageLimits(parsedStorageLimits, hostCaps ?? getStorageLimitsHostCaps());

  return {
    userId: ownerUserId,
    aiReview: {
      baseUrl,
      endpointPath,
      apiKey,
      model,
      timeoutMs,
      policy,
    },
    approvalTimeoutMs,
    maxOutputBytes,
    storageLimits,
  };
}

export type SettingsRowReader = () => Promise<Array<{ key: string; value_json: unknown }>>;
export type UserSettingsRowReader = (ownerUserId: string) => Promise<UserSettingsDbRow | null>;

const defaultSettingsReader: SettingsRowReader = () =>
  query<{ key: string; value_json: unknown }>(`SELECT \`key\`, value_json FROM system_settings`);

const defaultUserSettingsReader: UserSettingsRowReader = (ownerUserId) =>
  queryOne<UserSettingsDbRow>(
    `SELECT user_id, ai_review_json, ai_review_policy_json, approval_timeout_ms, max_output_bytes, storage_limits_json
       FROM user_settings
      WHERE user_id = ?`,
    [ownerUserId],
  );

/**
 * Non-secret relay AI review fallback status for `GET /internal/settings/ai-review-status`.
 * Falls back cleanly to env defaults when DB is unavailable.
 */
export async function getAiReviewStatus(
  readRows: SettingsRowReader = defaultSettingsReader,
): Promise<RelayAiReviewStatus> {
  const system = await getSettings(false, readRows).catch(() => defaultSettings());
  const serverDefaultEndpointPath = resolveEndpointPath(
    system.aiReview.endpointPath,
    AI_REVIEW_ENDPOINT_PATH || DEFAULTS.aiReviewEndpointPath,
  );
  return {
    envKeyConfigured: AI_REVIEW_API_KEY.trim() !== "",
    envBaseUrlConfigured: AI_REVIEW_BASE_URL.trim() !== "",
    ...(AI_REVIEW_MODEL.trim() !== "" ? { envModel: AI_REVIEW_MODEL.trim() } : {}),
    serverKeyConfigured: system.aiReview.apiKey.trim() !== "",
    serverDefaultBaseUrl: system.aiReview.baseUrl,
    serverDefaultEndpointPath,
    serverDefaultModel: system.aiReview.model,
    serverDefaultTimeoutMs: system.aiReview.timeoutMs,
  };
}

/**
 * Reads system_settings with a 5s cache.
 * AUD-V15-M10: on a DB error, fail closed (rethrow) and never overwrite an existing cache entry or
 * poison the cache with permissive defaultSettings().
 */
export async function getSettings(
  force = false,
  readRows: SettingsRowReader = defaultSettingsReader,
): Promise<SystemSettings> {
  const now = Date.now();
  if (!force && cache && now - cache.at < CACHE_TTL_MS) return cache.value;
  const startEpoch = systemCacheEpoch;
  const rows = await readRows();
  const value = mergeSettings(new Map(rows.map((row) => [String(row.key), row.value_json])));
  if (systemCacheEpoch === startEpoch) {
    cache = { at: Date.now(), value };
  }
  return value;
}

function pruneUserSettingsCache(now: number): void {
  for (const [key, entry] of userSettingsCache) {
    if (now - entry.at >= CACHE_TTL_MS) {
      userSettingsCache.delete(key);
    } else if (userSettingsCache.size < MAX_USER_SETTINGS_CACHE) {
      break;
    }
  }
  while (userSettingsCache.size >= MAX_USER_SETTINGS_CACHE) {
    const oldest = userSettingsCache.keys().next();
    if (oldest.done) break;
    userSettingsCache.delete(oldest.value);
  }
}

/**
 * Reads effective settings for one tenant (per-user `user_settings` AI reviewer connection, policy
 * & limits merged with `system_settings` / env fallback) with a 5 s per-user cache. Fails closed
 * on DB error without poisoning the cache.
 */
export async function getEffectiveSettingsForUser(
  ownerUserId: string,
  force = false,
  deps: { readSystemRows?: SettingsRowReader; readUserRow?: UserSettingsRowReader } = {},
): Promise<EffectiveUserSettings> {
  const key = normalizeUserCacheKey(ownerUserId);
  const now = Date.now();
  const cached = userSettingsCache.get(key);
  if (!force && cached && now - cached.at < CACHE_TTL_MS) return cached.value;

  const startGlobalEpoch = globalUserCacheEpoch;
  const startUserEpoch = userCacheEpochs.get(key) ?? 0;
  const [system, userRow] = await Promise.all([
    getSettings(force, deps.readSystemRows ?? defaultSettingsReader),
    (deps.readUserRow ?? defaultUserSettingsReader)(key),
  ]);
  const value = mergeEffectiveUserSettings(key, system, userRow);
  if (globalUserCacheEpoch === startGlobalEpoch && (userCacheEpochs.get(key) ?? 0) === startUserEpoch) {
    const writtenAt = Date.now();
    if (userSettingsCache.size >= MAX_USER_SETTINGS_CACHE) pruneUserSettingsCache(writtenAt);
    userSettingsCache.delete(key);
    userSettingsCache.set(key, { at: writtenAt, value });
  }
  return value;
}

export function invalidateUserSettingsCache(userId: string): void {
  const key = normalizeUserCacheKey(userId);
  userSettingsCache.delete(key);
  if (userCacheEpochs.size >= MAX_USER_SETTINGS_CACHE && !userCacheEpochs.has(key)) {
    const oldest = userCacheEpochs.keys().next();
    if (!oldest.done) userCacheEpochs.delete(oldest.value);
  }
  userCacheEpochs.set(key, (userCacheEpochs.get(key) ?? 0) + 1);
}

export function invalidateSettings(): void {
  systemCacheEpoch += 1;
  globalUserCacheEpoch += 1;
  cache = null;
  userSettingsCache.clear();
  userCacheEpochs.clear();
}

export const invalidateSettingsCache = invalidateSettings;

export async function setSetting(key: SettingKey, value: unknown): Promise<void> {
  // Row alias form: VALUES(col) is deprecated since MySQL 8.0.20 (AUD-M18f).
  await execute(
    `INSERT INTO system_settings (\`key\`, value_json, updated_at) VALUES (?, ?, ?) AS new
     ON DUPLICATE KEY UPDATE value_json = new.value_json, updated_at = new.updated_at`,
    [key, JSON.stringify(value), toMysqlDate(new Date())],
  );
  invalidateSettings();
}
