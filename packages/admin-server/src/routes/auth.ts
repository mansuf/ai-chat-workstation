/** Login, self-registration, logout, public bootstrap, session introspection, password change, and account deletion. */
import {
  execute,
  queryOne,
  toMysqlDate,
  withTransaction,
  type AdminSessionInfo,
  type AdminUser,
  type PublicBootstrapResponse,
  type UserRevokeResult,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, formatErrorSummary, json, jsonError, parseBody, type Ctx } from "../http.ts";
import {
  ARGON2_WAIT_TIMEOUT_MS,
  MAX_CONCURRENT_ARGON2,
  MAX_QUEUED_ARGON2,
  SemaphoreBusyError,
  createConcurrencyLimiter,
  hashPassword,
  verifyPassword,
} from "../auth/password.ts";
import { createSession, destroyOtherSessions, destroySession, loadSession, type AdminSession } from "../auth/session.ts";
import { clearSessionCookie, extractAuthToken, serializeSessionCookie } from "../helpers.ts";
import { adminEnv } from "../env.ts";
import { relayCall, relayClient } from "../relay-client.ts";
import { hub } from "../realtime/hub.ts";
import { MIN_PASSWORD_LENGTH } from "../secrets.ts";

export {
  ARGON2_WAIT_TIMEOUT_MS,
  MAX_CONCURRENT_ARGON2,
  MAX_QUEUED_ARGON2,
  SemaphoreBusyError,
  createConcurrencyLimiter,
};

/** Verified against when the username is unknown, so response timing does not leak account existence. */
const DUMMY_PASSWORD_HASH =
  "$argon2id$v=19$m=65536,t=2,p=1$+GdaIbrPPba3rJoj5oyO5OGvJjQsJGuf3/VjFJk3E/8$3Clxi34/5T/rxXqi7h4eayNX2gcMM16NZfu93P8fPhE";

const MAX_FAILURES = 5;
/** Per-user password-verification failure ceiling across all IPs (AUD-V33-L01). */
export const MAX_USER_PASSWORD_FAILURES = 10;
/** Per-IP login failure ceiling across all usernames to stop username spraying (AUD-V15-M01). */
export const MAX_IP_FAILURES = 20;
export const FAILURE_WINDOW_MS = 5 * 60_000;
/** Per-IP self-registration attempt ceiling to prevent automated account spam. */
export const MAX_REGISTER_IP_ATTEMPTS = 10;
export const REGISTER_WINDOW_MS = 15 * 60_000;
/** Hard UTF-8 byte ceiling before Argon2id hashing/verification (AUD-V15-M01). */
export const MAX_PASSWORD_BYTES = 1024;
/** Allowed characters for user-chosen console usernames. */
export const USERNAME_PATTERN = /^[a-zA-Z0-9._-]+$/;

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const WHITESPACE_RE = /\s/;

/**
 * Strips Unicode combining marks (NFKD) and folds case so MySQL's accent-insensitive
 * `utf8mb4_unicode_ci` collation cannot be abused to split `admin` / `ádmin` / `àdmin` across
 * separate 5-attempt lockout buckets (AUD-V20-L10).
 */
export function normalizeRateLimitUsername(username: string): string {
  return username.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().trim();
}

/**
 * Bounded bookkeeping (AUD-M18). A spray over 5000 usernames used to grow this map without limit.
 * Eviction order at the cap: expired entries first, then the oldest entry that is not yet
 * rate-limited — so a spray can never drop the lockout protecting a real account. When every slot
 * holds a live lockout, new keys are simply not tracked: memory stays bounded at the cap, and the
 * spray gets no more attempts than any other unknown username.
 */
export const MAX_TRACKED_FAILURES = 10_000;

export interface FailureEntry {
  count: number;
  resetAt: number;
}

const failures = new Map<string, FailureEntry>();
const ipFailures = new Map<string, FailureEntry>();
const registerIpAttempts = new Map<string, FailureEntry>();
const passwordChangeFailures = new Map<string, FailureEntry>();
const passwordChangeUserFailures = new Map<string, FailureEntry>();
const deleteAccountFailures = new Map<string, FailureEntry>();
const deleteAccountUserFailures = new Map<string, FailureEntry>();

/** Exact confirmation phrase required to permanently delete a user account and all associated data. */
export const DELETE_ACCOUNT_PHRASE = "DELETE MY ACCOUNT";

const passwordByteLimit = (value: string): boolean => Buffer.byteLength(value, "utf8") <= MAX_PASSWORD_BYTES;

const loginSchema = z.object({
  username: z.string().trim().min(1).max(255),
  password: z
    .string()
    .min(1)
    .max(MAX_PASSWORD_BYTES)
    .refine(passwordByteLimit, { message: `must be at most ${MAX_PASSWORD_BYTES} bytes` }),
});

export const registerSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, "username must be at least 3 characters")
    .max(64, "username must be at most 64 characters")
    .regex(USERNAME_PATTERN, "username may only contain letters, digits, dots, underscores and hyphens"),
  email: z
    .string()
    .refine((value) => !CONTROL_CHAR_RE.test(value), { message: "email must not contain control characters" })
    .trim()
    .max(255, "email must be at most 255 characters")
    .toLowerCase()
    .refine((value) => !WHITESPACE_RE.test(value), { message: "email must not contain whitespace" })
    .email("must be a valid email address"),
  password: z
    .string()
    .min(MIN_PASSWORD_LENGTH, `password must be at least ${MIN_PASSWORD_LENGTH} characters`)
    .max(MAX_PASSWORD_BYTES, `password must be at most ${MAX_PASSWORD_BYTES} bytes`)
    .refine(passwordByteLimit, { message: `must be at most ${MAX_PASSWORD_BYTES} bytes` }),
});

/** AUD-NEW-L03: the same floor assertOptionalPassword applies to BOOTSTRAP_ADMIN_PASSWORD. */
export const passwordSchema = z.object({
  currentPassword: z
    .string()
    .min(1)
    .max(MAX_PASSWORD_BYTES)
    .refine(passwordByteLimit, { message: `must be at most ${MAX_PASSWORD_BYTES} bytes` }),
  newPassword: z
    .string()
    .min(MIN_PASSWORD_LENGTH)
    .max(MAX_PASSWORD_BYTES)
    .refine(passwordByteLimit, { message: `must be at most ${MAX_PASSWORD_BYTES} bytes` }),
});

export const deleteAccountSchema = z.object({
  currentPassword: z
    .string()
    .min(1, "current password is required")
    .max(MAX_PASSWORD_BYTES)
    .refine(passwordByteLimit, { message: `must be at most ${MAX_PASSWORD_BYTES} bytes` }),
  confirmPhrase: z
    .string()
    .max(64, "confirmPhrase is too long")
    .trim()
    .refine((value) => value === DELETE_ACCOUNT_PHRASE, {
      message: `confirmPhrase must be "${DELETE_ACCOUNT_PHRASE}"`,
    }),
});

/** Exported with an explicit map so the eviction policy is testable without a database. */
export function isRateLimitedIn(
  entries: Map<string, FailureEntry>,
  key: string,
  now: number,
  maxFailures: number = MAX_FAILURES,
): boolean {
  const entry = entries.get(key);
  if (!entry) return false;
  if (entry.resetAt <= now) {
    entries.delete(key);
    return false;
  }
  return entry.count >= maxFailures;
}

/** Frees exactly one slot, or returns false when every entry protects a locked account. */
function evictOne(entries: Map<string, FailureEntry>, now: number, maxFailures: number): boolean {
  for (const [candidate, value] of entries) {
    if (value.resetAt <= now) {
      entries.delete(candidate);
      return true;
    }
  }
  let oldestKey: string | null = null;
  let oldestReset = Infinity;
  for (const [candidate, value] of entries) {
    if (value.count >= maxFailures) continue;
    if (value.resetAt < oldestReset) {
      oldestReset = value.resetAt;
      oldestKey = candidate;
    }
  }
  if (oldestKey === null) return false;
  entries.delete(oldestKey);
  return true;
}

export function recordFailureIn(
  entries: Map<string, FailureEntry>,
  key: string,
  now: number,
  limit: number = MAX_TRACKED_FAILURES,
  maxFailures: number = MAX_FAILURES,
  windowMs: number = FAILURE_WINDOW_MS,
): void {
  const entry = entries.get(key);
  if (entry && entry.resetAt > now) {
    entry.count += 1;
    return;
  }
  if (entries.size >= limit && !evictOne(entries, now, maxFailures)) return;
  entries.set(key, { count: 1, resetAt: now + windowMs });
}

/** Reverses one pre-reserved failure slot when verification succeeds or could not run (AUD-V15-M01). */
export function refundFailureIn(entries: Map<string, FailureEntry>, key: string): void {
  const entry = entries.get(key);
  if (!entry) return;
  if (entry.count <= 1) entries.delete(key);
  else entry.count -= 1;
}

function isDuplicateKeyError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const record = err as { code?: unknown; errno?: unknown };
  return record.code === "ER_DUP_ENTRY" || record.errno === 1062;
}

function duplicateErrorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err && typeof err === "object" && "message" in err && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

function busyAuthResponse(): Response {
  return jsonError(503, "auth_busy", "too many concurrent authentication requests; retry shortly", {
    "retry-after": "1",
  });
}

function rateLimitedResponse(message: string, windowMs: number = FAILURE_WINDOW_MS): Response {
  return jsonError(429, "rate_limited", message, {
    "retry-after": String(Math.ceil(windowMs / 1000)),
  });
}

export async function authConfig(_ctx: Ctx): Promise<Response> {
  return json({ registrationEnabled: adminEnv().allowRegistration });
}

/**
 * Public non-secret bootstrap for the landing page and SPA shell.
 * Inspects any existing session cookie/bearer token without throwing 401 so signed-out visitors
 * always receive HTTP 200 OK with zero user fields.
 */
export async function publicBootstrap(ctx: Ctx): Promise<Response> {
  const resolveSession = async (): Promise<AdminSession | null> => {
    if (ctx.session) return ctx.session;
    const token = extractAuthToken(ctx.req.headers.get("cookie"), ctx.req.headers.get("authorization"));
    if (!token) return null;
    try {
      return await loadSession(token);
    } catch (err) {
      console.warn(
        `[admin] bootstrap session lookup failed ${formatErrorSummary(err, { route: "/api/public/bootstrap" })}`,
      );
      return null;
    }
  };

  const [session, defaultLimits] = await Promise.all([
    resolveSession(),
    relayClient.getStorageLimitsCaps(relayCall),
  ]);
  const config = adminEnv();
  const base = {
    registrationEnabled: config.allowRegistration,
    relayMcpUrl: config.relayMcpUrl,
    relayWsUrl: config.relayWsUrl,
    defaultLimits,
  };

  if (!session) {
    const payload: PublicBootstrapResponse = {
      authenticated: false,
      ...base,
    };
    return json(payload);
  }

  const user: AdminUser & AdminSessionInfo = {
    id: session.userId,
    userId: session.userId,
    username: session.username,
    email: session.email,
    isActive: session.isActive,
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
    createdAt: session.createdAt ?? "",
    updatedAt: session.updatedAt ?? "",
  };
  const payload: PublicBootstrapResponse = {
    authenticated: true,
    user,
    csrfToken: session.csrfToken,
    ...base,
  };
  return json(payload);
}

export async function register(ctx: Ctx): Promise<Response> {
  if (!adminEnv().allowRegistration) {
    throw new ApiError(403, "registration_disabled", "New account registration is disabled on this server");
  }
  // Refuse cross-site browser requests before parsing or spending rate-limit / Argon2id budget.
  const fetchSite = ctx.req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite === "cross-site") {
    throw new ApiError(403, "forbidden", "cross-site registration requests are not allowed");
  }

  const body = await parseBody(ctx, registerSchema);
  if (Buffer.byteLength(body.password, "utf8") > MAX_PASSWORD_BYTES) {
    throw new ApiError(422, "validation_failed", `password must be at most ${MAX_PASSWORD_BYTES} bytes`);
  }

  const now = Date.now();
  const ipKey = ctx.ip;

  // Check and reserve synchronously before any await so parallel registration requests cannot race
  // past the per-IP ceiling while DB checks or Argon2id are in flight.
  if (isRateLimitedIn(registerIpAttempts, ipKey, now, MAX_REGISTER_IP_ATTEMPTS)) {
    return rateLimitedResponse("too many registration attempts, retry in 15 minutes", REGISTER_WINDOW_MS);
  }
  recordFailureIn(
    registerIpAttempts,
    ipKey,
    now,
    MAX_TRACKED_FAILURES,
    MAX_REGISTER_IP_ATTEMPTS,
    REGISTER_WINDOW_MS,
  );

  const id = crypto.randomUUID();
  const nowSql = toMysqlDate(new Date());
  try {
    // Reject duplicates before spending Argon2id budget.
    const existingUsername = await queryOne<{ id: string }>(
      "SELECT id FROM admin_users WHERE username = ? LIMIT 1",
      [body.username],
    );
    if (existingUsername) {
      throw new ApiError(409, "username_exists", "Username is already taken");
    }

    const existingEmail = await queryOne<{ id: string }>(
      "SELECT id FROM admin_users WHERE email = ? LIMIT 1",
      [body.email],
    );
    if (existingEmail) {
      throw new ApiError(409, "email_exists", "Email is already registered");
    }

    const passwordHash = await hashPassword(body.password);

    await execute(
      `INSERT INTO admin_users (id, username, email, password_hash, role, is_active, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'user', 1, ?, ?)`,
      [id, body.username, body.email, passwordHash, nowSql, nowSql],
    );
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (isDuplicateKeyError(err)) {
      const message = duplicateErrorMessage(err);
      if (
        message.toLowerCase().includes("uq_admin_users_email") ||
        /for key\s+['`"]?[^'`"\s]*email/i.test(message)
      ) {
        throw new ApiError(409, "email_exists", "Email is already registered");
      }
      throw new ApiError(409, "username_exists", "Username is already taken");
    }
    refundFailureIn(registerIpAttempts, ipKey);
    if (err instanceof SemaphoreBusyError) return busyAuthResponse();
    throw err;
  }

  const config = adminEnv();
  const session = await createSession(id, config.sessionTtlHours, ctx.ip, ctx.req.headers.get("user-agent"));
  const sessionInfo: AdminSessionInfo = {
    userId: id,
    username: body.username,
    email: body.email,
    isActive: true,
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
  };
  return json(
    {
      user: { id, ...sessionInfo },
      csrfToken: session.csrfToken,
    },
    201,
    { "set-cookie": serializeSessionCookie(session.token, config.sessionTtlHours * 3600, config.cookieSecure) },
  );
}

export async function login(ctx: Ctx): Promise<Response> {
  // Refuse cross-site browser requests (e.g. fetch(..., { mode: "no-cors" })) before parsing or
  // touching the login rate limiter / Argon2id (AUD-V15-M01).
  const fetchSite = ctx.req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite === "cross-site") {
    throw new ApiError(403, "forbidden", "cross-site login requests are not allowed");
  }

  const body = await parseBody(ctx, loginSchema);
  if (Buffer.byteLength(body.password, "utf8") > MAX_PASSWORD_BYTES) {
    throw new ApiError(422, "validation_failed", `password must be at most ${MAX_PASSWORD_BYTES} bytes`);
  }

  const now = Date.now();
  const key = `${ctx.ip}|${normalizeRateLimitUsername(body.username)}`;
  const ipKey = ctx.ip;

  // Check and reserve synchronously before any await so parallel login requests cannot all slip
  // past the rate-limit check while Argon2id is still running (AUD-V15-M01 TOCTOU fix).
  if (
    isRateLimitedIn(failures, key, now, MAX_FAILURES) ||
    isRateLimitedIn(ipFailures, ipKey, now, MAX_IP_FAILURES)
  ) {
    return rateLimitedResponse("too many failed login attempts, retry in 5 minutes");
  }
  recordFailureIn(failures, key, now, MAX_TRACKED_FAILURES, MAX_FAILURES);
  recordFailureIn(ipFailures, ipKey, now, MAX_TRACKED_FAILURES, MAX_IP_FAILURES);

  let matchedUser: {
    id: string;
    username: string;
    email: string | null;
    is_active?: number | boolean;
    password_hash: string;
  } | null = null;
  let valid: boolean;
  const isEmailLogin = body.username.includes("@");
  const lookupValue = isEmailLogin ? body.username.toLowerCase() : body.username;
  try {
    const user = await queryOne<{
      id: string;
      username: string;
      email: string | null;
      is_active: number | boolean;
      password_hash: string;
    }>(
      isEmailLogin
        ? "SELECT id, username, email, is_active, password_hash FROM admin_users WHERE email = ? LIMIT 1"
        : "SELECT id, username, email, is_active, password_hash FROM admin_users WHERE username = ? LIMIT 1",
      [lookupValue],
    );
    // Guard against MySQL utf8mb4_unicode_ci accent-insensitive matches (e.g. `ádmin` matching `admin`; AUD-V20-L10).
    if (user) {
      if (isEmailLogin) {
        matchedUser = user.email !== null && user.email.toLowerCase() === lookupValue ? user : null;
      } else {
        matchedUser = user.username.toLowerCase() === body.username.toLowerCase() ? user : null;
      }
    }
    valid = await verifyPassword(body.password, matchedUser?.password_hash ?? DUMMY_PASSWORD_HASH);
  } catch (err) {
    refundFailureIn(failures, key);
    refundFailureIn(ipFailures, ipKey);
    if (err instanceof SemaphoreBusyError) return busyAuthResponse();
    throw err;
  }

  const isActive = matchedUser ? Number(matchedUser.is_active) === 1 : false;
  if (!matchedUser || !valid || !isActive) {
    throw new ApiError(401, "invalid_credentials", "Invalid username/email or password");
  }

  failures.delete(key);
  refundFailureIn(ipFailures, ipKey);
  const config = adminEnv();
  const session = await createSession(matchedUser.id, config.sessionTtlHours, ctx.ip, ctx.req.headers.get("user-agent"));
  const sessionInfo: AdminSessionInfo = {
    userId: matchedUser.id,
    username: matchedUser.username,
    email: matchedUser.email ?? null,
    isActive: true,
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
  };
  return json(
    {
      user: { id: matchedUser.id, ...sessionInfo },
      csrfToken: session.csrfToken,
    },
    200,
    { "set-cookie": serializeSessionCookie(session.token, config.sessionTtlHours * 3600, config.cookieSecure) },
  );
}

export async function logout(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  await destroySession(session.sessionId);
  // An EventSource opened before the logout is bound to this session; end it with the session
  // instead of leaving it subscribed to approval payloads (AUD-M02).
  hub.closeMatching((owner) => owner.sessionId === session.sessionId);
  return json({ ok: true }, 200, { "set-cookie": clearSessionCookie(adminEnv().cookieSecure) });
}

export async function me(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const sessionInfo: AdminSessionInfo = {
    userId: session.userId,
    username: session.username,
    email: session.email,
    isActive: session.isActive,
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
  };
  return json({
    user: { id: session.userId, ...sessionInfo },
    csrfToken: session.csrfToken,
  });
}

export async function changePassword(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const fetchSite = ctx.req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite === "cross-site") {
    throw new ApiError(403, "forbidden", "cross-site password change requests are not allowed");
  }

  const body = await parseBody(ctx, passwordSchema);
  if (
    Buffer.byteLength(body.currentPassword, "utf8") > MAX_PASSWORD_BYTES ||
    Buffer.byteLength(body.newPassword, "utf8") > MAX_PASSWORD_BYTES
  ) {
    throw new ApiError(422, "validation_failed", `password must be at most ${MAX_PASSWORD_BYTES} bytes`);
  }

  const now = Date.now();
  const key = `${session.userId}|${ctx.ip}`;
  const userKey = session.userId;
  if (
    isRateLimitedIn(passwordChangeFailures, key, now, MAX_FAILURES) ||
    isRateLimitedIn(passwordChangeUserFailures, userKey, now, MAX_USER_PASSWORD_FAILURES)
  ) {
    return rateLimitedResponse("too many failed password change attempts, retry in 5 minutes");
  }
  recordFailureIn(passwordChangeFailures, key, now, MAX_TRACKED_FAILURES, MAX_FAILURES);
  recordFailureIn(passwordChangeUserFailures, userKey, now, MAX_TRACKED_FAILURES, MAX_USER_PASSWORD_FAILURES);

  let user: { password_hash: string } | null;
  let valid: boolean;
  try {
    user = await queryOne<{ password_hash: string }>(
      "SELECT password_hash FROM admin_users WHERE id = ? AND is_active = 1 LIMIT 1",
      [session.userId],
    );
    if (!user) {
      refundFailureIn(passwordChangeFailures, key);
      refundFailureIn(passwordChangeUserFailures, userKey);
      throw new ApiError(401, "unauthenticated", "user no longer exists");
    }
    valid = await verifyPassword(body.currentPassword, user.password_hash);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    refundFailureIn(passwordChangeFailures, key);
    refundFailureIn(passwordChangeUserFailures, userKey);
    if (err instanceof SemaphoreBusyError) return busyAuthResponse();
    throw err;
  }

  if (!valid) {
    throw new ApiError(403, "invalid_password", "current password is incorrect");
  }

  passwordChangeFailures.delete(key);
  passwordChangeUserFailures.delete(userKey);

  let newHash: string;
  try {
    newHash = await hashPassword(body.newPassword);
  } catch (err) {
    if (err instanceof SemaphoreBusyError) return busyAuthResponse();
    throw err;
  }

  await execute("UPDATE admin_users SET password_hash = ?, updated_at = ? WHERE id = ?", [
    newHash,
    toMysqlDate(new Date()),
    session.userId,
  ]);
  await destroyOtherSessions(session.userId, session.sessionId);
  // Every other session of this user is gone from the database; close its streams too (AUD-M02).
  hub.closeMatching((owner) => owner.userId === session.userId && owner.sessionId !== session.sessionId);
  return json({ ok: true });
}

/**
 * Permanently deletes the authenticated user's account and every piece of data belonging to them:
 *  1. Refuses cross-site requests and verifies current password (Argon2id + per-IP and per-user
 *     rate limits) plus the exact confirmation phrase.
 *  2. Atomically freezes the account (`is_active = 0 WHERE is_active = 1`) so no concurrent
 *     deletion, console tab, MCP bearer token, OAuth flow, or reconnecting PC agent can write new
 *     data while relay storage is being purged (AUD-V33-H01).
 *  3. Calls relay `POST /internal/users/:userId/revoke` with `{ purgeStorage: true }` to close live
 *     MCP sessions, disconnect PC agents, expire and wake pending approvals, invalidate cache, and
 *     wipe per-user global skills and global MCP directories. If the relay fails or cannot confirm
 *     full storage purge, restores `is_active = 1` and fails closed with `502 relay_purge_failed`.
 *  4. Atomically removes every database row associated with the user (including `client_credentials`
 *     OAuth tokens and auth codes linked via `oauth_clients.owner_user_id`) and deletes `admin_users`.
 *  5. Closes all active SSE streams for the user and clears the `acw_session` cookie immediately.
 */
export async function deleteAccount(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const fetchSite = ctx.req.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (fetchSite === "cross-site") {
    throw new ApiError(403, "forbidden", "cross-site account deletion requests are not allowed");
  }

  const body = await parseBody(ctx, deleteAccountSchema);
  if (Buffer.byteLength(body.currentPassword, "utf8") > MAX_PASSWORD_BYTES) {
    throw new ApiError(422, "validation_failed", `password must be at most ${MAX_PASSWORD_BYTES} bytes`);
  }

  const now = Date.now();
  const key = `${session.userId}|${ctx.ip}`;
  const userKey = session.userId;
  if (
    isRateLimitedIn(deleteAccountFailures, key, now, MAX_FAILURES) ||
    isRateLimitedIn(deleteAccountUserFailures, userKey, now, MAX_USER_PASSWORD_FAILURES)
  ) {
    return rateLimitedResponse("too many failed account deletion attempts, retry in 5 minutes");
  }
  recordFailureIn(deleteAccountFailures, key, now, MAX_TRACKED_FAILURES, MAX_FAILURES);
  recordFailureIn(deleteAccountUserFailures, userKey, now, MAX_TRACKED_FAILURES, MAX_USER_PASSWORD_FAILURES);

  let user: { password_hash: string } | null;
  let valid: boolean;
  try {
    user = await queryOne<{ password_hash: string }>(
      "SELECT password_hash FROM admin_users WHERE id = ? AND is_active = 1 LIMIT 1",
      [session.userId],
    );
    if (!user) {
      refundFailureIn(deleteAccountFailures, key);
      refundFailureIn(deleteAccountUserFailures, userKey);
      throw new ApiError(401, "unauthenticated", "user no longer exists");
    }
    valid = await verifyPassword(body.currentPassword, user.password_hash);
  } catch (err) {
    if (err instanceof ApiError) throw err;
    refundFailureIn(deleteAccountFailures, key);
    refundFailureIn(deleteAccountUserFailures, userKey);
    if (err instanceof SemaphoreBusyError) return busyAuthResponse();
    throw err;
  }

  if (!valid) {
    throw new ApiError(403, "invalid_password", "current password is incorrect");
  }

  deleteAccountFailures.delete(key);
  deleteAccountUserFailures.delete(userKey);
  passwordChangeFailures.delete(key);
  passwordChangeUserFailures.delete(userKey);

  // Atomic freeze gate (AUD-V33-H01): blocks concurrent deletion requests and stops any active tab,
  // MCP token, or reconnecting agent from writing new disk/DB state during relay storage purge.
  const freeze = await execute(
    "UPDATE admin_users SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1",
    [toMysqlDate(new Date()), session.userId],
  );
  if (freeze.affectedRows !== 1) {
    throw new ApiError(
      409,
      "account_deletion_in_progress",
      "Account deletion is already in progress or this account is no longer active.",
    );
  }

  const restoreActive = async (): Promise<void> => {
    await execute("UPDATE admin_users SET is_active = 1, updated_at = ? WHERE id = ?", [
      toMysqlDate(new Date()),
      session.userId,
    ]).catch((restoreErr: unknown) => {
      console.error(
        `[admin] failed to restore is_active after aborted account deletion ${formatErrorSummary(restoreErr, { route: "/api/auth/account/delete" })}`,
      );
    });
  };

  let revocation: UserRevokeResult;
  try {
    revocation = await relayClient.revokeUser(session.userId, { purgeStorage: true }, relayCall);
  } catch (err) {
    console.error(
      `[admin] account deletion relay revoke failed ${formatErrorSummary(err, { route: "/api/auth/account/delete" })}`,
    );
    await restoreActive();
    throw new ApiError(
      502,
      "relay_purge_failed",
      "Could not reach the relay to disconnect active sessions and purge stored files. Your account was not deleted; please retry.",
    );
  }

  if (!revocation.purgedStorage) {
    await restoreActive();
    throw new ApiError(
      502,
      "relay_purge_failed",
      "Relay could not completely purge global skills and MCP files. Your account was not deleted; please retry.",
    );
  }

  await withTransaction(async (conn) => {
    // Explicitly remove both user-authorized tokens/codes AND client_credentials rows owned by the
    // user's OAuth clients (user_id IS NULL) before removing oauth_clients (AUD-V33-M02).
    await conn.execute(
      `DELETE t FROM oauth_tokens t
        LEFT JOIN oauth_clients c ON c.client_id = t.client_id
       WHERE t.user_id = ? OR c.owner_user_id = ?`,
      [session.userId, session.userId],
    );
    await conn.execute(
      `DELETE a FROM oauth_auth_codes a
        LEFT JOIN oauth_clients c ON c.client_id = a.client_id
       WHERE a.user_id = ? OR c.owner_user_id = ?`,
      [session.userId, session.userId],
    );
    await conn.execute("DELETE FROM approval_requests WHERE owner_user_id = ?", [session.userId]);
    await conn.execute("DELETE FROM command_history WHERE owner_user_id = ?", [session.userId]);
    await conn.execute("DELETE FROM user_settings WHERE user_id = ?", [session.userId]);
    await conn.execute("DELETE FROM oauth_clients WHERE owner_user_id = ?", [session.userId]);
    await conn.execute("DELETE FROM workstations WHERE owner_user_id = ?", [session.userId]);
    await conn.execute("DELETE FROM admin_sessions WHERE user_id = ?", [session.userId]);
    const [deletedUser] = await conn.execute("DELETE FROM admin_users WHERE id = ?", [session.userId]);
    const affected = (deletedUser as { affectedRows?: number } | null)?.affectedRows ?? 0;
    if (affected !== 1) {
      throw new ApiError(404, "not_found", "user account no longer exists");
    }
  });

  hub.closeSubscribersForUser(session.userId);
  return json(
    {
      ok: true,
      deleted: true,
      revocation,
    },
    200,
    { "set-cookie": clearSessionCookie(adminEnv().cookieSecure) },
  );
}
