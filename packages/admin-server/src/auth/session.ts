/** Opaque cookie sessions: 32 random bytes to the browser, SHA-256 hex in `admin_sessions`. */
import { execute, queryOne, toIso, toMysqlDate, type AdminSessionInfo } from "@ai-chat-workstation/shared";
import { randomToken, sha256Hex } from "../helpers.ts";
import { formatErrorSummary } from "../http.ts";

export interface AdminSession extends AdminSessionInfo {
  sessionId: string;
  createdAt?: string;
  updatedAt?: string;
}

interface SessionRow {
  session_id: string;
  user_id: string;
  username: string;
  email: string | null;
  is_active: number | boolean;
  csrf_token: string;
  expires_at: string;
  created_at?: string;
  updated_at?: string;
}

let lastSweep = 0;

/** Expired rows are dropped lazily, at most once a minute, so the table stays bounded. */
async function sweepExpiredSessions(): Promise<void> {
  const now = Date.now();
  if (now - lastSweep < 60_000) return;
  lastSweep = now;
  try {
    await execute("DELETE FROM admin_sessions WHERE expires_at <= ?", [toMysqlDate(new Date(now))]);
  } catch (err) {
    console.warn(`[admin] session sweep failed ${formatErrorSummary(err, { route: "session.sweep" })}`);
  }
}

export async function createSession(
  userId: string,
  ttlHours: number,
  ip: string,
  userAgent: string | null,
): Promise<{ token: string; csrfToken: string; expiresAt: string }> {
  const token = randomToken(32);
  const csrfToken = randomToken(32);
  const expiresAt = new Date(Date.now() + ttlHours * 3_600_000);
  await execute(
    `INSERT INTO admin_sessions (id, user_id, token_hash, csrf_token, expires_at, ip_address, user_agent)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      crypto.randomUUID(),
      userId,
      sha256Hex(token),
      csrfToken,
      toMysqlDate(expiresAt),
      ip.slice(0, 64) || null,
      userAgent?.slice(0, 512) ?? null,
    ],
  );
  return { token, csrfToken, expiresAt: expiresAt.toISOString() };
}

export async function loadSession(token: string): Promise<AdminSession | null> {
  await sweepExpiredSessions();
  const tokenHash = sha256Hex(token);
  const row = await queryOne<SessionRow>(
    `SELECT s.id AS session_id, s.user_id, s.csrf_token, s.expires_at, u.username, u.email, u.is_active, u.created_at, u.updated_at
       FROM admin_sessions s
       JOIN admin_users u ON u.id = s.user_id AND u.is_active = 1
      WHERE s.token_hash = ? AND s.expires_at > ?
      LIMIT 1`,
    [tokenHash, toMysqlDate(new Date())],
  );
  if (!row) return null;
  const isActive = Number(row.is_active) === 1;
  if (!isActive) return null;
  const expiresAt = toIso(row.expires_at);
  if (!expiresAt || new Date(expiresAt).getTime() <= Date.now()) {
    await execute("DELETE FROM admin_sessions WHERE token_hash = ?", [tokenHash]).catch(() => undefined);
    return null;
  }
  return {
    sessionId: row.session_id,
    userId: row.user_id,
    username: row.username,
    email: row.email ?? null,
    isActive: true,
    csrfToken: row.csrf_token,
    expiresAt,
    createdAt: toIso(row.created_at) ?? "",
    updatedAt: toIso(row.updated_at) ?? "",
  };
}

/** True while the session exists, is unexpired, and its user is active: per-event SSE re-check (AUD-M02). */
export async function sessionIsLive(sessionId: string): Promise<boolean> {
  const row = await queryOne<{ id: string }>(
    `SELECT s.id
       FROM admin_sessions s
       JOIN admin_users u ON u.id = s.user_id AND u.is_active = 1
      WHERE s.id = ? AND s.expires_at > ?
      LIMIT 1`,
    [sessionId, toMysqlDate(new Date())],
  );
  return row !== null;
}

export async function destroySession(sessionId: string): Promise<void> {
  await execute("DELETE FROM admin_sessions WHERE id = ?", [sessionId]);
}

/** Deletes every console session for one user. */
export async function revokeSessionsForUser(userId: string): Promise<void> {
  await execute("DELETE FROM admin_sessions WHERE user_id = ?", [userId]);
}

/** A password change invalidates every other session of that user. */
export async function destroyOtherSessions(userId: string, keepSessionId: string): Promise<void> {
  await execute("DELETE FROM admin_sessions WHERE user_id = ? AND id <> ?", [userId, keepSessionId]);
}
