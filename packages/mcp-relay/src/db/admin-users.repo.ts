import { queryOne } from "@ai-chat-workstation/shared";

export interface AdminUserRow {
  id: string;
  username: string;
  email: string | null;
  passwordHash: string;
  isActive: boolean;
}

function mapAdminUserRow(row: Record<string, unknown>): AdminUserRow {
  return {
    id: String(row.id),
    username: String(row.username),
    email: row.email === null || row.email === undefined ? null : String(row.email),
    passwordHash: String(row.password_hash),
    isActive: Number(row.is_active) === 1,
  };
}

export async function getAdminUserByUsernameOrEmail(identifier: string): Promise<AdminUserRow | null> {
  const trimmed = identifier.trim();
  if (trimmed === "") return null;
  const byEmail = trimmed.includes("@");
  const row = await queryOne(
    byEmail
      ? "SELECT id, username, email, password_hash, is_active FROM admin_users WHERE email = ? LIMIT 1"
      : "SELECT id, username, email, password_hash, is_active FROM admin_users WHERE username = ? LIMIT 1",
    [byEmail ? trimmed.toLowerCase() : trimmed],
  );
  return row ? mapAdminUserRow(row) : null;
}

export async function getAdminUserByUsername(username: string): Promise<AdminUserRow | null> {
  return getAdminUserByUsernameOrEmail(username);
}

/**
 * Finds the primary user id for one-time legacy global skills namespace migration on startup.
 * Prefers active accounts before inactive ones, ordered oldest-first (AUD-V20-I06).
 */
export async function findPrimaryUserId(): Promise<string | null> {
  const row = await queryOne<{ id: string }>(
    "SELECT id FROM admin_users ORDER BY is_active DESC, created_at ASC LIMIT 1",
  );
  return row ? String(row.id) : null;
}
