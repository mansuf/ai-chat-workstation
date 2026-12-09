/** Optionally seeds an initial user account from BOOTSTRAP_ADMIN_USER/PASSWORD when `admin_users` is empty, and claims legacy owner rows. */
import { execute, queryOne, toMysqlDate } from "@ai-chat-workstation/shared";
import { adminEnv } from "../env.ts";
import { hashPassword } from "./password.ts";

const RETRY_ATTEMPTS = 5;
const RETRY_BASE_MS = 250;

export interface BootstrapOptions {
  attempts?: number;
  /** Backoff seed; doubled per attempt. */
  baseDelayMs?: number;
}

/**
 * The database can still be starting when the admin container boots (a compose stack often brings
 * MySQL and the servers up together). Retrying with backoff keeps that from
 * costing the operator a manual restart (AUD-M18). Gives up with a warning instead of throwing, so
 * the console still serves the login page and the next request can hit a live database.
 */
export async function retryWithBackoff<T>(
  label: string,
  run: () => Promise<T>,
  options: BootstrapOptions = {},
): Promise<T | null> {
  const attempts = Math.max(1, options.attempts ?? RETRY_ATTEMPTS);
  let delay = options.baseDelayMs ?? RETRY_BASE_MS;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await run();
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (attempt === attempts) {
        console.warn(`[admin] ${label} failed after ${attempts} attempts: ${message}`);
        return null;
      }
      console.warn(`[admin] ${label} failed (attempt ${attempt}/${attempts}), retrying in ${delay}ms: ${message}`);
      await Bun.sleep(delay);
      delay *= 2;
    }
  }
  return null;
}

const LEGACY_OWNER_TABLES = ["workstations", "oauth_clients", "approval_requests", "command_history"] as const;

async function resolvePrimaryUserId(options: BootstrapOptions): Promise<string | null> {
  const activeUser = await retryWithBackoff(
    "primary active user lookup",
    () =>
      queryOne<{ id: string }>(
        "SELECT id FROM admin_users WHERE is_active = 1 ORDER BY created_at ASC LIMIT 1",
      ),
    options,
  );
  return activeUser?.id ?? null;
}

/**
 * Idempotently assigns any legacy `owner_user_id IS NULL` rows to the earliest active user.
 * Migrations leave `owner_user_id` nullable so fresh installs succeed before the first account
 * exists; claiming them here guarantees no orphaned rows remain once an active user exists.
 */
async function claimLegacyOwnerRows(primaryUserId: string, options: BootstrapOptions): Promise<void> {
  for (const table of LEGACY_OWNER_TABLES) {
    await retryWithBackoff(
      `claim legacy ${table} owner`,
      () => execute(`UPDATE ${table} SET owner_user_id = ? WHERE owner_user_id IS NULL`, [primaryUserId]),
      options,
    );
  }
}

export async function bootstrapAdmin(options: BootstrapOptions = {}): Promise<void> {
  const config = adminEnv();
  const existing = await retryWithBackoff(
    "admin_users count",
    () => queryOne<{ total: number }>("SELECT COUNT(*) AS total FROM admin_users"),
    options,
  );
  if (existing === null) return;

  let primaryUserId: string | null = null;

  if (Number(existing.total ?? 0) === 0) {
    const bootstrapPassword = config.bootstrapPassword?.trim() ?? "";
    if (!config.bootstrapUser || !bootstrapPassword) {
      console.info(
        "[admin] admin_users is empty and BOOTSTRAP_ADMIN_USER/BOOTSTRAP_ADMIN_PASSWORD are unset; users can register directly from the console",
      );
      return;
    }

    const newId = crypto.randomUUID();
    const now = toMysqlDate(new Date());
    const passwordHash = await hashPassword(bootstrapPassword);
    const inserted = await retryWithBackoff(
      "user bootstrap insert",
      async () => {
        await execute(
          "INSERT INTO admin_users (id, username, email, password_hash, role, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, 'user', 1, ?, ?)",
          [newId, config.bootstrapUser, null, passwordHash, now, now],
        );
        return true;
      },
      options,
    );
    if (inserted === null) return;
    primaryUserId = newId;
    console.warn(
      `[admin] bootstrapped user "${config.bootstrapUser}" from the environment: change this password and unset BOOTSTRAP_ADMIN_PASSWORD`,
    );
  } else {
    primaryUserId = await resolvePrimaryUserId(options);
  }

  if (primaryUserId) {
    await claimLegacyOwnerRows(primaryUserId, options);
  }
}
