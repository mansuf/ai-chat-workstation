#!/usr/bin/env bun
/** Idempotent migration runner: applies `migrations` in order, recording each id. */
import { createHash } from "node:crypto";
import { closePool, getPool } from "./client.ts";
import { migrations } from "./migrations.ts";

/** How long a second runner waits for the schema lock before giving up. */
export const MIGRATION_LOCK_TIMEOUT_SECONDS = 60;
/** MySQL 8 rejects user-level GET_LOCK names longer than 64 characters (ER_USER_LOCK_WRONG_NAME). */
export const MAX_MYSQL_LOCK_NAME_LENGTH = 64;

const LOCK_PREFIX = "acw_migrate:";
const LOCK_HASH_CHARS = 16;

/**
 * Deterministic MySQL GET_LOCK name bounded to 64 characters (AUD-V15-M15).
 * Short schema names keep the readable `acw_migrate:<schema>` form; longer or multi-byte names
 * include a 16-hex SHA-256 suffix so two schemas sharing a long prefix never contend on one lock.
 */
export function migrationLockName(schema: string | null | undefined): string {
  const target = schema && schema.length > 0 ? schema : "default";
  const raw = `${LOCK_PREFIX}${target}`;
  if (Buffer.byteLength(raw, "utf8") <= MAX_MYSQL_LOCK_NAME_LENGTH) return raw;
  const hash = createHash("sha256").update(target).digest("hex").slice(0, LOCK_HASH_CHARS);
  const budget = MAX_MYSQL_LOCK_NAME_LENGTH - LOCK_PREFIX.length - 1 - hash.length;
  const safePrefix = target.replace(/[^a-zA-Z0-9_$-]/g, "_").slice(0, budget);
  return `${LOCK_PREFIX}${safePrefix}:${hash}`;
}

/** mysql2 returns rows or an OK packet; only the row shape is interesting here. */
function rowsOf<T>(result: unknown): T[] {
  return Array.isArray(result) ? (result as T[]) : [];
}

export async function runMigrations(log: (msg: string) => void = console.log): Promise<string[]> {
  // GET_LOCK is connection scoped, so the lock lives on one dedicated connection for the whole run:
  // through the pool it could be handed to another query, and a released connection keeps holding it.
  const conn = await getPool().getConnection();
  let lockName: string | null = null;
  let lockAcquired = false;
  try {
    const [dbResult] = await conn.query("SELECT DATABASE() AS name");
    const schema = rowsOf<{ name: string | null }>(dbResult)[0]?.name ?? "default";
    lockName = migrationLockName(schema);
    const [lockResult] = await conn.query("SELECT GET_LOCK(?, ?) AS acquired", [
      lockName,
      MIGRATION_LOCK_TIMEOUT_SECONDS,
    ]);
    if (Number(rowsOf<{ acquired: number | null }>(lockResult)[0]?.acquired) !== 1) {
      throw new Error(`another migration run holds ${lockName} after ${MIGRATION_LOCK_TIMEOUT_SECONDS}s`);
    }
    lockAcquired = true;

    // DDL goes through query() (text protocol). execute() prepares, which some DDL forms reject and
    // which buys nothing for a statement that runs once.
    await conn.query(
      `CREATE TABLE IF NOT EXISTS schema_migrations (
      id VARCHAR(128) NOT NULL PRIMARY KEY,
      applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
    );

    const [appliedResult] = await conn.query("SELECT id FROM schema_migrations");
    const applied = new Set(rowsOf<{ id: string }>(appliedResult).map((row) => row.id));
    const done: string[] = [];

    for (const migration of migrations) {
      if (applied.has(migration.id)) continue;
      for (const statement of migration.statements) {
        await conn.query(statement);
      }
      await conn.query("INSERT INTO schema_migrations (id) VALUES (?)", [migration.id]);
      log(`[migrate] applied ${migration.id}`);
      done.push(migration.id);
    }

    if (done.length === 0) log("[migrate] up to date");
    return done;
  } finally {
    // Release the session-scoped MySQL user lock before returning the connection to the pool.
    // If RELEASE_LOCK fails or returns !== 1 while we hold the lock, destroy the connection so
    // MySQL tears down the session lock instead of handing a lock-holding connection back (AUD-V20-L07).
    let destroyConn = false;
    if (lockName !== null && lockAcquired) {
      try {
        const [releaseResult] = await conn.query("SELECT RELEASE_LOCK(?) AS released", [lockName]);
        if (Number(rowsOf<{ released: number | null }>(releaseResult)[0]?.released) !== 1) {
          destroyConn = true;
        }
      } catch {
        destroyConn = true;
      }
    }
    if (destroyConn) {
      try {
        conn.destroy();
      } catch {
        // Connection already torn down.
      }
    } else {
      conn.release();
    }
  }
}

if (import.meta.main) {
  try {
    await runMigrations();
    await closePool();
    process.exit(0);
  } catch (err) {
    console.error("[migrate] failed:", err instanceof Error ? err.message : err);
    await closePool().catch(() => {});
    process.exit(1);
  }
}
