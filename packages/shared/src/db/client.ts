/** MySQL access layer (Bun + mysql2/promise pool). */
import { readFileSync } from "node:fs";
import mysql, {
  type PoolConnection,
  type PoolOptions,
  type ResultSetHeader,
  type RowDataPacket,
  type SslOptions,
} from "mysql2/promise";

export type { PoolConnection, ResultSetHeader, RowDataPacket };

let pool: mysql.Pool | null = null;

export function databaseUrl(): string {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("DATABASE_URL is not set");
  return url;
}

/** Documented default (README and both deploy env examples). */
export const DEFAULT_DB_POOL_SIZE = 10;
/** Hard upper bound on DB_POOL_SIZE so an accidental or hostile value cannot exhaust MySQL connections (AUD-V20-L16). */
export const MAX_DB_POOL_SIZE = 100;
/** Bound pending waiters so a wedged DB fails fast instead of queueing requests without limit (AUD-V15-M15). */
export const DEFAULT_DB_QUEUE_LIMIT = 100;
/** Initial TCP/handshake timeout in milliseconds. */
export const DEFAULT_DB_CONNECT_TIMEOUT_MS = 10_000;

/**
 * `DB_POOL_SIZE=""` reached mysql2 as `connectionLimit: 0`, i.e. a pool that never grows and
 * stalls the first query. Anything that is not a finite number in `1..MAX_DB_POOL_SIZE` falls back
 * to the default (AUD-V20-L16).
 */
export function parsePoolSize(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === "") return DEFAULT_DB_POOL_SIZE;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 1) return DEFAULT_DB_POOL_SIZE;
  const floored = Math.floor(parsed);
  if (floored > MAX_DB_POOL_SIZE) return DEFAULT_DB_POOL_SIZE;
  return floored;
}

function loadDbSslCa(rawCa: string): string {
  // Inline PEM (either multiline or single-line with escaped `\n`) vs filesystem path to a CA bundle.
  if (rawCa.includes("-----BEGIN ")) {
    return rawCa.includes("\n") ? rawCa : rawCa.replace(/\\n/g, "\n");
  }
  let pem: string;
  try {
    pem = readFileSync(rawCa, "utf8");
  } catch (err) {
    throw new Error(`Failed to read DB_SSL_CA file "${rawCa}": ${err instanceof Error ? err.message : String(err)}`);
  }
  if (pem.trim() === "") {
    throw new Error(`DB_SSL_CA file "${rawCa}" is empty`);
  }
  return pem;
}

/**
 * Optional MySQL TLS configuration (AUD-V15-M15).
 *
 * Returns `undefined` (plain TCP, unchanged default for local/LAN MySQL) unless `DB_SSL=true|1` or
 * `DB_SSL_CA` is set. Explicit `DB_SSL=false|0` disables TLS even if `DB_SSL_CA` is present. When
 * TLS is enabled, `rejectUnauthorized` defaults to `true` (fail closed) unless explicitly set to
 * `false` or `0`.
 */
export function parseDbSslOptions(env: Record<string, string | undefined> = process.env): SslOptions | undefined {
  const rawSsl = env.DB_SSL?.trim().toLowerCase();
  if (rawSsl === "0" || rawSsl === "false") return undefined;
  const sslEnabled = rawSsl === "1" || rawSsl === "true";
  const rawCa = env.DB_SSL_CA?.trim() ?? "";
  if (!sslEnabled && rawCa === "") return undefined;

  const rawReject = env.DB_SSL_REJECT_UNAUTHORIZED?.trim().toLowerCase();
  const rejectUnauthorized = rawReject !== "0" && rawReject !== "false";
  const ca = rawCa !== "" ? loadDbSslCa(rawCa) : undefined;
  return {
    rejectUnauthorized,
    ...(ca !== undefined ? { ca } : {}),
  };
}

/**
 * Pool options, pure so the env mapping is testable without a database.
 *
 * `timezone: "Z"` only makes mysql2 render Date/string values as UTC; it never changes the server
 * session, so DEFAULT CURRENT_TIMESTAMP still writes the server's local time and every such column
 * reads back shifted. pinSessionToUtc() fixes the session side per physical connection.
 */
export function poolOptions(
  url: string,
  env: Record<string, string | undefined> = process.env,
): PoolOptions {
  const ssl = parseDbSslOptions(env);
  return {
    uri: url,
    waitForConnections: true,
    connectionLimit: parsePoolSize(env.DB_POOL_SIZE),
    queueLimit: DEFAULT_DB_QUEUE_LIMIT,
    connectTimeout: DEFAULT_DB_CONNECT_TIMEOUT_MS,
    enableKeepAlive: true,
    multipleStatements: false,
    timezone: "Z",
    dateStrings: true,
    supportBigNumbers: true,
    ...(ssl ? { ssl } : {}),
  };
}

/**
 * Pins every physical connection's session to UTC. This runs from the pool's `connection` event,
 * which mysql2 emits after the handshake and before the connection is handed to a waiter, so no
 * query can run on an unpinned session.
 */
function pinSessionToUtc(target: mysql.Pool): void {
  target.on("connection", (raw) => {
    // mysql2 forwards this event from the core pool, so the payload is the callback-style
    // connection even though the typings name the promise wrapper.
    const conn = raw as unknown as {
      query(sql: string, cb: (err: Error | null) => void): void;
      destroy(): void;
    };
    // Never throw inside the listener: mysql2 does not catch it. A connection we could not pin is
    // destroyed rather than handed out, so a shifted timestamp cannot reach a row.
    conn.query("SET time_zone = '+00:00'", (err) => {
      if (err) conn.destroy();
    });
  });
}

export function getPool(): mysql.Pool {
  if (pool) return pool;
  const created = mysql.createPool(poolOptions(databaseUrl()));
  pinSessionToUtc(created);
  pool = created;
  return pool;
}

export async function query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await getPool().execute(sql, params as never);
  return rows as T[];
}

export async function queryOne<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T | null> {
  const rows = await query<T>(sql, params);
  return rows[0] ?? null;
}

export async function execute(sql: string, params: unknown[] = []): Promise<mysql.ResultSetHeader> {
  const [result] = await getPool().execute(sql, params as never);
  return result as mysql.ResultSetHeader;
}

export async function withTransaction<T>(fn: (conn: mysql.PoolConnection) => Promise<T>): Promise<T> {
  const conn = await getPool().getConnection();
  let destroyConn = false;
  try {
    await conn.beginTransaction();
    const out = await fn(conn);
    await conn.commit();
    return out;
  } catch (err) {
    // A failed rollback must not replace the error that caused it, AND a connection whose rollback
    // failed must be destroyed rather than returned to the pool in an indeterminate transaction
    // state (AUD-V20-L07).
    try {
      await conn.rollback();
    } catch (rollbackErr) {
      destroyConn = true;
      console.error("[db] rollback failed:", rollbackErr instanceof Error ? rollbackErr.message : rollbackErr);
    }
    throw err;
  } finally {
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

export async function closePool(): Promise<void> {
  if (!pool) return;
  const p = pool;
  pool = null;
  await p.end();
}

/** Parses a JSON column defensively: MySQL may hand back a parsed object or a string; JSON `null` falls back (AUD-V20-L16). */
export function parseJsonColumn<T>(value: unknown, fallback: T): T {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "string") {
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed === null ? fallback : (parsed as T);
    } catch {
      return fallback;
    }
  }
  return value as T;
}

/** MySQL DATETIME -> ISO 8601 (the pool uses dateStrings, so values arrive as "YYYY-MM-DD HH:mm:ss"). */
export function toIso(value: unknown): string | null {
  if (!value) return null;
  if (value instanceof Date) return value.toISOString();
  const text = String(value);
  if (text.includes("T")) return text;
  const parsed = new Date(text.replace(" ", "T") + "Z");
  return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
}

/** Date -> MySQL DATETIME literal. */
export function toMysqlDate(date: Date): string {
  return date.toISOString().slice(0, 19).replace("T", " ");
}
