/** OAuth 2.1 client registry. Secrets are Argon2id-hashed and only ever returned once. */
import {
  RELAY_INTERNAL_PATHS,
  envInt,
  execute,
  parseJsonColumn,
  query,
  queryOne,
  toIso,
  toMysqlDate,
  withTransaction,
  type OAuthClient,
} from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, json, parseBody, type Ctx } from "../http.ts";
import { hashSecretOrBusy } from "../auth/password.ts";
import { randomToken } from "../helpers.ts";
import { relayCall } from "../relay-client.ts";
import type { RelayCaller } from "./workstations.ts";

export const GRANT_TYPES = ["authorization_code", "refresh_token", "client_credentials"] as const;
/** Interactive OAuth 2.1 + PKCE only by default; client_credentials must be explicitly opted into (AUD-V15-H03). */
export const DEFAULT_GRANT_TYPES = ["authorization_code", "refresh_token"] as const;
/** Per-user cap on OAuth clients to prevent cross-tenant MCP session exhaustion (AUD-V20-M03). */
export const DEFAULT_MAX_OAUTH_CLIENTS_PER_USER = 20;
export const MAX_OAUTH_CLIENTS_PER_USER = envInt(
  "MAX_OAUTH_CLIENTS_PER_USER",
  DEFAULT_MAX_OAUTH_CLIENTS_PER_USER,
  { min: 1 },
);

export function maxOAuthClientsPerUser(): number {
  return envInt("MAX_OAUTH_CLIENTS_PER_USER", DEFAULT_MAX_OAUTH_CLIENTS_PER_USER, { min: 1 });
}

interface ClientRow {
  id: string;
  owner_user_id: string;
  client_id: string;
  name: string;
  description: string | null;
  redirect_uris: unknown;
  grant_types: unknown;
  scopes: unknown;
  is_active: number;
  created_at: string;
  updated_at: string;
}

const COLUMNS =
  "id, owner_user_id, client_id, name, description, redirect_uris, grant_types, scopes, is_active, created_at, updated_at";

function mapClient(row: ClientRow): OAuthClient {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id ?? "",
    clientId: row.client_id,
    name: row.name,
    description: row.description,
    redirectUris: parseJsonColumn<string[]>(row.redirect_uris, []),
    grantTypes: parseJsonColumn<string[]>(row.grant_types, []),
    scopes: parseJsonColumn<string[]>(row.scopes, []),
    isActive: Boolean(row.is_active),
    createdAt: toIso(row.created_at) ?? "",
    updatedAt: toIso(row.updated_at) ?? "",
  };
}

async function loadClient(id: string, ownerUserId: string): Promise<OAuthClient | null> {
  const row = await queryOne<ClientRow>(
    `SELECT ${COLUMNS} FROM oauth_clients WHERE id = ? AND owner_user_id = ? LIMIT 1`,
    [id, ownerUserId],
  );
  return row ? mapClient(row) : null;
}

/** http: is only acceptable for a loopback client; URL.hostname keeps the brackets on IPv6. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
/** C0/DEL control characters including CR, LF, TAB, and NUL (AUD-V20-I03). */
const REDIRECT_URI_CONTROL_RE = /[\u0000-\u001f\u007f]/;

/**
 * A redirect URI receives the authorization code in the browser, so only https: is safe — plus
 * http: on loopback for a local development client. z.url() alone accepts javascript:, data: and
 * file:, which would hand the code to an arbitrary page (AUD-M10), and RFC 6749 forbids fragments,
 * embedded userinfo credentials (AUD-V15-L08), and raw control characters (AUD-V20-I03).
 */
export function redirectUriProblem(uri: string): string | null {
  if (REDIRECT_URI_CONTROL_RE.test(uri)) return "must not contain control characters";
  // Check raw string as well as parsed.hash because `new URL("https://example.com/cb#").hash === ""`.
  if (uri.includes("#")) return "must not contain a fragment (#)";
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return "must be an absolute URL";
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return "must not contain userinfo (username or password)";
  }
  if (parsed.hash !== "") return "must not contain a fragment (#)";
  if (parsed.protocol === "https:") return null;
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname)) return null;
  return "must be an https: URL (http: only for localhost, 127.0.0.1 or [::1])";
}

/** One schema for create and patch, so the two can never drift apart (AUD-M10). */
const redirectUrisSchema = z
  .array(
    z
      .string()
      .refine((value) => !REDIRECT_URI_CONTROL_RE.test(value), { message: "must not contain control characters" })
      .trim()
      .min(1)
      .max(512)
      .superRefine((value, ctx) => {
        const problem = redirectUriProblem(value);
        if (problem !== null) ctx.addIssue({ code: "custom", message: problem });
      }),
  )
  .min(1)
  .max(20);

const grantTypesSchema = z.array(z.enum(GRANT_TYPES)).min(1).max(GRANT_TYPES.length);

// Exported for tests/admin-server-routes.test.ts: the console sends description: null for an empty
// optional field, which used to fail the whole create with a 422 (AUD-C08).
export const createSchema = z.object({
  name: z.string().trim().min(1).max(128),
  description: z.string().trim().max(512).nullable().optional(),
  redirectUris: redirectUrisSchema,
  scopes: z.array(z.string().trim().min(1).max(128)).min(1).max(50),
  grantTypes: grantTypesSchema.optional(),
  isActive: z.boolean().optional(),
});

export const patchSchema = z.object({
  name: z.string().trim().min(1).max(128).optional(),
  description: z.string().trim().max(512).nullable().optional(),
  redirectUris: redirectUrisSchema.optional(),
  scopes: z.array(z.string().trim().min(1).max(128)).min(1).max(50).optional(),
  grantTypes: grantTypesSchema.optional(),
  isActive: z.boolean().optional(),
});

export async function listClients(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const rows = await query<ClientRow>(
    `SELECT ${COLUMNS} FROM oauth_clients WHERE owner_user_id = ? ORDER BY created_at DESC`,
    [session.userId],
  );
  return json({ clients: rows.map(mapClient) });
}

export async function createClient(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const body = await parseBody(ctx, createSchema);

  // Enforce per-user OAuth client cap BEFORE spending Argon2id budget (AUD-V20-M03, M04).
  const limit = maxOAuthClientsPerUser();
  const countRow = await queryOne<{ total?: number | string }>(
    "SELECT COUNT(*) AS total FROM oauth_clients WHERE owner_user_id = ?",
    [session.userId],
  );
  if (Number(countRow?.total ?? 0) >= limit) {
    throw new ApiError(
      409,
      "client_limit_reached",
      `maximum of ${limit} OAuth clients per user reached; delete an unused client first`,
    );
  }

  const id = crypto.randomUUID();
  const clientId = `acw-${randomToken(18)}`;
  const clientSecret = randomToken(32);
  // Hash outside the transaction so InnoDB row locks are never held across Argon2id.
  const clientSecretHash = await hashSecretOrBusy(clientSecret);
  const now = toMysqlDate(new Date());
  // The console's Create form has an Active checkbox; it used to be dropped on the floor (AUD-C08).
  const isActive = body.isActive ?? true;
  const grantTypes = body.grantTypes ? [...new Set(body.grantTypes)] : [...DEFAULT_GRANT_TYPES];

  await withTransaction(async (conn) => {
    // Serialize concurrent creates per user on their single `admin_users` row (no gap-lock deadlocks).
    await conn.execute("SELECT id FROM admin_users WHERE id = ? LIMIT 1 FOR UPDATE", [session.userId] as never);
    const [rows] = (await conn.execute(
      "SELECT COUNT(*) AS total FROM oauth_clients WHERE owner_user_id = ?",
      [session.userId] as never,
    )) as [unknown, unknown];
    const currentTotal = Array.isArray(rows)
      ? Number((rows[0] as { total?: number | string } | undefined)?.total ?? 0)
      : 0;
    if (currentTotal >= limit) {
      throw new ApiError(
        409,
        "client_limit_reached",
        `maximum of ${limit} OAuth clients per user reached; delete an unused client first`,
      );
    }

    await conn.execute(
      `INSERT INTO oauth_clients
         (id, owner_user_id, client_id, client_secret_hash, name, description, redirect_uris, grant_types, scopes, is_active, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        session.userId,
        clientId,
        clientSecretHash,
        body.name,
        body.description ?? null,
        JSON.stringify(body.redirectUris),
        JSON.stringify(grantTypes),
        JSON.stringify(body.scopes),
        isActive ? 1 : 0,
        now,
        now,
      ] as never,
    );
  });

  const client = await loadClient(id, session.userId);
  if (!client) throw new ApiError(500, "create_failed", "oauth client was not persisted");
  return json({ client, clientSecret });
}

export async function updateClient(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = ctx.params.id ?? "";
  const body = await parseBody(ctx, patchSchema);
  // The client_id lives only on the row, and the revokes below need it before the write.
  const existing = await loadClient(id, session.userId);
  if (!existing) throw new ApiError(404, "not_found", "oauth client not found");

  const sets: string[] = [];
  const params: unknown[] = [];
  const assign = (column: string, value: unknown): void => {
    sets.push(`${column} = ?`);
    params.push(value);
  };

  if (body.name !== undefined) assign("name", body.name);
  if (body.description !== undefined) assign("description", body.description);
  if (body.redirectUris !== undefined) assign("redirect_uris", JSON.stringify(body.redirectUris));
  if (body.scopes !== undefined) assign("scopes", JSON.stringify(body.scopes));
  if (body.grantTypes !== undefined) assign("grant_types", JSON.stringify([...new Set(body.grantTypes)]));
  if (body.isActive !== undefined) assign("is_active", body.isActive ? 1 : 0);
  const now = new Date();
  assign("updated_at", toMysqlDate(now));

  const revokesSessions = patchRevokesSessions(body);
  // A deactivation commits with its token and auth-code busts; every other edit stays a plain UPDATE,
  // because renaming a client must never kill the tokens it already issued.
  await applyClientPatch({
    id,
    ownerUserId: session.userId,
    clientId: existing.clientId,
    sets,
    params,
    revokesSessions,
    now,
  });

  const client = await loadClient(id, session.userId);
  if (!client) throw new ApiError(404, "not_found", "oauth client not found");
  // A deactivation the relay never hears leaves the token it already issued answering until expiry.
  // The call runs after the commit, so a relay hiccup must not fail a committed deactivation.
  if (revokesSessions) {
    const { ok: sessionsClosed, closed: closedSessions } = await closeClientSessionsDetailed(client.clientId);
    return json({ client, sessionsClosed, closedSessions });
  }
  return json({ client });
}

export interface CloseSessionsResult {
  ok: boolean;
  closed: number | null;
}

/** Accepts either `{ closedSessions: N }` (relay wire format) or `{ closed: N }`, else null. */
function parseClosedSessionCount(data: unknown): number | null {
  if (typeof data !== "object" || data === null || Array.isArray(data)) return null;
  const record = data as Record<string, unknown>;
  const raw = record.closedSessions ?? record.closed;
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 0 ? raw : null;
}

/**
 * Revoke the client's live MCP sessions on the relay after a delete, rotation or deactivation
 * (AUD-NEW-M04, AUD-V15-L01). Best effort by contract: the operator's write is already committed,
 * so this never throws — returning `{ ok: false, closed: null }` when the relay cannot be reached.
 */
export async function closeClientSessionsDetailed(
  clientId: string,
  call: RelayCaller = relayCall,
): Promise<CloseSessionsResult> {
  try {
    const data = await call("POST", RELAY_INTERNAL_PATHS.oauthClientCloseSessions(clientId), {});
    return { ok: true, closed: parseClosedSessionCount(data) };
  } catch (err) {
    console.warn(
      `[admin] session revoke failed for ${clientId}: ${err instanceof Error ? err.message : String(err)}`,
    );
    return { ok: false, closed: null };
  }
}

/** Boolean wrapper kept for callers that only need delivery status. */
export async function closeClientSessions(clientId: string, call: RelayCaller = relayCall): Promise<boolean> {
  return (await closeClientSessionsDetailed(clientId, call)).ok;
}

/** Only a deactivation revokes sessions; renaming a client or editing its scopes/URIs must not. */
export function patchRevokesSessions(body: { isActive?: boolean }): boolean {
  return body.isActive === false;
}

/**
 * Immediate revocation on secret rotation and deactivation (REVISION_PLAN 4.3, item 2).
 *
 * Rewriting client_secret_hash alone left every token already issued alive until expiry and every
 * live MCP session running, so a rotated or deactivated secret kept answering. The hash rotation and
 * both revokes share one transaction: a partially applied rotation is a client whose secret is new
 * while the old tokens still work. The seams below are injectable so this is testable without MySQL.
 */
export type SqlExecutor = (sql: string, params: unknown[]) => Promise<number>;
export type RevocationTransactionRunner = (work: (run: SqlExecutor) => Promise<void>) => Promise<void>;
export type CloseSessionsFn = (clientId: string) => Promise<boolean | CloseSessionsResult>;

export const ROTATE_CLIENT_SECRET_SQL = "UPDATE oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE id = ?";
export const ROTATE_OWNED_CLIENT_SECRET_SQL =
  "UPDATE oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE id = ? AND owner_user_id = ?";
export const REVOKE_ACTIVE_TOKENS_SQL = "UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL";
export const REVOKE_UNUSED_AUTH_CODES_SQL = "UPDATE oauth_auth_codes SET used_at = ? WHERE client_id = ? AND used_at IS NULL";

export const mysqlRevocationRunner: RevocationTransactionRunner = (work) =>
  withTransaction(async (conn) => {
    await work(async (sql, params) => {
      const [header] = (await conn.execute(sql, params as never)) as [{ affectedRows?: number }, unknown];
      return Number(header.affectedRows ?? 0);
    });
  });

/** The two busts a deactivation needs, with no hash to rotate. */
export async function revokeClientCredentials(
  run: SqlExecutor,
  clientId: string,
  at: string,
): Promise<{ revokedTokens: number; usedAuthCodes: number }> {
  const revokedTokens = await run(REVOKE_ACTIVE_TOKENS_SQL, [at, clientId]);
  const usedAuthCodes = await run(REVOKE_UNUSED_AUTH_CODES_SQL, [at, clientId]);
  return { revokedTokens, usedAuthCodes };
}

/**
 * The rotate and both revokes commit together, and only then does the relay drop the client's
 * sessions: a relay hiccup must not roll back (or 500) a rotation that is already committed.
 */
export async function rotateClientSecretAndRevoke(
  input: { id: string; ownerUserId?: string; clientId: string; clientSecretHash: string; now: Date },
  deps: { runTransaction?: RevocationTransactionRunner; closeSessions?: CloseSessionsFn } = {},
): Promise<{ revokedTokens: number; usedAuthCodes: number; sessionsClosed: boolean; closedSessions: number | null }> {
  const runTransaction = deps.runTransaction ?? mysqlRevocationRunner;
  let revokedTokens = 0;
  let usedAuthCodes = 0;
  const at = toMysqlDate(input.now);
  await runTransaction(async (run) => {
    // Order is load-bearing: the hash goes first, so a client that is still holding the old secret is
    // already failing auth when its tokens die.
    if (input.ownerUserId !== undefined) {
      await run(ROTATE_OWNED_CLIENT_SECRET_SQL, [input.clientSecretHash, at, input.id, input.ownerUserId]);
    } else {
      await run(ROTATE_CLIENT_SECRET_SQL, [input.clientSecretHash, at, input.id]);
    }
    ({ revokedTokens, usedAuthCodes } = await revokeClientCredentials(run, input.clientId, at));
  });
  const closeResult = await (deps.closeSessions ?? closeClientSessionsDetailed)(input.clientId);
  const sessionsClosed = typeof closeResult === "boolean" ? closeResult : closeResult.ok;
  const closedSessions = typeof closeResult === "boolean" ? null : closeResult.closed;
  return { revokedTokens, usedAuthCodes, sessionsClosed, closedSessions };
}

/** A patch that only edits fields writes one UPDATE and revokes nothing; a deactivation busts both. */
export async function applyClientPatch(
  input: {
    id: string;
    ownerUserId?: string;
    clientId: string;
    sets: string[];
    params: unknown[];
    revokesSessions: boolean;
    now: Date;
  },
  runTransaction: RevocationTransactionRunner = mysqlRevocationRunner,
): Promise<{ revokedTokens: number; usedAuthCodes: number }> {
  const at = toMysqlDate(input.now);
  const where = input.ownerUserId !== undefined ? "WHERE id = ? AND owner_user_id = ?" : "WHERE id = ?";
  const updateParams =
    input.ownerUserId !== undefined ? [...input.params, input.id, input.ownerUserId] : [...input.params, input.id];
  const updateSql = `UPDATE oauth_clients SET ${input.sets.join(", ")} ${where}`;

  if (!input.revokesSessions) {
    await execute(updateSql, updateParams);
    return { revokedTokens: 0, usedAuthCodes: 0 };
  }
  let revokedTokens = 0;
  let usedAuthCodes = 0;
  await runTransaction(async (run) => {
    await run(updateSql, updateParams);
    ({ revokedTokens, usedAuthCodes } = await revokeClientCredentials(run, input.clientId, at));
  });
  return { revokedTokens, usedAuthCodes };
}

export async function rotateClientSecret(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = ctx.params.id ?? "";
  const client = await loadClient(id, session.userId);
  if (!client) throw new ApiError(404, "not_found", "oauth client not found");
  const clientSecret = randomToken(32);
  const clientSecretHash = await hashSecretOrBusy(clientSecret);
  const { revokedTokens, usedAuthCodes, sessionsClosed, closedSessions } = await rotateClientSecretAndRevoke({
    id,
    ownerUserId: session.userId,
    clientId: client.clientId,
    clientSecretHash,
    now: new Date(),
  });
  return json({ clientSecret, revokedTokens, usedAuthCodes, sessionsClosed, closedSessions });
}

export async function deleteClient(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = ctx.params.id ?? "";
  // The OAuth client_id lives only on the row being deleted, and the revoke below needs it.
  const client = await loadClient(id, session.userId);
  if (!client) throw new ApiError(404, "not_found", "oauth client not found");
  // oauth_tokens / oauth_auth_codes cascade on client_id.
  await execute("DELETE FROM oauth_clients WHERE id = ? AND owner_user_id = ?", [id, session.userId]);
  // The row is gone, but the relay's live sessions still hold the token they were opened with.
  const { ok: sessionsClosed, closed: closedSessions } = await closeClientSessionsDetailed(client.clientId);
  return json({ ok: true, sessionsClosed, closedSessions });
}
