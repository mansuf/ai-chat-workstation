import {
  envInt,
  execute,
  parseJsonColumn,
  queryOne,
  toIso,
  toMysqlDate,
  withTransaction,
  type PoolConnection,
  type ResultSetHeader,
  type RowDataPacket,
} from "@ai-chat-workstation/shared";

export interface OAuthClientRow {
  id: string;
  ownerUserId: string | null;
  clientId: string;
  name: string;
  description: string | null;
  redirectUris: string[];
  grantTypes: string[];
  scopes: string[];
  isActive: boolean;
  /** False once the owning user is deactivated or missing; populated by getClient(). */
  ownerActive?: boolean;
  clientSecretHash: string;
}

export interface AuthCodeRow {
  id: string;
  codeHash: string;
  clientId: string;
  userId: string | null;
  redirectUri: string;
  scope: string;
  resource: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  expiresAt: string | null;
  usedAt: string | null;
}

export type TokenType = "access" | "refresh";

export interface TokenRow {
  id: string;
  tokenHash: string;
  tokenType: TokenType;
  clientId: string;
  userId: string | null;
  /** Owning user of the OAuth client (`oauth_clients.owner_user_id`). */
  clientOwnerUserId: string | null;
  scope: string;
  resource: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  parentTokenId: string | null;
  /** Shared root family id for a refresh rotation chain (`NULL` on client_credentials or legacy rows, AUD-V20-M07). */
  familyId?: string | null;
  /** False once the issuing client is deactivated, so live access tokens stop working. */
  clientActive: boolean;
  /** False once the owning user (`COALESCE(t.user_id, c.owner_user_id)`) is deactivated or missing. */
  userActive: boolean;
}

function mapClient(row: Record<string, unknown>): OAuthClientRow {
  return {
    id: String(row.id),
    ownerUserId: row.owner_user_id === null || row.owner_user_id === undefined ? null : String(row.owner_user_id),
    clientId: String(row.client_id),
    name: String(row.name),
    description: row.description === null || row.description === undefined ? null : String(row.description),
    redirectUris: parseJsonColumn<string[]>(row.redirect_uris, []),
    grantTypes: parseJsonColumn<string[]>(row.grant_types, []),
    scopes: parseJsonColumn<string[]>(row.scopes, []),
    isActive: Number(row.is_active) === 1,
    ownerActive: Number(row.owner_active ?? 0) === 1,
    clientSecretHash: String(row.client_secret_hash ?? ""),
  };
}

export async function getClient(clientId: string): Promise<OAuthClientRow | null> {
  const row = await queryOne(
    `SELECT c.id, c.owner_user_id, c.client_id, c.name, c.description, c.redirect_uris,
            c.grant_types, c.scopes, c.is_active, c.client_secret_hash, u.is_active AS owner_active
     FROM oauth_clients c
     LEFT JOIN admin_users u ON u.id = c.owner_user_id
     WHERE c.client_id = ?`,
    [clientId],
  );
  return row ? mapClient(row) : null;
}

export async function insertAuthCode(input: {
  id: string;
  codeHash: string;
  clientId: string;
  userId: string | null;
  redirectUri: string;
  scope: string;
  resource: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  expiresAt: Date;
}): Promise<void> {
  await execute(
    `INSERT INTO oauth_auth_codes
      (id, code_hash, client_id, user_id, redirect_uri, scope, resource, code_challenge, code_challenge_method, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.id,
      input.codeHash,
      input.clientId,
      input.userId,
      input.redirectUri,
      input.scope,
      input.resource,
      input.codeChallenge,
      input.codeChallengeMethod,
      toMysqlDate(input.expiresAt),
      toMysqlDate(new Date()),
    ],
  );
}

export async function getAuthCodeByHash(codeHash: string): Promise<AuthCodeRow | null> {
  const row = await queryOne(
    `SELECT id, code_hash, client_id, user_id, redirect_uri, scope, resource, code_challenge,
            code_challenge_method, expires_at, used_at
     FROM oauth_auth_codes WHERE code_hash = ?`,
    [codeHash],
  );
  if (!row) return null;
  return {
    id: String(row.id),
    codeHash: String(row.code_hash),
    clientId: String(row.client_id),
    userId: row.user_id === null || row.user_id === undefined ? null : String(row.user_id),
    redirectUri: String(row.redirect_uri),
    scope: String(row.scope),
    resource: row.resource === null || row.resource === undefined ? null : String(row.resource),
    codeChallenge: String(row.code_challenge),
    codeChallengeMethod: String(row.code_challenge_method),
    expiresAt: toIso(row.expires_at),
    usedAt: toIso(row.used_at),
  };
}

/** Single-use: exactly one caller can flip used_at from NULL. */
export async function consumeAuthCode(codeHash: string, now: Date = new Date()): Promise<boolean> {
  const result = await execute(
    "UPDATE oauth_auth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?",
    [toMysqlDate(now), codeHash, toMysqlDate(now)],
  );
  return result.affectedRows === 1;
}

export interface InsertTokenInput {
  id: string;
  tokenHash: string;
  tokenType: TokenType;
  clientId: string;
  userId: string | null;
  scope: string;
  resource: string | null;
  expiresAt: Date;
  parentTokenId: string | null;
  familyId?: string | null;
}

export const MAX_ACTIVE_TOKENS_PER_CLIENT = envInt("OAUTH_MAX_ACTIVE_TOKENS_PER_CLIENT", 100, {
  min: 1,
  max: 10_000,
});

/** Counts active (unrevoked, unexpired) tokens held by one OAuth client so token minting stays bounded (AUD-V20-M07). */
export async function countActiveTokensForClient(clientId: string, now: Date = new Date()): Promise<number> {
  const row = await queryOne<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt
       FROM oauth_tokens
      WHERE client_id = ? AND revoked_at IS NULL AND expires_at > ?`,
    [clientId, toMysqlDate(now)],
  );
  return Number(row?.cnt ?? 0);
}

export async function insertToken(input: InsertTokenInput): Promise<void> {
  await execute(
    `INSERT INTO oauth_tokens
      (id, token_hash, token_type, client_id, user_id, scope, resource, expires_at, parent_token_id, family_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.id,
      input.tokenHash,
      input.tokenType,
      input.clientId,
      input.userId,
      input.scope,
      input.resource,
      toMysqlDate(input.expiresAt),
      input.parentTokenId,
      input.familyId ?? null,
      toMysqlDate(new Date()),
    ],
  );
}

async function insertTokenOn(conn: PoolConnection, input: InsertTokenInput, now: Date): Promise<void> {
  await conn.execute(
    `INSERT INTO oauth_tokens
      (id, token_hash, token_type, client_id, user_id, scope, resource, expires_at, parent_token_id, family_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      input.id,
      input.tokenHash,
      input.tokenType,
      input.clientId,
      input.userId,
      input.scope,
      input.resource,
      toMysqlDate(input.expiresAt),
      input.parentTokenId,
      input.familyId ?? null,
      toMysqlDate(now),
    ] as never,
  );
}

/**
 * Commits a refresh + access token pair in a single transaction so a mid-flight failure can never
 * leave an orphaned refresh token behind without its access token (AUD-V15-L08).
 */
export async function insertTokenPair(
  pair: { refresh: InsertTokenInput; access: InsertTokenInput },
  tx: TransactionRunner = withTransaction,
  now: Date = new Date(),
): Promise<void> {
  await tx(async (conn) => {
    await insertTokenOn(conn, pair.refresh, now);
    await insertTokenOn(conn, pair.access, now);
  });
}

export async function getTokenByHash(tokenHash: string): Promise<TokenRow | null> {
  const row = await queryOne(
    `SELECT t.id, t.token_hash, t.token_type, t.client_id, t.user_id, t.scope, t.resource,
            t.expires_at, t.revoked_at, t.parent_token_id, t.family_id,
            c.is_active AS client_active,
            c.owner_user_id AS client_owner_user_id,
            u.is_active AS user_active
     FROM oauth_tokens t
     LEFT JOIN oauth_clients c ON c.client_id = t.client_id
     LEFT JOIN admin_users u ON u.id = COALESCE(t.user_id, c.owner_user_id)
     WHERE t.token_hash = ?`,
    [tokenHash],
  );
  if (!row) return null;
  return {
    id: String(row.id),
    tokenHash: String(row.token_hash),
    tokenType: row.token_type === "refresh" ? "refresh" : "access",
    clientId: String(row.client_id),
    userId: row.user_id === null || row.user_id === undefined ? null : String(row.user_id),
    clientOwnerUserId:
      row.client_owner_user_id === null || row.client_owner_user_id === undefined
        ? null
        : String(row.client_owner_user_id),
    scope: String(row.scope ?? ""),
    resource: row.resource === null || row.resource === undefined ? null : String(row.resource),
    expiresAt: toIso(row.expires_at),
    revokedAt: toIso(row.revoked_at),
    parentTokenId: row.parent_token_id === null || row.parent_token_id === undefined ? null : String(row.parent_token_id),
    familyId: row.family_id === null || row.family_id === undefined ? null : String(row.family_id),
    clientActive: Number(row.client_active ?? 0) === 1,
    userActive: Number(row.user_active ?? 0) === 1,
  };
}

export async function revokeTokenById(id: string, now: Date = new Date()): Promise<boolean> {
  const result = await execute("UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", [
    toMysqlDate(now),
    id,
  ]);
  return result.affectedRows === 1;
}

export async function revokeTokenByHash(tokenHash: string, now: Date = new Date()): Promise<boolean> {
  const result = await execute(
    "UPDATE oauth_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
    [toMysqlDate(now), tokenHash],
  );
  return result.affectedRows === 1;
}

// ---------------------------------------------------------------- refresh families

/** One row of the family graph: `parentTokenId` is the row that issued this one. */
export interface TokenEdge {
  id: string;
  parentTokenId: string | null;
}

export interface IssuedTokenPair {
  accessToken: string;
  accessTokenHash: string;
  refreshToken: string;
  refreshTokenHash: string;
}

export type RefreshRotation =
  | {
      ok: true;
      accessToken: string;
      refreshToken: string;
      scope: string;
      userId: string | null;
      resource: string | null;
    }
  | { ok: false; reason: "invalid" | "expired" | "reused" };

/**
 * The decision for an already-locked seed row; the caller runs the SQL. Reuse outranks expiry
 * because a revoked-and-expired row is still evidence that a rotated token came back.
 */
export function planRotation(
  seed: {
    clientId: string;
    clientActive: boolean;
    userActive?: boolean;
    userId?: string | null;
    clientOwnerUserId?: string | null;
    revokedAt: string | null;
    expiresAt: string | null;
  },
  clientId: string,
  now: Date,
): "rotate" | "invalid" | "expired" | "reused" {
  if (seed.clientId !== clientId || !seed.clientActive || seed.userActive === false) return "invalid";
  // AUD-V20-L12: when client ownership is supplied, fail closed if the client has no owner or the
  // refresh token's user does not match the client owner.
  if (seed.clientOwnerUserId !== undefined) {
    const owner = seed.clientOwnerUserId?.trim().toLowerCase() ?? "";
    const tokenUser = seed.userId?.trim().toLowerCase() ?? "";
    if (owner === "" || tokenUser === "" || tokenUser !== owner) return "invalid";
  }
  if (seed.revokedAt !== null) return "reused";
  if (!seed.expiresAt) return "expired";
  const expiresAt = Date.parse(seed.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= now.getTime()) return "expired";
  return "rotate";
}

/**
 * Every id in `seedId`'s family: walk up to the NULL-parent root, then down over every descendant,
 * access and refresh alike. A cycle never reaches a root, so the up-walk stops at the deepest row
 * it visited and the down-walk still covers everything the seed can reach.
 */
export function familyClosure(rows: ReadonlyArray<TokenEdge>, seedId: string): string[] {
  const byId = new Map(rows.map((row) => [row.id, row]));
  if (!byId.has(seedId)) return [];
  let root = seedId;
  const seenUp = new Set([root]);
  for (;;) {
    const parent = byId.get(root)?.parentTokenId ?? null;
    if (parent === null || !byId.has(parent) || seenUp.has(parent)) break;
    seenUp.add(parent);
    root = parent;
  }
  const children = new Map<string, string[]>();
  for (const row of rows) {
    if (row.parentTokenId === null) continue;
    const list = children.get(row.parentTokenId);
    if (list) list.push(row.id);
    else children.set(row.parentTokenId, [row.id]);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  const queue = [root];
  while (queue.length > 0) {
    const id = queue.shift() as string;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(id);
    queue.push(...(children.get(id) ?? []));
  }
  return out;
}

/** Rolls the rotation back: the row lock did not hold, so nothing may be minted. */
class RotationLost extends Error {}

/** Every attempt deadlocked: retryable by definition, so the route answers 503 and never a 500. */
export class DeadlockExhausted extends Error {
  constructor(cause: unknown) {
    super("the refresh rotation transaction deadlocked on every attempt", { cause });
    this.name = "DeadlockExhausted";
  }
}

/** Two extra attempts after the first, with a small jittered pause so they do not collide again. */
const DEADLOCK_RETRIES = 2;
const DEADLOCK_BACKOFF_MS = 25;

/** ER_LOCK_DEADLOCK (1213): MySQL rolled the whole transaction back, so the unit may run again. */
function isDeadlock(err: unknown): boolean {
  if (typeof err !== "object" || err === null) return false;
  const candidate = err as { errno?: unknown; code?: unknown };
  return candidate.errno === 1213 || candidate.code === "ER_LOCK_DEADLOCK";
}

/** Runs a unit that can deadlock; the retry is safe because a deadlock rolls it back completely. */
async function withDeadlockRetry<T>(run: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await run();
    } catch (err) {
      if (!isDeadlock(err)) throw err;
      if (attempt >= DEADLOCK_RETRIES) throw new DeadlockExhausted(err);
      await Bun.sleep(DEADLOCK_BACKOFF_MS * 2 ** attempt + Math.random() * DEADLOCK_BACKOFF_MS);
    }
  }
}

/** What one rotation needs; the caller mints the tokens, the repo only writes rows. */
export interface RotationInput {
  refreshTokenHash: string;
  clientId: string;
  now: Date;
  ttlSeconds: { access: number; refresh: number };
  issue: () => IssuedTokenPair;
}

/** The transaction runner; injected so the deadlock retry is testable without MySQL. */
export type TransactionRunner = <T>(fn: (conn: PoolConnection) => Promise<T>) => Promise<T>;

async function insertRotationRow(
  conn: PoolConnection,
  row: {
    id: string;
    tokenHash: string;
    tokenType: TokenType;
    clientId: string;
    userId: string | null;
    scope: string;
    resource: string | null;
    expiresAt: Date;
    parentTokenId: string;
    familyId: string | null;
    now: Date;
  },
): Promise<void> {
  // Same statement as insertToken, on the transaction's connection: the successor rows must commit
  // with the consume that authorised them.
  await conn.execute(
    `INSERT INTO oauth_tokens
      (id, token_hash, token_type, client_id, user_id, scope, resource, expires_at, parent_token_id, family_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      row.id,
      row.tokenHash,
      row.tokenType,
      row.clientId,
      row.userId,
      row.scope,
      row.resource,
      toMysqlDate(row.expiresAt),
      row.parentTokenId,
      row.familyId,
      toMysqlDate(row.now),
    ] as never,
  );
}

/**
 * One transaction: lock the presented refresh row, decide reuse/expiry, revoke it, insert the
 * successor pair, commit. A concurrent replay of the same token blocks on the row lock, re-reads
 * the committed row, takes the reuse path and dies; it can never mint a second successor. One
 * attempt only: rotateRefreshToken runs this as a whole unit and retries a deadlock.
 */
async function rotateOnce(input: RotationInput, tx: TransactionRunner): Promise<RefreshRotation> {
  return await tx(async (conn) => {
    // The only read of the presented row. A locking read sees the latest committed version even
    // under REPEATABLE READ, which is what makes the loser of a race observe the rotation.
    const [locked] = await conn.execute<RowDataPacket[]>(
      `SELECT t.id, t.token_type, t.client_id, t.user_id, t.scope, t.resource,
              t.expires_at, t.revoked_at, t.parent_token_id, t.family_id,
              c.is_active AS client_active,
              c.owner_user_id AS client_owner_user_id,
              u.is_active AS user_active
         FROM oauth_tokens t
         LEFT JOIN oauth_clients c ON c.client_id = t.client_id
         LEFT JOIN admin_users u ON u.id = COALESCE(t.user_id, c.owner_user_id)
        WHERE t.token_hash = ? AND t.token_type = 'refresh'
        FOR UPDATE`,
      [input.refreshTokenHash] as never,
    );
    const seed = locked[0];
    if (!seed) return { ok: false, reason: "invalid" } as const;

    const seedId = String(seed.id);
    const userId = seed.user_id === null || seed.user_id === undefined ? null : String(seed.user_id);
    const clientOwnerUserId =
      seed.client_owner_user_id === null || seed.client_owner_user_id === undefined
        ? null
        : String(seed.client_owner_user_id);
    const familyId = seed.family_id === null || seed.family_id === undefined ? null : String(seed.family_id);
    const parentTokenId =
      seed.parent_token_id === null || seed.parent_token_id === undefined ? null : String(seed.parent_token_id);

    const decision = planRotation(
      {
        clientId: String(seed.client_id),
        clientActive: Number(seed.client_active ?? 0) === 1,
        userActive: Number(seed.user_active ?? 0) === 1,
        userId,
        clientOwnerUserId,
        revokedAt: toIso(seed.revoked_at),
        expiresAt: toIso(seed.expires_at),
      },
      input.clientId,
      input.now,
    );
    if (decision === "invalid") return { ok: false, reason: "invalid" } as const;
    if (decision === "reused") {
      // Committing the revocation is the point of detecting reuse, so return normally: the
      // wrapper commits when this callback resolves.
      await revokeTokenFamily(seedId, {
        now: input.now,
        conn,
        clientId: input.clientId,
        familyId,
        tokenType: "refresh",
        parentTokenId,
      });
      return { ok: false, reason: "reused" } as const;
    }
    if (decision === "expired") {
      // AUD-V20-L05: Do NOT stamp revoked_at on natural expiry; otherwise a second retry of the
      // same expired refresh token is misclassified as token reuse and revokes an unrelated family.
      return { ok: false, reason: "expired" } as const;
    }

    const minted = input.issue();
    const [consumed] = await conn.execute<ResultSetHeader>(
      "UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
      [toMysqlDate(input.now), seedId] as never,
    );
    // Cannot be 0 while the row lock is held: a 0 means the assumption broke, so roll back
    // instead of minting a successor on an unproven revoke.
    if (consumed.affectedRows !== 1) throw new RotationLost();

    const scope = String(seed.scope ?? "");
    const resource = seed.resource === null || seed.resource === undefined ? null : String(seed.resource);
    // Siblings: both successors point at the consumed row and inherit its family_id, so a later
    // replay resolves in one indexed family lock without touching other families of the client.
    await insertRotationRow(conn, {
      id: crypto.randomUUID(),
      tokenHash: minted.refreshTokenHash,
      tokenType: "refresh",
      clientId: input.clientId,
      userId,
      scope,
      resource,
      expiresAt: new Date(input.now.getTime() + input.ttlSeconds.refresh * 1000),
      parentTokenId: seedId,
      familyId,
      now: input.now,
    });
    await insertRotationRow(conn, {
      id: crypto.randomUUID(),
      tokenHash: minted.accessTokenHash,
      tokenType: "access",
      clientId: input.clientId,
      userId,
      scope,
      resource,
      expiresAt: new Date(input.now.getTime() + input.ttlSeconds.access * 1000),
      parentTokenId: seedId,
      familyId,
      now: input.now,
    });
    return {
      ok: true,
      accessToken: minted.accessToken,
      refreshToken: minted.refreshToken,
      scope,
      userId,
      resource,
    } as const;
  });
}

/**
 * Rotates one refresh token. The seed row lock and the family lock are taken in orders that can
 * deadlock; MySQL rolls a deadlocked transaction back whole, so the unit is retried and the failed
 * attempt minted and revoked nothing.
 */
export async function rotateRefreshToken(
  input: RotationInput,
  tx: TransactionRunner = withTransaction,
): Promise<RefreshRotation> {
  try {
    return await withDeadlockRetry(() => rotateOnce(input, tx));
  } catch (err) {
    if (err instanceof RotationLost) return { ok: false, reason: "invalid" };
    throw err;
  }
}

const LEGACY_FAMILY_LOCK_LIMIT = 500;

async function revokeIdsOn(conn: PoolConnection, ids: string[], now: Date): Promise<number> {
  let revoked = 0;
  for (let index = 0; index < ids.length; index += 200) {
    const chunk = ids.slice(index, index + 200);
    const [result] = await conn.execute<ResultSetHeader>(
      `UPDATE oauth_tokens SET revoked_at = ? WHERE revoked_at IS NULL AND id IN (${chunk.map(() => "?").join(",")})`,
      [toMysqlDate(now), ...chunk] as never,
    );
    revoked += result.affectedRows;
  }
  return revoked;
}

async function revokeFamilyOn(
  conn: PoolConnection,
  seedId: string,
  now: Date,
  opts: {
    clientId: string | null;
    familyId: string | null | undefined;
    tokenType: TokenType | undefined;
    parentTokenId: string | null | undefined;
  },
): Promise<number> {
  let ownerClientId = opts.clientId;
  let familyId = opts.familyId;
  let tokenType = opts.tokenType;
  let parentTokenId = opts.parentTokenId;

  if (!ownerClientId || familyId === undefined) {
    const [seed] = await conn.execute<RowDataPacket[]>(
      "SELECT client_id, family_id, token_type, parent_token_id FROM oauth_tokens WHERE id = ?",
      [seedId] as never,
    );
    const found = seed[0];
    if (!found) return 0;
    ownerClientId = String(found.client_id);
    familyId = found.family_id === null || found.family_id === undefined ? null : String(found.family_id);
    tokenType = found.token_type === "refresh" ? "refresh" : "access";
    parentTokenId =
      found.parent_token_id === null || found.parent_token_id === undefined ? null : String(found.parent_token_id);
  }

  // Fast, indexed path (AUD-V20-M07): lock and revoke ONLY rows in this token family using
  // idx_oauth_tokens_client_family (client_id, family_id) instead of locking every historical row
  // belonging to the OAuth client.
  if (familyId !== null && familyId !== "") {
    const [locked] = await conn.execute<RowDataPacket[]>(
      "SELECT id FROM oauth_tokens WHERE client_id = ? AND family_id = ? FOR UPDATE",
      [ownerClientId, familyId] as never,
    );
    const ids = locked.map((row) => String(row.id));
    if (!ids.includes(seedId)) ids.push(seedId);
    return revokeIdsOn(conn, ids, now);
  }

  // Standalone access token (e.g. client_credentials) has no family and no parent: revoke by id.
  if (tokenType === "access" && (parentTokenId === null || parentTokenId === undefined)) {
    const [result] = await conn.execute<ResultSetHeader>(
      "UPDATE oauth_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
      [toMysqlDate(now), seedId] as never,
    );
    return result.affectedRows;
  }

  // Bounded fallback for pre-migration-037 legacy refresh chains whose family_id is NULL.
  const [locked] = await conn.execute<RowDataPacket[]>(
    `SELECT id, parent_token_id
       FROM oauth_tokens
      WHERE client_id = ? AND family_id IS NULL
      ORDER BY created_at DESC
      LIMIT ${LEGACY_FAMILY_LOCK_LIMIT}
      FOR UPDATE`,
    [ownerClientId] as never,
  );
  const rows: TokenEdge[] = locked.map((row) => ({
    id: String(row.id),
    parentTokenId:
      row.parent_token_id === null || row.parent_token_id === undefined ? null : String(row.parent_token_id),
  }));
  const ids = familyClosure(rows, seedId);
  if (!ids.includes(seedId)) ids.push(seedId);
  return revokeIdsOn(conn, ids, now);
}

/**
 * Revokes a whole family: the seed, every ancestor up to the family root and every descendant,
 * access and refresh alike. Passing `conn` makes the revoke commit with the decision that
 * triggered it; without it the revoke runs in its own transaction.
 */
export async function revokeTokenFamily(
  seedId: string,
  opts: {
    now?: Date;
    conn?: PoolConnection;
    clientId?: string;
    familyId?: string | null;
    tokenType?: TokenType;
    parentTokenId?: string | null;
  } = {},
): Promise<number> {
  const now = opts.now ?? new Date();
  const resolved = {
    clientId: opts.clientId ?? null,
    familyId: opts.familyId,
    tokenType: opts.tokenType,
    parentTokenId: opts.parentTokenId,
  };
  if (opts.conn) return revokeFamilyOn(opts.conn, seedId, now, resolved);
  return withTransaction((conn) => revokeFamilyOn(conn, seedId, now, resolved));
}

export async function revokeTokensForClient(clientId: string, now: Date = new Date()): Promise<number> {
  const result = await execute(
    "UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL",
    [toMysqlDate(now), clientId],
  );
  return result.affectedRows;
}

export async function revokeTokensForUser(userId: string, now: Date = new Date()): Promise<number> {
  const result = await execute(
    `UPDATE oauth_tokens t
     LEFT JOIN oauth_clients c ON c.client_id = t.client_id
     SET t.revoked_at = ?
     WHERE t.revoked_at IS NULL AND (t.user_id = ? OR c.owner_user_id = ?)`,
    [toMysqlDate(now), userId, userId],
  );
  return result.affectedRows;
}

// ---------------------------------------------------------------- lazy expiry sweep (AUD-V15-M15)

export const OAUTH_SWEEP_INTERVAL_MS = 10 * 60_000;
export const OAUTH_SWEEP_BATCH_LIMIT = 500;
export const OAUTH_SWEEP_MAX_BATCHES = 10;
/**
 * Retain expired tokens for 24 h past `expires_at` before pruning: keeps recently rotated sibling
 * chains intact while ensuring unexpired revoked refresh tokens stay in place for reuse detection.
 */
export const OAUTH_TOKEN_SWEEP_RETENTION_MS = 24 * 60 * 60_000;
/** Auth codes live 5 min; pruning 1 h past `expires_at` covers both expired and used rows via idx_oauth_auth_codes_expires. */
export const OAUTH_AUTH_CODE_SWEEP_RETENTION_MS = 60 * 60_000;

export interface OAuthSweepResult {
  deletedTokens: number;
  deletedAuthCodes: number;
}

export interface OAuthSweepOptions {
  now?: Date;
  batchLimit?: number;
  maxBatches?: number;
  tokenRetentionMs?: number;
  authCodeRetentionMs?: number;
  runExecute?: typeof execute;
}

/**
 * Deletes bounded batches of long-expired OAuth tokens and auth codes using the expiry indexes.
 * Stops early as soon as a batch deletes fewer than `limit` rows so normal traffic runs one query
 * per table while burst backlogs still drain cleanly (AUD-V20-M07).
 * LIMIT is clamped and inlined because mysql2 binds numeric parameters as DOUBLE.
 */
export async function sweepExpiredOAuthRows(opts: OAuthSweepOptions = {}): Promise<OAuthSweepResult> {
  const now = opts.now ?? new Date();
  const limit = Math.min(5_000, Math.max(1, Math.floor(opts.batchLimit ?? OAUTH_SWEEP_BATCH_LIMIT)));
  const maxBatches = Math.min(50, Math.max(1, Math.floor(opts.maxBatches ?? OAUTH_SWEEP_MAX_BATCHES)));
  const tokenRetentionMs = Math.max(0, opts.tokenRetentionMs ?? OAUTH_TOKEN_SWEEP_RETENTION_MS);
  const authCodeRetentionMs = Math.max(0, opts.authCodeRetentionMs ?? OAUTH_AUTH_CODE_SWEEP_RETENTION_MS);
  const tokenCutoff = toMysqlDate(new Date(now.getTime() - tokenRetentionMs));
  const codeCutoff = toMysqlDate(new Date(now.getTime() - authCodeRetentionMs));
  const exec = opts.runExecute ?? execute;

  let deletedTokens = 0;
  for (let batch = 0; batch < maxBatches; batch += 1) {
    const res = await exec(`DELETE FROM oauth_tokens WHERE expires_at < ? LIMIT ${limit}`, [tokenCutoff]);
    deletedTokens += res.affectedRows;
    if (res.affectedRows < limit) break;
  }

  let deletedAuthCodes = 0;
  for (let batch = 0; batch < maxBatches; batch += 1) {
    const res = await exec(`DELETE FROM oauth_auth_codes WHERE expires_at < ? LIMIT ${limit}`, [codeCutoff]);
    deletedAuthCodes += res.affectedRows;
    if (res.affectedRows < limit) break;
  }

  return {
    deletedTokens,
    deletedAuthCodes,
  };
}

let lastSweepAt = 0;
let sweepInFlight = false;

/** Test hook to reset the in-process sweep throttle. */
export function resetOAuthSweepState(): void {
  lastSweepAt = 0;
  sweepInFlight = false;
}

/**
 * Throttled, single-flight, non-throwing lazy sweep invoked on OAuth write paths. Never throws:
 * cleanup failures are logged and swallowed so they can never break an OAuth request.
 */
export async function maybeSweepExpiredOAuthRows(
  opts: OAuthSweepOptions & { intervalMs?: number } = {},
): Promise<OAuthSweepResult | null> {
  const now = opts.now ?? new Date();
  const nowMs = now.getTime();
  const intervalMs = Math.max(0, opts.intervalMs ?? OAUTH_SWEEP_INTERVAL_MS);
  if (sweepInFlight || (lastSweepAt !== 0 && nowMs - lastSweepAt < intervalMs)) {
    return null;
  }
  sweepInFlight = true;
  lastSweepAt = nowMs;
  try {
    return await sweepExpiredOAuthRows({ ...opts, now });
  } catch (err) {
    console.error("[oauth] expired row sweep failed:", err instanceof Error ? err.message : err);
    return null;
  } finally {
    sweepInFlight = false;
  }
}
