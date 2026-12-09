/**
 * Stateful Streamable HTTP: one McpServer + transport per Mcp-Session-Id, bound to the
 * access token that created it. Unknown or foreign session ids are rejected, never reused.
 */
import { envInt } from "@ai-chat-workstation/shared";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { PUBLIC_BASE_URL } from "../env.ts";
import type { AccessContext } from "../oauth/middleware.ts";
import { newUuid, sha256Hex } from "../oauth/hashing.ts";
import { createMcpServer } from "./server.ts";

const IDLE_MS = 30 * 60_000;
const SWEEP_INTERVAL_MS = 60_000;
/**
 * Hard cap on live sessions (GWA-I4). One authenticated POST creates a session, so without a bound
 * the map is only pruned 30 idle minutes later. Eviction is least-recently-idle: the session nobody
 * has used for longest is the one worth dropping, and a client that keeps working keeps its own.
 */
export const SESSION_LIMIT = Math.max(1, envInt("MCP_MAX_SESSIONS", 128));
/**
 * Per-client cap on live MCP sessions (AUD-V15-L09): one OAuth client can hold at most this many
 * slots and only ever evicts its own least-recently-idle session when it exceeds the cap, so it
 * cannot crowd out other clients under the global SESSION_LIMIT.
 */
export const PER_CLIENT_SESSION_LIMIT = Math.max(1, envInt("MCP_MAX_SESSIONS_PER_CLIENT", 16));
/**
 * Per-tenant-user cap on live MCP sessions (AUD-V20-M03): even across multiple OAuth clients, one
 * user cannot hold more than this many slots or evict another tenant's active sessions.
 */
export const PER_USER_SESSION_LIMIT = Math.max(1, envInt("MCP_MAX_SESSIONS_PER_USER", 16));

/** Names a local client legitimately reaches the relay under; a rebinding attack cannot use them. */
const LOOPBACK_HOSTNAMES = new Set(["127.0.0.1", "localhost", "[::1]", "::1"]);

interface McpSession {
  server: McpServer;
  transport: WebStandardStreamableHTTPServerTransport;
  owner: string;
  ownerUserId: string;
  userId: string | null;
  clientId: string;
  tokenHash: string;
  lastSeen: number;
  /** Token expiration timestamp in epoch ms (`null` if absent); expired sessions are reaped (AUD-V20-L12). */
  expiresAtMs: number | null;
}

const sessions = new Map<string, McpSession>();
let sweeper: ReturnType<typeof setInterval> | null = null;

function normUserId(userId: string): string {
  return userId.trim().toLowerCase();
}

function isSessionExpired(session: { expiresAtMs?: number | null }, now: number): boolean {
  return session.expiresAtMs !== null && session.expiresAtMs !== undefined && now >= session.expiresAtMs;
}

function isSessionStale(session: { lastSeen: number; expiresAtMs?: number | null }, now: number, idleMs = IDLE_MS): boolean {
  return now - session.lastSeen > idleMs || isSessionExpired(session, now);
}

function ensureSweeper(): void {
  if (sweeper) return;
  sweeper = setInterval(() => {
    const now = Date.now();
    for (const [id, session] of sessions) {
      if (isSessionStale(session, now)) void closeSession(id);
    }
  }, SWEEP_INTERVAL_MS);
  sweeper.unref?.();
}

interface Closable {
  close(): Promise<void>;
}

/** Closes both halves of a session; one failing must not leave the other open. */
async function disposePair(transport: Closable, server: Closable): Promise<void> {
  await transport.close().catch(() => {});
  await server.close().catch(() => {});
}

/** Closes the transport and the server behind a session; the caller owns removing it from the map. */
async function disposeSession(session: McpSession): Promise<void> {
  await disposePair(session.transport, session.server);
}

/**
 * Closes a transport and its server when the SDK never turned the request into a session. A POST
 * that fails before initialize leaves sessionId undefined, and an uninitialized transport keeps its
 * SSE keep-alive timer and internal maps alive, so nothing else would ever release it (AUD-H13).
 */
export async function disposeUninitialized(
  transport: { readonly sessionId?: string; close(): Promise<void> },
  server: Closable,
): Promise<boolean> {
  if (transport.sessionId !== undefined) return false;
  await disposePair(transport, server);
  return true;
}

/**
 * Only a 2xx DELETE means the SDK really closed the transport: a 400/404 closed nothing, so the
 * relay must keep the session and its cap slot instead of tearing them down (AUD-M18). The SDK
 * closes the transport itself but never the McpServer, which is what the close callback adds.
 */
export async function closeOnDelete(response: { readonly ok: boolean }, close: () => Promise<void>): Promise<boolean> {
  if (!response.ok) return false;
  await close();
  return true;
}

async function closeSession(id: string): Promise<void> {
  const session = sessions.get(id);
  if (!session) return;
  sessions.delete(id);
  await disposeSession(session);
}

/**
 * Ends every session one OAuth client opened. Revoking a token family kills the grant but not the
 * streams opened with it: an MCP session keeps the token it was created with and never
 * re-authenticates, so without this a revoked client keeps a working SSE connection (AUD-L12).
 * The map entry goes first, which is the cap slot, then the same dispose a DELETE uses so the
 * transport and the McpServer both close. Closing is asynchronous and not awaited: the caller is
 * answering a revocation, not a stream.
 */
export function closeSessionsForClient(oauthClientId: string): number {
  let closed = 0;
  for (const [id, session] of sessions) {
    if (session.clientId !== oauthClientId) continue;
    sessions.delete(id);
    closed += 1;
    void disposeSession(session);
  }
  return closed;
}

/**
 * Ends every live MCP session belonging to a tenant user (used when an admin deactivates or
 * deletes the user via `/internal/users/:userId/revoke`).
 */
export function closeSessionsForUser(userId: string): number {
  const target = normUserId(userId);
  let closed = 0;
  for (const [id, session] of sessions) {
    const matchesOwner = normUserId(session.ownerUserId) === target;
    const matchesUser = session.userId !== null && normUserId(session.userId) === target;
    if (!matchesOwner && !matchesUser) continue;
    sessions.delete(id);
    closed += 1;
    void disposeSession(session);
  }
  return closed;
}

/** The session with the oldest lastSeen among entries matching `predicate` (default: all). */
export function leastRecentlyIdle<V extends { lastSeen: number }>(
  sessions: Map<string, V>,
  predicate?: (session: V) => boolean,
): string | null {
  let victimId: string | null = null;
  let oldest = Number.POSITIVE_INFINITY;
  for (const [id, session] of sessions) {
    if (predicate && !predicate(session)) continue;
    if (session.lastSeen < oldest) {
      oldest = session.lastSeen;
      victimId = id;
    }
  }
  return victimId;
}

/**
 * Adds a session without ever exceeding the limit: while the map is full the least-recently-idle
 * entry is removed and handed to dispose, so the count cannot drift and no transport is left open
 * (GWA-I4). Exported so the cap is testable without a live MCP transport.
 */
export function admitWithinCap<V extends { lastSeen: number }>(
  sessions: Map<string, V>,
  limit: number,
  sessionId: string,
  session: V,
  dispose: (sessionId: string, session: V) => void,
): void {
  while (sessions.size >= limit) {
    const victimId = leastRecentlyIdle(sessions);
    if (victimId === null) break;
    const victim = sessions.get(victimId);
    sessions.delete(victimId);
    if (victim !== undefined) dispose(victimId, victim);
  }
  sessions.set(sessionId, session);
}

/**
 * Enforces both per-client and global session caps (AUD-V15-L09): when a client has reached
 * `perClientLimit`, only that client's own least-recently-idle session is evicted before falling
 * back to the global cap if the registry as a whole is full.
 */
export function admitClientSessionWithinCaps<V extends { lastSeen: number; clientId: string }>(
  sessions: Map<string, V>,
  globalLimit: number,
  perClientLimit: number,
  sessionId: string,
  session: V,
  dispose: (sessionId: string, session: V) => void,
): void {
  const clientCap = Math.max(1, Math.min(perClientLimit, globalLimit));
  let clientCount = 0;
  for (const existing of sessions.values()) {
    if (existing.clientId === session.clientId) clientCount += 1;
  }
  while (clientCount >= clientCap) {
    const victimId = leastRecentlyIdle(sessions, (existing) => existing.clientId === session.clientId);
    if (victimId === null) break;
    const victim = sessions.get(victimId);
    sessions.delete(victimId);
    clientCount -= 1;
    if (victim !== undefined) dispose(victimId, victim);
  }
  admitWithinCap(sessions, globalLimit, sessionId, session, dispose);
}

/**
 * Tenant-isolated admission policy (AUD-V20-M03, AUD-V20-L12):
 * 1. Prune expired or idle sessions across the registry first.
 * 2. Enforce per-client cap by evicting only this client's oldest sessions.
 * 3. Enforce per-user cap (`ownerUserId`, case-insensitive) by evicting only this user's oldest sessions.
 * 4. If the global cap is still full, evict ONLY another session belonging to this same user — never
 *    evict another tenant's active non-idle/non-expired session. Returns `false` if no slot is
 *    available so the caller can return 503 with Retry-After.
 */
export function admitTenantSessionWithinCaps<
  V extends { lastSeen: number; clientId: string; ownerUserId: string; expiresAtMs?: number | null },
>(
  sessionsMap: Map<string, V>,
  limits: { globalLimit: number; perClientLimit: number; perUserLimit: number; idleMs?: number; now?: number },
  sessionId: string,
  session: V,
  dispose: (sessionId: string, session: V) => void,
): boolean {
  const now = limits.now ?? Date.now();
  const idleMs = limits.idleMs ?? IDLE_MS;
  const globalLimit = Math.max(1, limits.globalLimit);
  const perUserCap = Math.max(1, Math.min(limits.perUserLimit, globalLimit));
  const perClientCap = Math.max(1, Math.min(limits.perClientLimit, perUserCap));
  const ownerKey = normUserId(session.ownerUserId);

  // Reap idle/expired entries first so stale sessions from any tenant never block admission.
  for (const [id, existing] of [...sessionsMap]) {
    if (!isSessionStale(existing, now, idleMs)) continue;
    sessionsMap.delete(id);
    dispose(id, existing);
  }

  let clientCount = 0;
  let userCount = 0;
  for (const existing of sessionsMap.values()) {
    if (existing.clientId === session.clientId) clientCount += 1;
    if (normUserId(existing.ownerUserId) === ownerKey) userCount += 1;
  }

  while (clientCount >= perClientCap) {
    const victimId = leastRecentlyIdle(sessionsMap, (existing) => existing.clientId === session.clientId);
    if (victimId === null) break;
    const victim = sessionsMap.get(victimId);
    sessionsMap.delete(victimId);
    clientCount -= 1;
    if (victim !== undefined && normUserId(victim.ownerUserId) === ownerKey) userCount -= 1;
    if (victim !== undefined) dispose(victimId, victim);
  }

  while (userCount >= perUserCap) {
    const victimId = leastRecentlyIdle(sessionsMap, (existing) => normUserId(existing.ownerUserId) === ownerKey);
    if (victimId === null) break;
    const victim = sessionsMap.get(victimId);
    sessionsMap.delete(victimId);
    userCount -= 1;
    if (victim !== undefined) dispose(victimId, victim);
  }

  while (sessionsMap.size >= globalLimit) {
    // Only evict within the caller's own tenant: never let one user DoS another tenant's active sessions.
    const ownVictimId = leastRecentlyIdle(sessionsMap, (existing) => normUserId(existing.ownerUserId) === ownerKey);
    if (ownVictimId === null) return false;
    const victim = sessionsMap.get(ownVictimId);
    sessionsMap.delete(ownVictimId);
    if (victim !== undefined) dispose(ownVictimId, victim);
  }

  sessionsMap.set(sessionId, session);
  return true;
}

function ownerOf(ctx: AccessContext, tokenHash: string): string {
  return `${normUserId(ctx.ownerUserId)}:${ctx.clientId}:${ctx.userId ? normUserId(ctx.userId) : ""}:${tokenHash}`;
}

function authInfoOf(ctx: AccessContext) {
  return {
    token: ctx.token,
    clientId: ctx.clientId,
    scopes: ctx.scopes,
    ...(ctx.expiresAt === null ? {} : { expiresAt: Math.floor(ctx.expiresAt / 1000) }),
  };
}

function jsonRpcError(message: string, status: number, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message }, id: null }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders },
  });
}

/** The hostname of a Host header: port dropped, IPv6 brackets kept. */
function hostnameOf(host: string): string {
  const value = host.trim().toLowerCase();
  if (!value.startsWith("[")) return value.split(":")[0];
  const end = value.indexOf("]");
  return end === -1 ? value : value.slice(0, end + 1);
}

/**
 * MCP 2025-06-18, Streamable HTTP, Security Warning: "Servers MUST validate the Origin header on
 * all incoming connections to prevent DNS rebinding attacks." The SDK's own
 * enableDnsRebindingProtection validates nothing with an empty allowlist and lets a request with no
 * Origin through, so the check is explicit here (AUD-H16). A missing Origin is a non-browser MCP
 * client; a present Origin must be this relay's, and a present Host must be the public host or a
 * loopback name — a rebinding attack arrives with the attacker's name in Host while the socket
 * looks local. Ports are not compared: they are not part of that threat, and a reverse proxy may
 * rewrite the public host's port.
 */
export function requestRejection(headers: Headers, publicBaseUrl: string): string | null {
  const base = new URL(publicBaseUrl);
  const origin = headers.get("origin");
  if (origin !== null && origin !== base.origin) return "origin not allowed";
  const host = headers.get("host");
  if (host === null) return null;
  const hostname = hostnameOf(host);
  return hostname === base.hostname.toLowerCase() || LOOPBACK_HOSTNAMES.has(hostname) ? null : "host not allowed";
}

/**
 * One McpServer bound to one transport. The SDK assigns the session id while it handles initialize,
 * after the tools are registered, so they read it through this resolver instead of a snapshot and
 * record null until it exists (AUD-H13).
 */
export function createSessionPair(
  ctx: AccessContext,
  hooks: { onInitialized: (sessionId: string) => void; onClosed: (sessionId: string) => void },
): { transport: WebStandardStreamableHTTPServerTransport; server: McpServer; sessionId: () => string | null } {
  let sessionId: string | null = null;
  const currentSessionId = (): string | null => sessionId;
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: () => newUuid(),
    onsessioninitialized: (initialized) => {
      sessionId = initialized;
      hooks.onInitialized(initialized);
    },
    onsessionclosed: (closed) => {
      hooks.onClosed(closed);
    },
    // Defence in depth only: the explicit check in handleMcpRequest is what the relay relies on.
    enableDnsRebindingProtection: true,
    allowedOrigins: [new URL(PUBLIC_BASE_URL).origin],
  });
  return { transport, server: createMcpServer(ctx, currentSessionId), sessionId: currentSessionId };
}

function hasCapacityForTenant(ownerUserId: string, now: number): boolean {
  let activeCount = 0;
  let ownActiveCount = 0;
  const ownerKey = normUserId(ownerUserId);
  for (const existing of sessions.values()) {
    if (isSessionStale(existing, now)) continue;
    activeCount += 1;
    if (normUserId(existing.ownerUserId) === ownerKey) ownActiveCount += 1;
  }
  return activeCount < SESSION_LIMIT || ownActiveCount > 0;
}

async function createSession(req: Request, ctx: AccessContext, owner: string, tokenHash: string): Promise<Response> {
  const now = Date.now();
  if (!hasCapacityForTenant(ctx.ownerUserId, now)) {
    return jsonRpcError("server session capacity reached, retry shortly", 503, { "retry-after": "5" });
  }
  let session: McpSession | null = null;
  let admitted = true;
  const canonicalOwnerUserId = normUserId(ctx.ownerUserId);
  const pair = createSessionPair(ctx, {
    onInitialized: (sessionId) => {
      if (!session) return;
      const initializedAt = Date.now();
      session.lastSeen = initializedAt;
      admitted = admitTenantSessionWithinCaps(
        sessions,
        {
          globalLimit: SESSION_LIMIT,
          perClientLimit: PER_CLIENT_SESSION_LIMIT,
          perUserLimit: PER_USER_SESSION_LIMIT,
          idleMs: IDLE_MS,
          now: initializedAt,
        },
        sessionId,
        session,
        (_id, evicted) => {
          void disposeSession(evicted);
        },
      );
    },
    onClosed: (sessionId) => {
      sessions.delete(sessionId);
    },
  });
  session = {
    server: pair.server,
    transport: pair.transport,
    owner,
    ownerUserId: canonicalOwnerUserId,
    userId: ctx.userId ? normUserId(ctx.userId) : null,
    clientId: ctx.clientId,
    tokenHash,
    lastSeen: now,
    expiresAtMs: ctx.expiresAt,
  };
  try {
    await pair.server.connect(pair.transport);
    const response = await pair.transport.handleRequest(req, { authInfo: authInfoOf(ctx) });
    if (!admitted) {
      await disposePair(pair.transport, pair.server);
      return jsonRpcError("server session capacity reached, retry shortly", 503, { "retry-after": "5" });
    }
    return response;
  } finally {
    // A POST that never initialized is not a session: nothing else holds this transport.
    await disposeUninitialized(pair.transport, pair.server);
  }
}

export async function handleMcpRequest(req: Request, ctx: AccessContext): Promise<Response> {
  // Ahead of any session handling: a request whose Origin or Host we do not own is not our client.
  const rejection = requestRejection(req.headers, PUBLIC_BASE_URL);
  if (rejection !== null) return jsonRpcError(rejection, 403);
  ensureSweeper();
  const sessionId = req.headers.get("mcp-session-id");
  const tokenHash = sha256Hex(ctx.token);
  const owner = ownerOf(ctx, tokenHash);

  if (req.method === "POST" && !sessionId) {
    return createSession(req, ctx, owner, tokenHash);
  }
  if (req.method !== "POST" && req.method !== "GET" && req.method !== "DELETE") {
    return jsonRpcError("method not allowed", 405);
  }
  if (!sessionId) {
    return jsonRpcError("Mcp-Session-Id header is required", 400);
  }
  const session = sessions.get(sessionId);
  const canonicalOwnerUserId = normUserId(ctx.ownerUserId);
  // A session belongs strictly to the tenant, client, user and token that created it; never reveal existence.
  if (
    !session ||
    session.owner !== owner ||
    normUserId(session.ownerUserId) !== canonicalOwnerUserId ||
    session.tokenHash !== tokenHash
  ) {
    return jsonRpcError("session not found", 404);
  }
  const now = Date.now();
  if (isSessionExpired(session, now)) {
    void closeSession(sessionId);
    return jsonRpcError("session expired", 401);
  }
  session.lastSeen = now;
  if (req.method === "DELETE") {
    const response = await session.transport.handleRequest(req, { authInfo: authInfoOf(ctx) });
    // onsessionclosed already dropped the map entry, so close this session object, not a lookup:
    // the SDK closes the transport on a successful DELETE but never the McpServer behind it.
    await closeOnDelete(response, async () => {
      sessions.delete(sessionId);
      await disposeSession(session);
    });
    return response;
  }
  return session.transport.handleRequest(req, { authInfo: authInfoOf(ctx) });
}
