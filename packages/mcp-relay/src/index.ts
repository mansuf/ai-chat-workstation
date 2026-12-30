/**
 * Relay entrypoint: one Bun.serve instance for MCP (/mcp), OAuth, agent WSS (/ws/agent),
 * health and the HMAC internal API. Importing this module never starts listening.
 */
import type { MaybePromise, Server } from "bun";
import { closePool } from "@ai-chat-workstation/shared";
import { hub, type AgentSocketData } from "./agent/hub.ts";
import { handleAgentClose, handleAgentMessage, handleAgentOpen, handleAgentUpgrade } from "./agent/ws.ts";
import { findPrimaryUserId } from "./db/admin-users.repo.ts";
import { AI_REVIEW_API_KEY, DATABASE_URL, HOST, INTERNAL_API_SECRET, PORT, PUBLIC_BASE_URL } from "./env.ts";
import { handleInternalRequest, MAX_INTERNAL_UPLOAD_BODY_BYTES } from "./internal/routes.ts";
import { authenticateBearer, unauthorizedResponse } from "./oauth/middleware.ts";
import { handleOAuthRequest } from "./oauth/routes.ts";
import { handleMcpRequest } from "./mcp/transport.ts";
import { assertOptionalCredential, assertPublicBaseUrl, assertSecret, databaseUrlProblem } from "./secrets.ts";
import { migrateLegacyGlobalSkills } from "./skills/store.ts";

/** Hard HTTP request body ceiling for `/mcp` and non-upload routes (AUD-V15-H04); OAuth enforces 64 KiB. */
export const MAX_REQUEST_BODY_BYTES = 5 * 1024 * 1024;
/** Listener ceiling allows 16 MiB ONLY on loopback internal global skill/MCP write endpoints (AUD-V20-I01). */
export const MAX_SERVER_REQUEST_BODY_BYTES = MAX_INTERNAL_UPLOAD_BODY_BYTES;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

async function enforceMcpBodyLimit(req: Request, maxBytes: number): Promise<Request | Response> {
  if (req.method !== "POST") return req;
  const declared = req.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared.trim());
    if (Number.isFinite(length) && length > maxBytes) {
      await req.body?.cancel().catch(() => {});
      return json({ error: "payload_too_large", message: `request body exceeds ${maxBytes} bytes` }, 413);
    }
  }
  if (!req.body) return req;
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return json({ error: "payload_too_large", message: `request body exceeds ${maxBytes} bytes` }, 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const headers = new Headers(req.headers);
  headers.delete("transfer-encoding");
  headers.set("content-length", String(combined.byteLength));
  return new Request(req.url, { method: req.method, headers, body: combined, signal: req.signal });
}

async function route(req: Request, server: Server<AgentSocketData>): Promise<Response | undefined> {
  const url = new URL(req.url);
  const path = url.pathname;

  if (path === "/health") {
    return req.method === "GET" || req.method === "HEAD" ? json({ ok: true }) : json({ error: "method_not_allowed" }, 405);
  }

  if (path === "/ws/agent") return handleAgentUpgrade(req, server);

  // The peer address travels with the request: /internal/* refuses anything that is not loopback
  // and anything carrying a proxy header (AUD-M14).
  if (path.startsWith("/internal/")) return handleInternalRequest(req, url, server.requestIP(req)?.address ?? "");

  const oauthResponse = await handleOAuthRequest(req, url, server.requestIP(req)?.address ?? "unknown");
  if (oauthResponse) return oauthResponse;

  if (path === "/mcp") {
    const ctx = await authenticateBearer(req);
    if (!ctx) return unauthorizedResponse();
    // Enforce the 5 MiB cap strictly on /mcp even though Bun.serve admits 16 MiB for loopback
    // internal global skill/MCP write endpoints (AUD-V20-I01).
    const bounded = await enforceMcpBodyLimit(req, MAX_REQUEST_BODY_BYTES);
    if (bounded instanceof Response) return bounded;
    // Authenticated MCP calls can wait for AI review (60 s), human approval (up to 600 s), or
    // sandbox execution (up to 1800 s), and GET /mcp is an SSE stream. Bun's default 10 s HTTP
    // idleTimeout would otherwise tear down the socket mid-call and surface as an nginx 502.
    server.timeout(req, 0);
    return handleMcpRequest(bounded, ctx);
  }

  return json({ error: "not_found" }, 404);
}

async function fetchHandler(req: Request, server: Server<AgentSocketData>): Promise<Response | undefined> {
  try {
    return await route(req, server);
  } catch (err) {
    console.error("[relay] unhandled request error:", err instanceof Error ? err.stack ?? err.message : err);
    // Fail closed: never leak internals or half-answer a request.
    return json({ error: "internal_error" }, 500);
  }
}

export function startServer(): Server<AgentSocketData> {
  const server = Bun.serve<AgentSocketData>({
    port: PORT,
    hostname: HOST,
    maxRequestBodySize: MAX_SERVER_REQUEST_BODY_BYTES,
    // Covers loopback /internal/* calls (fs.browse 15 s, ai-review/test 30 s) without letting
    // unauthenticated requests hold sockets forever; authenticated /mcp clears its own timeout.
    idleTimeout: 60,
    // Bun allows returning undefined after a successful WebSocket upgrade; the SDK type does not.
    fetch: fetchHandler as (req: Request, server: Server<AgentSocketData>) => MaybePromise<Response>,
    websocket: {
      open(ws) {
        void handleAgentOpen(ws);
      },
      message(ws, message) {
        handleAgentMessage(ws, message);
      },
      close(ws) {
        void handleAgentClose(ws);
      },
      idleTimeout: 120,
      maxPayloadLength: 16 * 1024 * 1024,
    },
  });
  console.log(`[relay] listening on http://${HOST}:${server.port} (public: ${PUBLIC_BASE_URL})`);
  return server;
}

let shuttingDown = false;

/**
 * SIGINT/SIGTERM (AUD-H15d, AUD-V20-I06): tell every agent and close its socket, stop listening,
 * let the queued admin notifications land, drop the pool, exit 0. Guarded against re-entrancy so
 * repeated SIGINT + SIGTERM signals do not double-close resources.
 */
export async function shutdownRelay(server: Server<AgentSocketData>, signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log("[relay] " + signal + " received, shutting down");
  hub.shutdown();
  server.stop(true);
  await hub.flushEffects();
  await closePool().catch((err: unknown) => {
    console.error("[relay] closing the pool failed:", err instanceof Error ? err.message : err);
  });
  process.exit(0);
}

/** Wires both signals; exported so the shutdown path can be exercised without import.meta.main. */
export function installShutdownHandlers(server: Server<AgentSocketData>): void {
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => {
      void shutdownRelay(server, signal);
    });
  }
}

if (import.meta.main) {
  const production = process.env.NODE_ENV === "production";
  // Fail closed before listening: a published placeholder is a published HMAC key (AUD-H05).
  assertSecret("INTERNAL_API_SECRET", INTERNAL_API_SECRET);
  // An upstream AI reviewer key is a bearer credential: short is fine, unset or published is not.
  assertOptionalCredential("AI_REVIEW_API_KEY", AI_REVIEW_API_KEY);
  // OAuth discovery, resource binding and Origin/Host checks all derive from PUBLIC_BASE_URL (AUD-V15-L12).
  assertPublicBaseUrl(PUBLIC_BASE_URL, production);
  // Both deploy Dockerfiles set NODE_ENV=production; a dev boot may reuse a throwaway DSN.
  const databaseProblem = databaseUrlProblem(DATABASE_URL, production);
  if (databaseProblem !== null) throw new Error(databaseProblem);

  // Every socket died with the previous process: no row may still say online (AUD-H15d).
  const reset = await hub.resetStaleStatuses();
  if (reset > 0) console.log("[relay] reset " + reset + " workstation(s) to offline");

  // One-time idempotent migration of v1.x root-level global skills into the primary user's namespace.
  try {
    const primaryUserId = await findPrimaryUserId();
    if (primaryUserId) {
      const migrated = await migrateLegacyGlobalSkills(primaryUserId);
      if (migrated.migrated.length > 0) {
        console.log(`[relay] migrated ${migrated.migrated.length} legacy global skill(s) to primary user namespace`);
      }
    }
  } catch (err) {
    console.warn("[relay] legacy global skills migration skipped:", err instanceof Error ? err.message : err);
  }

  installShutdownHandlers(startServer());
}
