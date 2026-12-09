/** Entry point of the admin server and web console (keep raw port private; reverse-proxy HTTPS with /internal blocked). */
import { ADMIN_INTERNAL_EVENTS_PATH, closePool, resolveClientAddress } from "@ai-chat-workstation/shared";
import { handleApi } from "./api.ts";
import { bootstrapAdmin } from "./auth/bootstrap.ts";
import { adminEnv } from "./env.ts";
import { formatErrorSummary, json, jsonError } from "./http.ts";
import { handleInternalEvents } from "./internal/events.ts";
import { assertAdminSecrets } from "./secrets.ts";
import { serveStatic } from "./static.ts";

function isApiPath(pathname: string): boolean {
  return pathname === "/api" || pathname.startsWith("/api/");
}

/**
 * Resolves the client IP for `/api/*` rate-limiting buckets, honoring `X-Forwarded-For` only when
 * the raw socket peer is configured in `TRUSTED_PROXIES`. Never used for `/internal/events`.
 */
export function resolveApiClientIp(
  rawPeer: string,
  req: Request,
  trustedProxies: ReadonlySet<string> = adminEnv().trustedProxies,
): string {
  return resolveClientAddress(rawPeer, req.headers.get("x-forwarded-for"), trustedProxies);
}

async function route(
  req: Request,
  rawPeer: string,
  trustedProxies: ReadonlySet<string> = adminEnv().trustedProxies,
): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname === "/health") return json({ ok: true });
  // CRITICAL: /internal/events MUST always evaluate the raw socket peer and reject proxy headers.
  if (url.pathname === ADMIN_INTERNAL_EVENTS_PATH) return handleInternalEvents(req, rawPeer);
  if (isApiPath(url.pathname)) {
    const clientIp = resolveApiClientIp(rawPeer, req, trustedProxies);
    return handleApi(req, url, clientIp);
  }
  return serveStatic(req, url);
}

/** Hard ceiling matching the largest admin payload (multi-file global skill upload, AUD-V15-M15). */
export const MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024;

export function startServer(): ReturnType<typeof Bun.serve> {
  const config = adminEnv();
  return Bun.serve({
    port: config.port,
    hostname: config.host,
    maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
    // Covers slow relay-backed calls (fs.browse 15 s, test-ai-review 35 s); SSE streams below clear
    // their own timeout once authenticated so Bun's idle timer never drops /api/events.
    idleTimeout: 120,
    async fetch(req, server) {
      const rawPeer = server.requestIP(req)?.address ?? "unknown";
      try {
        const res = await route(req, rawPeer, config.trustedProxies);
        if (res.headers.get("content-type")?.startsWith("text/event-stream")) {
          server.timeout(req, 0);
        }
        return res;
      } catch (err) {
        let routePath = "unknown";
        try {
          routePath = new URL(req.url).pathname;
        } catch {
          routePath = req.url.slice(0, 128);
        }
        console.error(`[admin] unhandled request error ${formatErrorSummary(err, { method: req.method, route: routePath })}`);
        return jsonError(500, "internal_error", "unexpected server error");
      }
    },
    error(err) {
      console.error(`[admin] server error ${formatErrorSummary(err)}`);
      return jsonError(500, "internal_error", "unexpected server error");
    },
  });
}

if (import.meta.main) {
  // Fail closed before serving or bootstrapping: a published placeholder is a published HMAC key,
  // and a missing or placeholder DATABASE_URL can never reach MySQL (AUD-H05).
  const config = adminEnv();
  assertAdminSecrets(config);
  await bootstrapAdmin().catch((err: unknown) =>
    console.warn(`[admin] admin bootstrap failed ${formatErrorSummary(err, { route: "bootstrap" })}`),
  );

  const server = startServer();
  const baseUrl = config.adminBaseUrl.replace(/\/+$/, "");
  const bannerDetail = baseUrl.toLowerCase().startsWith("https://")
    ? `baseUrl=${baseUrl} (reverse-proxied HTTPS; keep raw port private and block /internal)`
    : `baseUrl=${baseUrl} (local / private network)`;
  console.log(`[admin] listening on http://${server.hostname}:${server.port} (${bannerDetail})`);

  const shutdown = async (): Promise<void> => {
    server.stop(true);
    await closePool().catch(() => undefined);
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
