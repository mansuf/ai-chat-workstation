/** REST surface under /api: one auth+CSRF gate in front of the route table. */
import { McpValidationError, PathScopeError } from "@ai-chat-workstation/shared";
import { ApiError, Router, authed, formatErrorSummary, jsonError, type Ctx } from "./http.ts";
import { adminStatusForRelayError } from "./helpers.ts";
import { authenticateRequest } from "./auth/middleware.ts";
import { SemaphoreBusyError } from "./auth/password.ts";
import { RelayError } from "./relay-client.ts";
import { hub } from "./realtime/hub.ts";
import * as authRoutes from "./routes/auth.ts";
import * as workstationRoutes from "./routes/workstations.ts";
import * as oauthRoutes from "./routes/oauth-clients.ts";
import * as historyRoutes from "./routes/history.ts";
import * as settingsRoutes from "./routes/settings.ts";
import * as approvalRoutes from "./routes/approvals.ts";
import * as processRoutes from "./routes/processes.ts";
import * as skillRoutes from "./routes/skills.ts";
import * as mcpRoutes from "./routes/mcps.ts";

function buildRouter(): Router {
  return new Router()
    .get("/api/auth/config", authRoutes.authConfig)
    .get("/api/public/bootstrap", authRoutes.publicBootstrap)
    .post("/api/auth/login", authRoutes.login)
    .post("/api/auth/register", authRoutes.register)
    .post("/api/auth/logout", authRoutes.logout)
    .get("/api/auth/me", authRoutes.me)
    .post("/api/auth/password", authRoutes.changePassword)
    .post("/api/auth/account/delete", authRoutes.deleteAccount)
    .get("/api/workstations", workstationRoutes.listWorkstations)
    .post("/api/workstations", workstationRoutes.createWorkstation)
    .patch("/api/workstations/:id", workstationRoutes.updateWorkstation)
    .delete("/api/workstations/:id", workstationRoutes.deleteWorkstation)
    .post("/api/workstations/:id/rotate-token", workstationRoutes.rotateAgentToken)
    .post("/api/workstations/:id/default", workstationRoutes.setDefaultWorkstation)
    // Explicit retry for a config the agent did not take (v1.5.0 Item 7); same status as PATCH's `sync`.
    .post("/api/workstations/:id/sync-config", workstationRoutes.syncWorkstationConfig)
    .get("/api/workstations/:id/browse", workstationRoutes.browseWorkstation)
    // Background jobs are owned by the relay's live registry, not by this database, so every one of
    // these is a pass-through that reports the relay's answer (v1.5.0 Item 4).
    .get("/api/workstations/:id/processes", processRoutes.listWorkstationProcesses)
    .get("/api/workstations/:id/processes/:procId", processRoutes.getProcessStatus)
    .post("/api/workstations/:id/processes/:procId/stop", processRoutes.stopProcess)
    .post("/api/workstations/:id/processes/:procId/kill", processRoutes.killProcess)
    .get("/api/processes", processRoutes.listAllProcesses)
    // These are the relay host's global library, not any agent's local skills (v1.5.0 Item 5).
    .get("/api/skills/global", skillRoutes.listGlobalSkills)
    .post("/api/skills/global", skillRoutes.createGlobalSkill)
    .get("/api/skills/global/:name", skillRoutes.getGlobalSkill)
    .put("/api/skills/global/:name", skillRoutes.updateGlobalSkill)
    .delete("/api/skills/global/:name", skillRoutes.deleteGlobalSkill)
    // Per-user Global MCP server definitions on the relay (executed strictly on PC-Agent, never on the relay).
    .get("/api/mcps/global", mcpRoutes.listGlobalMcps)
    .post("/api/mcps/global", mcpRoutes.createGlobalMcp)
    .get("/api/mcps/global/:name", mcpRoutes.getGlobalMcp)
    .put("/api/mcps/global/:name", mcpRoutes.updateGlobalMcp)
    .delete("/api/mcps/global/:name", mcpRoutes.deleteGlobalMcp)
    .get("/api/approvals/pending", approvalRoutes.listPendingApprovals)
    .post("/api/approvals/:id/decision", approvalRoutes.decideApproval)
    .get("/api/oauth-clients", oauthRoutes.listClients)
    .post("/api/oauth-clients", oauthRoutes.createClient)
    .patch("/api/oauth-clients/:id", oauthRoutes.updateClient)
    .delete("/api/oauth-clients/:id", oauthRoutes.deleteClient)
    .post("/api/oauth-clients/:id/rotate-secret", oauthRoutes.rotateClientSecret)
    .get("/api/history", historyRoutes.listHistory)
    .get("/api/history/:id", historyRoutes.getHistoryEntry)
    .get("/api/settings", settingsRoutes.readSettings)
    .put("/api/settings", settingsRoutes.replaceSettings)
    .post("/api/settings/test-ai-review", settingsRoutes.testAiReview)
    .post("/api/settings/test-9router", settingsRoutes.testAiReview)
    // The stream is bound to the session that opened it, so logout or natural expiry ends it (AUD-M02, AUD-V20-L16).
    .get("/api/events", async (ctx) => {
      const session = authed(ctx);
      return hub.stream(ctx.req, {
        sessionId: session.sessionId,
        userId: session.userId,
        expiresAt: session.expiresAt,
      });
    });
}

const router = buildRouter();

export async function handleApi(req: Request, url: URL, ip: string): Promise<Response> {
  const match = router.match(req.method, url.pathname);
  if (!match) return jsonError(404, "not_found", `no route for ${req.method} ${url.pathname}`);
  if ("allow" in match) return jsonError(405, "method_not_allowed", `allowed methods: ${match.allow.join(", ")}`);

  const ctx: Ctx = { req, url, params: match.params, session: null, ip };
  try {
    ctx.session = await authenticateRequest(req, url.pathname);
    return await match.handler(ctx);
  } catch (err) {
    return toErrorResponse(err, { method: req.method, route: url.pathname });
  }
}

function toErrorResponse(err: unknown, context?: { method?: string; route?: string }): Response {
  if (err instanceof ApiError) return jsonError(err.status, err.code, err.message, err.headers);
  if (err instanceof SemaphoreBusyError) {
    return jsonError(503, "auth_busy", err.message, { "retry-after": "1" });
  }
  if (err instanceof RelayError) return jsonError(adminStatusForRelayError(err.status), err.code, err.message);
  if (err instanceof PathScopeError) return jsonError(422, err.code, err.message);
  if (err instanceof McpValidationError) return jsonError(422, err.code, err.message);
  console.error(`[admin] unhandled api error ${formatErrorSummary(err, context)}`);
  return jsonError(500, "internal_error", "unexpected server error");
}
