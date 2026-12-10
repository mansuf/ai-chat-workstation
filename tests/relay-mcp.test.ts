/**
 * AUD-H13 / AUD-H16 / AUD-M12 / AUD-M18: the session id the SDK assigns during initialize is what
 * the audit row records, a POST that never initialized leaves nothing open, DELETE only tears down
 * a session the SDK really closed, and /mcp refuses a foreign Origin/Host. AUD-L12 revocation
 * closes that client's live sessions. The transport is driven in-process; there is no listener.
 *
 * AUD-NEW-H01: add_skill / update_skill / remove_skill run through the permission gate and write
 * exactly one history row per attempt (refusals included), while list_skills / read_skill stay
 * ungated. AUD-NEW-M06: get_workspace_info reports the shell the agent resolved, and omits the key
 * when the hub does not know it.
 */
import { afterAll, afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type {
  AgentConfig,
  AgentRpcMethod,
  AiReviewResult,
  EffectiveUserSettings,
  ExecuteCodeResult,
  RelayToAgent,
  ResolvedShell,
  SkillSummary,
  SystemSettings,
  UserStorageLimits,
  Workstation,
} from "@ai-chat-workstation/shared";
import { computeMcpContentHash, DEFAULT_USER_STORAGE_LIMITS, normalizeAiReviewPolicy } from "@ai-chat-workstation/shared";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { HistoryInsert } from "../packages/mcp-relay/src/db/history.repo.ts";
import type { TokenRow } from "../packages/mcp-relay/src/db/oauth.repo.ts";
import type { SettingsRowReader } from "../packages/mcp-relay/src/db/settings.repo.ts";
import type { ApprovalDeps, ApprovalOutcome, ApprovalRequestInput } from "../packages/mcp-relay/src/pipeline/approvals.ts";
import type { AiReviewDeps, ReviewInput } from "../packages/mcp-relay/src/pipeline/ai-review.ts";
import {
  DEFAULT_LOCAL_SKILLS_ROOT,
  GLOBAL_SKILLS_DESTINATION,
  MAX_SKILL_REVIEW_BYTES,
} from "../packages/mcp-relay/src/pipeline/skills-gate.ts";
import { internalHeaders, RELAY_INTERNAL_PATHS } from "@ai-chat-workstation/shared";
import { hub } from "../packages/mcp-relay/src/agent/hub.ts";
import { INTERNAL_API_SECRET } from "../packages/mcp-relay/src/env.ts";
import { handleInternalRequest } from "../packages/mcp-relay/src/internal/routes.ts";
import {
  admitClientSessionWithinCaps,
  admitTenantSessionWithinCaps,
  closeOnDelete,
  closeSessionsForClient,
  createSessionPair,
  disposeUninitialized,
  handleMcpRequest,
  PER_CLIENT_SESSION_LIMIT,
  PER_USER_SESSION_LIMIT,
  requestRejection,
  SESSION_LIMIT,
} from "../packages/mcp-relay/src/mcp/transport.ts";
import { activeProcesses, registerTools, type SessionIdSource } from "../packages/mcp-relay/src/mcp/tools.ts";
import { sha256Hex } from "../packages/mcp-relay/src/oauth/hashing.ts";
import type { AccessContext } from "../packages/mcp-relay/src/oauth/middleware.ts";
import { MAX_EXECUTE_CODE_BYTES, type ExecuteContext } from "../packages/mcp-relay/src/pipeline/execute.ts";
import { addGlobalMcp, loadGlobalMcpBundle, removeGlobalMcp, updateGlobalMcp } from "../packages/mcp-relay/src/mcps/store.ts";
import { TEST_GLOBAL_MCPS_DIR, TEST_GLOBAL_SKILLS_DIR } from "./setup-env.ts";

const PUBLIC_BASE = "https://relay.example.com";
const TEST_OWNER_ID = "11111111-1111-4111-8111-111111111111";
const USER_GLOBAL_SKILLS_DIR = path.join(TEST_GLOBAL_SKILLS_DIR, TEST_OWNER_ID);

function accessContext(clientId = "client-1", ownerUserId = TEST_OWNER_ID): AccessContext {
  return {
    token: "test-token",
    clientId,
    userId: ownerUserId,
    ownerUserId,
    tokenId: "token-1",
    scope: "mcp",
    scopes: ["mcp"],
    expiresAt: null,
  };
}

function initializeRequest(): Request {
  return new Request("http://127.0.0.1:8120/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "relay-test", version: "1.0.0" },
      },
    }),
  });
}

const OK_RESULT: ExecuteCodeResult = {
  executionId: "exec-1",
  exitStatus: "ok",
  stdoutText: "",
  returnValueJson: null,
  stderrText: "",
  durationMs: 1,
  toolCalls: [],
  reviewStatus: "approved",
  aiReview: null,
};

type ToolHandler = (args: Record<string, unknown>) => Promise<{ isError?: boolean }>;
interface ToolSchema {
  safeParse(value: unknown): { success: boolean };
}
interface ToolConfig {
  inputSchema: Record<string, ToolSchema>;
}

/** Stands in for the McpServer so the registered tool surface can be exercised without a protocol. */
function toolDouble(): { server: McpServer; handlers: Map<string, ToolHandler>; configs: Map<string, ToolConfig> } {
  const handlers = new Map<string, ToolHandler>();
  const configs = new Map<string, ToolConfig>();
  const double = {
    registerTool: (name: string, config: ToolConfig, handler: ToolHandler): void => {
      configs.set(name, config);
      handlers.set(name, handler);
    },
  };
  return { server: double as unknown as McpServer, handlers, configs };
}

describe("Origin and Host validation on /mcp (AUD-H16)", () => {
  test("the relay's own Origin and public Host pass", () => {
    expect(requestRejection(new Headers({ origin: PUBLIC_BASE, host: "relay.example.com" }), PUBLIC_BASE)).toBeNull();
    expect(
      requestRejection(new Headers({ origin: "https://relay.example.com", host: "relay.example.com:443" }), PUBLIC_BASE),
    ).toBeNull();
  });

  test("a foreign Origin is refused, including the opaque null Origin", () => {
    expect(
      requestRejection(new Headers({ origin: "https://evil.example.com", host: "relay.example.com" }), PUBLIC_BASE),
    ).toBe("origin not allowed");
    expect(requestRejection(new Headers({ origin: "null" }), PUBLIC_BASE)).toBe("origin not allowed");
  });

  test("another port on the public host is another Origin", () => {
    expect(requestRejection(new Headers({ origin: "https://relay.example.com:8443" }), PUBLIC_BASE)).toBe(
      "origin not allowed",
    );
  });

  test("a missing Origin is a non-browser MCP client and is allowed", () => {
    expect(requestRejection(new Headers(), PUBLIC_BASE)).toBeNull();
    expect(requestRejection(new Headers({ host: "127.0.0.1:8120" }), PUBLIC_BASE)).toBeNull();
    expect(requestRejection(new Headers({ host: "localhost:3000" }), PUBLIC_BASE)).toBeNull();
    expect(requestRejection(new Headers({ host: "[::1]:8120" }), PUBLIC_BASE)).toBeNull();
  });

  test("a foreign Host is refused even without an Origin", () => {
    expect(requestRejection(new Headers({ host: "evil.example.com" }), PUBLIC_BASE)).toBe("host not allowed");
  });

  test("a loopback public base accepts its own Origin and rejects a different port", () => {
    const base = "http://127.0.0.1:8120";
    expect(requestRejection(new Headers({ origin: base, host: "127.0.0.1:8120" }), base)).toBeNull();
    expect(requestRejection(new Headers({ origin: "http://127.0.0.1:9999" }), base)).toBe("origin not allowed");
  });
});

describe("a POST that never initialized is disposed (AUD-H13)", () => {
  test("closes the transport and the server when no session was assigned", async () => {
    const closed = { transport: 0, server: 0 };
    const transport = {
      close: async (): Promise<void> => {
        closed.transport += 1;
      },
    };
    const server = {
      close: async (): Promise<void> => {
        closed.server += 1;
      },
    };
    expect(await disposeUninitialized(transport, server)).toBe(true);
    expect(closed).toEqual({ transport: 1, server: 1 });
  });

  test("leaves an initialized session alone", async () => {
    const closed = { transport: 0, server: 0 };
    const transport = {
      sessionId: "session-1",
      close: async (): Promise<void> => {
        closed.transport += 1;
      },
    };
    const server = {
      close: async (): Promise<void> => {
        closed.server += 1;
      },
    };
    expect(await disposeUninitialized(transport, server)).toBe(false);
    expect(closed).toEqual({ transport: 0, server: 0 });
  });
});

describe("DELETE only tears down what the SDK closed (AUD-M18)", () => {
  test("a rejected DELETE keeps the session and its slot", async () => {
    let closes = 0;
    const close = async (): Promise<void> => {
      closes += 1;
    };
    expect(await closeOnDelete(new Response(null, { status: 400 }), close)).toBe(false);
    expect(closes).toBe(0);
    expect(await closeOnDelete(new Response(null, { status: 404 }), close)).toBe(false);
    expect(closes).toBe(0);
  });

  test("a successful DELETE closes the McpServer the SDK leaves open", async () => {
    let closes = 0;
    const close = async (): Promise<void> => {
      closes += 1;
    };
    expect(await closeOnDelete(new Response(null, { status: 200 }), close)).toBe(true);
    expect(closes).toBe(1);
  });
});

describe("the transport session id reaches the tools (AUD-H13)", () => {
  test("onsessioninitialized fills the id the tools resolve before initialize finishes", async () => {
    const initialized: string[] = [];
    const pair = createSessionPair(accessContext(), {
      onInitialized: (sessionId) => {
        initialized.push(sessionId);
      },
      onClosed: () => {},
    });
    expect(pair.sessionId()).toBeNull();
    await pair.server.connect(pair.transport);
    try {
      const response = await pair.transport.handleRequest(initializeRequest());
      expect(response.status).toBe(200);
      // The hook ran before the response was written, so the client cannot call a tool first.
      expect(initialized).toHaveLength(1);
      expect(pair.sessionId()).toBe(initialized[0]);
      expect(pair.sessionId()).toBe(pair.transport.sessionId ?? null);
      expect(await response.text()).toContain("ai-chat-workstation");
    } finally {
      await pair.transport.close();
      await pair.server.close();
    }
  });
});

describe("handleMcpRequest keeps the checks ahead of session handling", () => {
  test("a foreign Origin is answered with a JSON-RPC 403 and no session (AUD-H16)", async () => {
    const request = initializeRequest();
    const withOrigin = new Request(request.url, {
      method: "POST",
      headers: { ...Object.fromEntries(request.headers), origin: "https://evil.example.com" },
      body: await request.text(),
    });
    const response = await handleMcpRequest(withOrigin, accessContext());
    expect(response.status).toBe(403);
    expect(response.headers.get("mcp-session-id")).toBeNull();
    const body = (await response.json()) as { jsonrpc: string; error: { message: string } };
    expect(body.jsonrpc).toBe("2.0");
    expect(body.error.message).toBe("origin not allowed");
  });

  test("a POST that is not initialize answers the SDK error and leaves no session (AUD-H13)", async () => {
    const response = await handleMcpRequest(
      new Request("http://127.0.0.1:8120/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      }),
      accessContext(),
    );
    expect(response.status).toBe(400);
    expect(response.headers.get("mcp-session-id")).toBeNull();
    // The SDK rejects any non-initialize request on a transport that never initialized; the relay
    // must dispose both halves on the way out (the finally in createSession).
    const body = (await response.json()) as { error: { message: string } };
    expect(body.error.message).toContain("not initialized");
  });

  test("a successful DELETE ends the session and a repeat DELETE is 404 (AUD-M18)", async () => {
    const initialized = await handleMcpRequest(initializeRequest(), accessContext());
    expect(initialized.status).toBe(200);
    await initialized.text();
    const sessionId = initialized.headers.get("mcp-session-id");
    if (!sessionId) throw new Error("initialize returned no session id");

    const del = (): Promise<Response> =>
      handleMcpRequest(
        new Request("http://127.0.0.1:8120/mcp", { method: "DELETE", headers: { "mcp-session-id": sessionId } }),
        accessContext(),
      );
    expect((await del()).status).toBe(200);
    expect((await del()).status).toBe(404);
  });
});

function deleteRequest(sessionId: string): Request {
  return new Request("http://127.0.0.1:8120/mcp", { method: "DELETE", headers: { "mcp-session-id": sessionId } });
}

/** Opens a session through the real handler, so the registry the feature reads is the real one. */
async function openSession(ctx: AccessContext): Promise<string> {
  const response = await handleMcpRequest(initializeRequest(), ctx);
  const sessionId = response.headers.get("mcp-session-id");
  await response.text();
  if (!sessionId) throw new Error(`initialize returned no session id (${response.status})`);
  return sessionId;
}

describe("revoking a client's tokens closes its MCP sessions (AUD-L12)", () => {
  test("ends only that client's sessions and reports the count", async () => {
    const revoked = accessContext("client-revoked");
    const other = accessContext("client-other");
    const revokedFirst = await openSession(revoked);
    await openSession(revoked);
    const survivor = await openSession(other);

    expect(closeSessionsForClient("client-revoked")).toBe(2);
    // Gone from the registry: the peer's next request is a 404, not a stream on a dead grant.
    expect((await handleMcpRequest(deleteRequest(revokedFirst), revoked)).status).toBe(404);
    expect((await handleMcpRequest(deleteRequest(survivor), other)).status).toBe(200);
  });

  test("a second call for the same client closes nothing", async () => {
    const ctx = accessContext("client-twice");
    await openSession(ctx);
    expect(closeSessionsForClient("client-twice")).toBe(1);
    expect(closeSessionsForClient("client-twice")).toBe(0);
  });

  test("closed sessions free their cap slot and full global cap returns 503 without evicting other tenants (AUD-V20-M03)", async () => {
    expect(PER_USER_SESSION_LIMIT).toBe(16);
    const canaryOwner = "00000000-0000-4000-8000-000000000001";
    const canaryCtx = accessContext("client-canary", canaryOwner);
    const canary = await openSession(canaryCtx);
    // Spread across distinct owners and clients so each stays within PER_USER_SESSION_LIMIT and
    // PER_CLIENT_SESSION_LIMIT while genuinely filling the global SESSION_LIMIT registry.
    const fillClients: string[] = [];
    const needed = SESSION_LIMIT - 1;
    let opened = 0;
    const perTenantCap = Math.min(PER_CLIENT_SESSION_LIMIT, PER_USER_SESSION_LIMIT);
    for (let group = 0; opened < needed; group += 1) {
      const id = `client-fill-${group}`;
      const ownerId = `00000000-0000-4000-8000-${String(group + 10).padStart(12, "0")}`;
      fillClients.push(id);
      const ctx = accessContext(id, ownerId);
      const count = Math.min(perTenantCap, needed - opened);
      for (let i = 0; i < count; i += 1) {
        await openSession(ctx);
        opened += 1;
      }
    }
    // Registry is now at SESSION_LIMIT across distinct tenants: a new tenant must get 503 instead of
    // evicting canary's active session.
    const overflowCtx = accessContext("client-overflow", "00000000-0000-4000-8000-000000009999");
    const overflowRes = await handleMcpRequest(initializeRequest(), overflowCtx);
    expect(overflowRes.status).toBe(503);
    expect(overflowRes.headers.get("retry-after")).toBe("5");

    // Closing the fill clients frees those slots so a fresh tenant is admitted while canary stays alive.
    const totalClosed = fillClients.reduce((sum, id) => sum + closeSessionsForClient(id), 0);
    expect(totalClosed).toBe(SESSION_LIMIT - 1);
    await openSession(accessContext("client-after", "00000000-0000-4000-8000-000000008888"));
    expect((await handleMcpRequest(deleteRequest(canary), canaryCtx)).status).toBe(200);
    expect(closeSessionsForClient("client-after")).toBe(1);
  });

  test("per-client and per-user session caps isolate noisy tenants without evicting another user (AUD-V15-L09 / AUD-V20-M03)", async () => {
    expect(PER_CLIENT_SESSION_LIMIT).toBe(16);
    expect(PER_USER_SESSION_LIMIT).toBe(16);
    const victimCtx = accessContext("client-victim-iso", "22222222-2222-4222-8222-222222222221");
    const noisyCtx = accessContext("client-noisy-iso", "22222222-2222-4222-8222-222222222222");

    const victim = await openSession(victimCtx);
    const noisyIds: string[] = [];
    for (let i = 0; i < PER_CLIENT_SESSION_LIMIT + 4; i += 1) {
      noisyIds.push(await openSession(noisyCtx));
    }

    // Noisy client's own 4 oldest sessions were evicted while its newest PER_CLIENT_SESSION_LIMIT survive.
    for (const stale of noisyIds.slice(0, 4)) {
      expect((await handleMcpRequest(deleteRequest(stale), noisyCtx)).status).toBe(404);
    }
    expect(closeSessionsForClient("client-noisy-iso")).toBe(PER_CLIENT_SESSION_LIMIT);
    // Victim's session was never touched by the noisy tenant.
    expect((await handleMcpRequest(deleteRequest(victim), victimCtx)).status).toBe(200);

    // Pure cap helper: enforces per-user and per-client isolation and refuses cross-tenant eviction at global cap.
    const map = new Map<string, { clientId: string; ownerUserId: string; lastSeen: number }>();
    const evicted: string[] = [];
    const dispose = (id: string) => evicted.push(id);
    const limits = { globalLimit: 4, perClientLimit: 2, perUserLimit: 2, idleMs: 60_000, now: 100 };
    expect(
      admitTenantSessionWithinCaps(map, limits, "a1", { clientId: "a", ownerUserId: "u1", lastSeen: 91 }, dispose),
    ).toBe(true);
    expect(
      admitTenantSessionWithinCaps(map, limits, "b1", { clientId: "b", ownerUserId: "u2", lastSeen: 92 }, dispose),
    ).toBe(true);
    expect(
      admitTenantSessionWithinCaps(map, limits, "b2", { clientId: "b", ownerUserId: "u2", lastSeen: 93 }, dispose),
    ).toBe(true);
    // Client b hits its per-client cap (2): b1 is evicted, NOT a1 (even though a1 is older!).
    expect(
      admitTenantSessionWithinCaps(map, limits, "b3", { clientId: "b", ownerUserId: "u2", lastSeen: 94 }, dispose),
    ).toBe(true);
    expect(evicted).toEqual(["b1"]);
    expect(map.has("a1")).toBe(true);
    expect(map.has("b2")).toBe(true);
    expect(map.has("b3")).toBe(true);

    // Global cap full with other users' active sessions: a new user is rejected (false) instead of evicting them.
    expect(
      admitTenantSessionWithinCaps(map, limits, "c1", { clientId: "c", ownerUserId: "u3", lastSeen: 95 }, dispose),
    ).toBe(true);
    expect(
      admitTenantSessionWithinCaps(map, limits, "d1", { clientId: "d", ownerUserId: "u4", lastSeen: 96 }, dispose),
    ).toBe(false);
    expect(map.has("a1")).toBe(true);
    expect(map.has("d1")).toBe(false);

    // Legacy wrapper remains exported and preserves per-client isolation.
    const legacyMap = new Map<string, { clientId: string; lastSeen: number }>();
    admitClientSessionWithinCaps(legacyMap, 4, 2, "x1", { clientId: "x", lastSeen: 91 }, () => {});
    expect(legacyMap.has("x1")).toBe(true);
  });
});

describe("execute_code records the session id it was called under (AUD-H13)", () => {
  test("the id is read per call, and a sessionless call records null", async () => {
    const { server, handlers } = toolDouble();
    const seen: ExecuteContext[] = [];
    let sessionId: string | null = null;
    const source: SessionIdSource = () => sessionId;
    registerTools(server, accessContext(), source, async (_args, execCtx) => {
      seen.push(execCtx);
      return OK_RESULT;
    });
    const call = handlers.get("execute_code");
    if (!call) throw new Error("execute_code was not registered");

    await call({ code: "return 1", description: "probe" });
    sessionId = "session-42";
    await call({ code: "return 1", description: "probe" });

    expect(seen.map((execCtx) => execCtx.mcpSessionId)).toEqual([null, "session-42"]);
    expect(seen.map((execCtx) => execCtx.oauthClientId)).toEqual(["client-1", "client-1"]);
  });
});

describe("get_workspace_info lists only the caller's jobs (invariant 11)", () => {
  test("sends the authenticated client id as the proc.list owner", async () => {
    const calls: Array<{ workstationId: string; method: AgentRpcMethod; params: unknown; timeoutMs: number }> = [];
    const source = {
      async rpc(workstationId: string, method: AgentRpcMethod, params: unknown, timeoutMs: number): Promise<unknown> {
        calls.push({ workstationId, method, params, timeoutMs });
        return { procs: [{ procId: "job-1" }] };
      },
    };

    const procs = await activeProcesses("ws-1", "client-1", source);

    expect(procs).toEqual([{ procId: "job-1" }]);
    expect(calls).toHaveLength(1);
    expect(calls[0].workstationId).toBe("ws-1");
    expect(calls[0].method).toBe("proc.list");
    // The owner comes from the token, never from the tool input.
    expect(calls[0].params).toEqual({ ownerId: "client-1" });
    expect(calls[0].timeoutMs).toBe(5_000);
  });

  test("fails closed to an empty list when the agent is unreachable", async () => {
    const source = {
      async rpc(): Promise<unknown> {
        throw new Error("workstation is offline");
      },
    };

    expect(await activeProcesses("ws-1", "client-1", source)).toEqual([]);
  });
});

describe("the execute_code schema bounds workstationId (AUD-M12)", () => {
  test("an over-long id is rejected at the tool boundary, a UUID and an omission are not", () => {
    const { server, configs } = toolDouble();
    registerTools(server, accessContext(), () => null);
    const config = configs.get("execute_code");
    if (!config) throw new Error("execute_code was not registered");
    const workstationId = config.inputSchema.workstationId;

    expect(workstationId.safeParse("x".repeat(37)).success).toBe(false);
    expect(workstationId.safeParse("").success).toBe(false);
    expect(workstationId.safeParse("0b9c4f2e-1c3d-4a5b-8c7d-9e0f1a2b3c4d").success).toBe(true);
    expect(workstationId.safeParse(undefined).success).toBe(true);
  });
});

/* --------------------------------------------------------------------------------------------------
 * v1.3.0 skills tools (REVISION_PLAN §4). Two seams, both measured on bun 1.4.4: `hub` is a plain
 * exported singleton, so its methods are shadowed per test and restored in afterEach (the object is
 * shared with every other test file in the run); the repo is imported statically by tools.ts, so it
 * is replaced once by a module mock that delegates to the real module unless the holder says so.
 * ----------------------------------------------------------------------------------------------- */

const WS_ID = "00000000-0000-4000-8000-000000000001";
/** Local paths are opaque strings to the relay: the agent owns them, only the row is forwarded. */
const SKILLS_DIR = "C:\\projects\\app\\.skills";
const OUTSIDE_DIR = "D:\\outside";

type RpcCall = { workstationId: string; method: AgentRpcMethod; params: Record<string, unknown>; timeoutMs: number };
type SendCall = { workstationId: string; frame: RelayToAgent };

/** Captured before any test shadows them: `hub` is the one instance the whole run shares. */
const realHub = {
  isOnline: hub.isOnline,
  rpc: hub.rpc,
  send: hub.send,
  listLive: hub.listLive,
  // get_workspace_info reads the resolved shell through it (AUD-NEW-M06), so it is one more seam.
  get: hub.get,
};

/** The whole DTO: tests/ is in no tsconfig, so a wrong field name would only fail at runtime. */
function fakeWorkstation(overrides: Partial<Workstation> = {}): Workstation {
  return {
    id: WS_ID,
    ownerUserId: TEST_OWNER_ID,
    name: "workstation-b",
    hostname: "workstation-b",
    osPlatform: "win32",
    arch: "x64",
    agentVersion: "2.0.0",
    status: "online",
    lastSeenAt: "2026-12-04T03:00:00.000Z",
    activeFolder: "C:\\projects\\app",
    allowedDirectories: ["C:\\projects"],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "git-bash" },
    permissionMode: "request_review",
    fullAccessAcknowledgedAt: null,
    isDefault: true,
    createdAt: "2026-12-01T00:00:00.000Z",
    updatedAt: "2026-12-04T03:00:00.000Z",
    ...overrides,
  };
}

/** The AgentConfig §4 sends down with every skills.* call: a projection of the freshly read row. */
function agentConfigOf(workstation: Workstation): AgentConfig {
  return {
    id: workstation.id,
    activeFolder: workstation.activeFolder,
    allowedDirectories: workstation.allowedDirectories,
    localSkillsDirs: workstation.localSkillsDirs,
    localMcpsDirs: workstation.localMcpsDirs,
    blockedCommands: workstation.blockedCommands,
    blockedCommandsEnabled: workstation.blockedCommandsEnabled,
    directoryScopeEnabled: workstation.directoryScopeEnabled !== false,
    symlinkGuardEnabled: workstation.symlinkGuardEnabled !== false,
    secretFileFilterEnabled: workstation.secretFileFilterEnabled !== false,
    childEnvSanitizationEnabled: workstation.childEnvSanitizationEnabled !== false,
    shellPreference: workstation.shellPreference,
    permissionMode: workstation.permissionMode,
  };
}

/** What the agent answers with: its own summary and its own path. */
function localSkill(slug: string, overrides: Partial<SkillSummary> = {}): SkillSummary {
  return {
    name: slug,
    scope: "local",
    description: "Local skill fixture",
    tags: ["local"],
    version: "0.1.0",
    path: SKILLS_DIR + "\\" + slug,
    files: ["SKILL.md"],
    workstationId: WS_ID,
    updatedAt: "2026-12-04T03:20:00.000Z",
    ...overrides,
  };
}

type RepoCall = {
  fn: "getWorkstation" | "getDefaultWorkstation" | "addWorkstationLocalSkillsDir";
  workstationId?: string;
  arg?: string;
};

/**
 * The skills gate's seams (AUD-NEW-H01). skills-gate.ts resolves its default ports at call time, so a
 * mock.module installed after the static imports still reaches it; every one of the five is replaced
 * here, because a single real default would hit MySQL, open an approval row or call the reviewer.
 * Each mock delegates back to the real module while `gateActive` is false, so a mock left
 * installed at the end of this file cannot answer for another test file in the same run.
 */
interface GateState {
  /** The fleet listWorkstations answers; also what getWorkstation re-reads by id. */
  rows: Workstation[];
  approval: ApprovalOutcome;
  review: AiReviewResult;
  approvalInputs: ApprovalRequestInput[];
  settings: SystemSettings;
  storageLimits: UserStorageLimits;
  history: HistoryInsert[];
  historyThrows: Error | null;
  /** Token returned by post-gate getTokenByHash verification (AUD-V15-M06). */
  tokenRow: TokenRow | null | ((tokenHash: string) => TokenRow | null);
  /** Optional hook run inside requestApproval before resolving (e.g. mid-approval drift tests). */
  onApproval?: (input: ApprovalRequestInput) => void | Promise<void>;
}

function activeTokenRow(overrides: Partial<TokenRow> = {}): TokenRow {
  return {
    id: "token-1",
    tokenHash: sha256Hex("test-token"),
    tokenType: "access",
    clientId: "client-1",
    userId: TEST_OWNER_ID,
    clientOwnerUserId: TEST_OWNER_ID,
    scope: "mcp",
    resource: "https://relay.test/mcp",
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    revokedAt: null,
    parentTokenId: null,
    clientActive: true,
    userActive: true,
    ...overrides,
  };
}

function gateState(): GateState {
  return {
    rows: [],
    approval: { approvalId: "approval-1", status: "approved", decidedBy: null, decidedVia: null, reason: null },
    review: { decision: "approve", risk: "low", reason: "reads only markdown" },
    approvalInputs: [],
    settings: realDefaultSettings(),
    storageLimits: {
      globalSkills: { ...DEFAULT_USER_STORAGE_LIMITS.globalSkills },
      globalMcps: { ...DEFAULT_USER_STORAGE_LIMITS.globalMcps },
    },
    history: [],
    historyThrows: null,
    tokenRow: activeTokenRow(),
  };
}

const realApprovals = await import("../packages/mcp-relay/src/pipeline/approvals.ts");
const realReview = await import("../packages/mcp-relay/src/pipeline/ai-review.ts");
const realHistory = await import("../packages/mcp-relay/src/db/history.repo.ts");
const realSettings = await import("../packages/mcp-relay/src/db/settings.repo.ts");
const realOAuthRepo = await import("../packages/mcp-relay/src/db/oauth.repo.ts");

/**
 * The original function values, captured before any mock.module replaces the module record. A module
 * namespace stays live, so reading reviewCode off the namespace from inside the mock would call the
 * mock again - measured: RangeError: Maximum call stack size exceeded in another file's AI test.
 */
const realRequestApproval = realApprovals.requestApproval;
const realReviewCode = realReview.reviewCode;
const realInsertHistory = realHistory.insertHistory;
const realGetSettings = realSettings.getSettings;
const realGetEffectiveSettingsForUser = realSettings.getEffectiveSettingsForUser;
const realDefaultSettings = realSettings.defaultSettings;
const realGetTokenByHash = realOAuthRepo.getTokenByHash;

let gate = gateState();
/** True only while a test in this file runs; false makes every gate seam answer with the real module. */
let gateActive = false;

/**
 * The DB seam. tools.ts imports the repo statically, so only mock.module reaches it: installed once and
 * delegating whenever `ws` is undefined, because the run shares one module registry and mock.restore()
 * does not undo it. `ws: null` is the database-less default ("no workstation configured"), so no test
 * in this file can reach MySQL by accident.
 */
const repoHolder: { ws: Workstation | null | undefined; registerThrows: Error | null; calls: RepoCall[] } = {
  ws: undefined,
  registerThrows: null,
  calls: [],
};

const realRepo = await import("../packages/mcp-relay/src/db/workstations.repo.ts");

const lookupWorkstation = async (id: string, ownerUserId?: string): Promise<Workstation | null> => {
  repoHolder.calls.push({ fn: "getWorkstation", workstationId: id });
  const anchored = gateActive
    ? gate.rows.find((row) => row.id === id && (ownerUserId === undefined || row.ownerUserId === ownerUserId))
    : undefined;
  if (anchored) return anchored;
  if (repoHolder.ws !== undefined) {
    if (repoHolder.ws && ownerUserId !== undefined && repoHolder.ws.ownerUserId !== ownerUserId) return null;
    return repoHolder.ws;
  }
  return ownerUserId !== undefined
    ? realRepo.getWorkstationByIdForOwner(id, ownerUserId)
    : realRepo.getWorkstation(id);
};

const lookupDefaultWorkstation = async (ownerUserId?: string): Promise<Workstation | null> => {
  repoHolder.calls.push({ fn: "getDefaultWorkstation" });
  if (repoHolder.ws !== undefined) {
    if (repoHolder.ws && ownerUserId !== undefined && repoHolder.ws.ownerUserId !== ownerUserId) return null;
    return repoHolder.ws;
  }
  return ownerUserId !== undefined
    ? realRepo.getDefaultWorkstationForOwner(ownerUserId)
    : realRepo.getDefaultWorkstation();
};

mock.module("../packages/mcp-relay/src/db/workstations.repo.ts", () => ({
  ...realRepo,
  getWorkstation: (id: string): Promise<Workstation | null> => lookupWorkstation(id),
  getWorkstationByIdForOwner: (id: string, ownerUserId: string): Promise<Workstation | null> =>
    lookupWorkstation(id, ownerUserId),
  getDefaultWorkstation: (): Promise<Workstation | null> => lookupDefaultWorkstation(),
  getDefaultWorkstationForOwner: (ownerUserId: string): Promise<Workstation | null> =>
    lookupDefaultWorkstation(ownerUserId),
  // The real statement appends idempotently; the fake mirrors that so the config push that follows it
  // carries the new root, and it throws only when a test asks it to.
  addWorkstationLocalSkillsDir: async (id: string, dir: string, ownerUserId?: string): Promise<void> => {
    repoHolder.calls.push({ fn: "addWorkstationLocalSkillsDir", workstationId: id, arg: dir });
    if (repoHolder.ws === undefined) return realRepo.addWorkstationLocalSkillsDir(id, dir, ownerUserId);
    if (repoHolder.registerThrows) throw repoHolder.registerThrows;
    const row = repoHolder.ws;
    if (row && !row.localSkillsDirs.includes(dir)) {
      repoHolder.ws = { ...row, localSkillsDirs: [...row.localSkillsDirs, dir] };
    }
  },
  addWorkstationLocalMcpsDir: async (id: string, dir: string, ownerUserId?: string): Promise<void> => {
    if (repoHolder.ws === undefined) return realRepo.addWorkstationLocalMcpsDir(id, dir, ownerUserId);
    if (repoHolder.registerThrows) throw repoHolder.registerThrows;
    const row = repoHolder.ws;
    if (row && !row.localMcpsDirs.includes(dir)) {
      repoHolder.ws = { ...row, localMcpsDirs: [...row.localMcpsDirs, dir] };
    }
  },
  // The fleet a global mutation is reviewed under. An empty list is the fresh-install case, so no test
  // in this file reaches MySQL through it.
  listWorkstations: async (): Promise<Workstation[]> => (gateActive ? gate.rows : realRepo.listWorkstations()),
  listWorkstationsByOwner: async (ownerUserId: string): Promise<Workstation[]> =>
    gateActive
      ? gate.rows.filter((row) => row.ownerUserId === ownerUserId)
      : realRepo.listWorkstationsByOwner(ownerUserId),
}));

mock.module("../packages/mcp-relay/src/pipeline/approvals.ts", () => ({
  ...realApprovals,
  requestApproval: async (
    input: ApprovalRequestInput,
    overrides?: Partial<ApprovalDeps>,
  ): Promise<ApprovalOutcome> => {
    if (!gateActive) return realRequestApproval(input, overrides);
    gate.approvalInputs.push(input);
    if (gate.onApproval) await gate.onApproval(input);
    return gate.approval;
  },
}));

mock.module("../packages/mcp-relay/src/pipeline/ai-review.ts", () => ({
  ...realReview,
  reviewCode: async (input: ReviewInput, deps?: AiReviewDeps): Promise<AiReviewResult> => {
    if (!gateActive) return realReviewCode(input, deps);
    return gate.review;
  },
}));

mock.module("../packages/mcp-relay/src/db/history.repo.ts", () => ({
  ...realHistory,
  insertHistory: async (entry: HistoryInsert): Promise<void> => {
    if (!gateActive) return realInsertHistory(entry);
    gate.history.push(entry);
    if (gate.historyThrows) throw gate.historyThrows;
  },
}));

mock.module("../packages/mcp-relay/src/db/settings.repo.ts", () => ({
  ...realSettings,
  getSettings: async (force?: boolean, readRows?: SettingsRowReader): Promise<SystemSettings> =>
    gateActive ? gate.settings : realGetSettings(force, readRows),
  getEffectiveSettingsForUser: async (
    ownerUserId: string,
    force?: boolean,
    deps?: Parameters<typeof realGetEffectiveSettingsForUser>[2],
  ): Promise<EffectiveUserSettings> => {
    if (!gateActive) return realGetEffectiveSettingsForUser(ownerUserId, force, deps);
    return {
      userId: ownerUserId,
      aiReview: {
        ...gate.settings.aiReview,
        endpointPath: gate.settings.aiReview.endpointPath ?? "/v1/systemone",
        policy: normalizeAiReviewPolicy(gate.settings.aiReview.policy),
      },
      approvalTimeoutMs: gate.settings.approvalTimeoutMs,
      maxOutputBytes: gate.settings.maxOutputBytes,
      storageLimits: gate.storageLimits,
    };
  },
}));

mock.module("../packages/mcp-relay/src/db/oauth.repo.ts", () => ({
  ...realOAuthRepo,
  getTokenByHash: async (tokenHash: string): Promise<TokenRow | null> => {
    if (!gateActive) return realGetTokenByHash(tokenHash);
    return typeof gate.tokenRow === "function" ? gate.tokenRow(tokenHash) : gate.tokenRow;
  },
}));

beforeEach(() => {
  repoHolder.ws = null;
  repoHolder.registerThrows = null;
  repoHolder.calls = [];
  gate = gateState();
  gateActive = true;
});

afterEach(() => {
  repoHolder.ws = undefined;
  repoHolder.registerThrows = null;
  gateActive = false;
  // The singleton outlives this file: a stub left installed would corrupt every later test.
  Object.assign(hub, realHub);
});

/** Slugs this file created under the shared store root, removed in afterAll. */
const createdSlugs = new Set<string>();

/** Writes a skill folder into the test user's frozen store namespace, which the preload pointed at a temp directory. */
function writeGlobalSkill(
  slug: string,
  meta: { description?: string; tags?: string[]; version?: string; body?: string; files?: Record<string, string> } = {},
): string {
  createdSlugs.add(slug);
  const folder = path.join(USER_GLOBAL_SKILLS_DIR, slug);
  const lines = ["---", "name: " + slug];
  if (meta.description) lines.push("description: " + meta.description);
  if (meta.tags) lines.push("tags: [" + meta.tags.join(", ") + "]");
  if (meta.version) lines.push("version: " + meta.version);
  lines.push("---", "", meta.body ?? "# " + slug, "");
  writeFixture(path.join(folder, "SKILL.md"), lines.join("\n"));
  for (const [relative, content] of Object.entries(meta.files ?? {})) writeFixture(path.join(folder, relative), content);
  return folder;
}

function writeFixture(target: string, content: string): void {
  mkdirSync(path.dirname(target), { recursive: true });
  writeFileSync(target, content);
}

afterAll(() => {
  for (const slug of createdSlugs) rmSync(path.join(USER_GLOBAL_SKILLS_DIR, slug), { recursive: true, force: true });
});

interface SkillsPayload {
  [key: string]: unknown;
  error?: string;
  message?: string;
  scope?: string;
  workstationId?: string | null;
  localAvailable?: boolean;
  skills?: Array<Record<string, unknown>>;
  warnings?: string[];
  created?: boolean;
  skill?: Record<string, unknown> | null;
  registeredDirectory?: string | null;
  updated?: boolean;
  writtenFiles?: string[];
  deletedFiles?: string[];
  removed?: boolean;
  name?: string;
  path?: string | null;
}

/** One registration for every skills test: the handlers close over the patched hub and repo seams. */
const skillsTools = toolDouble();
registerTools(skillsTools.server, accessContext(), () => null);

/** Every handler answers one text block and the payload is JSON (§4); it is parsed, never grepped. */
async function callTool(name: string, args: Record<string, unknown>): Promise<{ isError: boolean; body: SkillsPayload }> {
  const handler = skillsTools.handlers.get(name);
  if (!handler) throw new Error(name + " was not registered");
  const response = (await handler(args)) as unknown as {
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  };
  return { isError: response.isError === true, body: JSON.parse(response.content[0].text) as SkillsPayload };
}

/** Shadows the singleton for one test; an absent `rpc` makes any agent call a canary. */
function fakeHub(options: { online: boolean; rpc?: (call: RpcCall) => unknown; sendResult?: boolean }): {
  rpcCalls: RpcCall[];
  sendCalls: SendCall[];
} {
  const rpcCalls: RpcCall[] = [];
  const sendCalls: SendCall[] = [];
  hub.isOnline = (): boolean => options.online;
  hub.rpc = async (workstationId: string, method: AgentRpcMethod, params: unknown, timeoutMs: number): Promise<unknown> => {
    const call: RpcCall = { workstationId, method, params: (params ?? {}) as Record<string, unknown>, timeoutMs };
    rpcCalls.push(call);
    if (!options.rpc) throw new Error("unexpected agent rpc: " + method);
    return options.rpc(call);
  };
  hub.send = (workstationId: string, frame: RelayToAgent): boolean => {
    sendCalls.push({ workstationId, frame });
    return options.sendResult ?? true;
  };
  return { rpcCalls, sendCalls };
}

function schemaField(tool: string, field: string): ToolSchema {
  const config = skillsTools.configs.get(tool);
  if (!config) throw new Error(tool + " was not registered");
  const schema = config.inputSchema[field];
  if (!schema) throw new Error(tool + "." + field + " is not declared");
  return schema;
}

describe("list_skills returns the §4.1 envelopes", () => {
  test("global scope lists the relay store without resolving a workstation", async () => {
    writeGlobalSkill("mcp-global-listed", {
      description: "Global fixture skill",
      tags: ["mcp", "fixture"],
      version: "1.0.0",
      files: { "references/notes.md": "notes\n" },
    });
    const { rpcCalls } = fakeHub({ online: false });

    const { isError, body } = await callTool("list_skills", { scope: "global" });

    expect(isError).toBe(false);
    // The global half never needs a row: no lookup, no agent.
    expect(repoHolder.calls).toEqual([]);
    expect(rpcCalls).toEqual([]);
    expect(body).toMatchObject({ scope: "global", workstationId: null, warnings: [] });
    const listed = body.skills ?? [];
    expect(listed.every((item) => item.scope === "global" && item.workstationId === null)).toBe(true);
    expect(listed.find((item) => item.name === "mcp-global-listed")).toEqual({
      name: "mcp-global-listed",
      scope: "global",
      description: "Global fixture skill",
      tags: ["mcp", "fixture"],
      version: "1.0.0",
      path: "mcp-global-listed",
      files: ["SKILL.md", "references/notes.md"],
      workstationId: null,
      updatedAt: expect.any(String),
    });
  });

  test("all scope merges global and local through skills.list with the row's config", async () => {
    writeGlobalSkill("mcp-all-global", { description: "Global fixture", tags: ["mcp"], version: "1.0.0" });
    const workstation = fakeWorkstation({ localSkillsDirs: [SKILLS_DIR] });
    repoHolder.ws = workstation;
    const local = localSkill("mcp-all-local");
    // The wrapped shape: asSkillList accepts an array or { skills }.
    const { rpcCalls } = fakeHub({ online: true, rpc: () => ({ skills: [local] }) });

    const merged = await callTool("list_skills", { scope: "all" });

    expect(merged.isError).toBe(false);
    expect(merged.body).toMatchObject({ scope: "all", workstationId: WS_ID, localAvailable: true, warnings: [] });
    const names = (merged.body.skills ?? []).map((item) => item.name);
    expect(names).toContain("mcp-all-global");
    expect(names).toContain("mcp-all-local");
    expect((merged.body.skills ?? []).find((item) => item.name === "mcp-all-local")).toEqual(local);
    expect(rpcCalls).toHaveLength(1);
    expect(rpcCalls[0].workstationId).toBe(WS_ID);
    expect(rpcCalls[0].method).toBe("skills.list");
    expect(rpcCalls[0].params.config).toEqual(agentConfigOf(workstation));
    expect("directory" in rpcCalls[0].params).toBe(false);

    // The directory reaches the agent only when the caller supplied one.
    await callTool("list_skills", { scope: "all", workstationId: WS_ID, directory: SKILLS_DIR });
    expect(rpcCalls).toHaveLength(2);
    expect(rpcCalls[1].params.directory).toBe(SKILLS_DIR);
    expect(repoHolder.calls).toEqual([
      { fn: "getDefaultWorkstation" },
      { fn: "getWorkstation", workstationId: WS_ID },
    ]);
  });

  test("local scope returns only the workstation's skills", async () => {
    writeGlobalSkill("mcp-local-global", { description: "Global fixture", version: "1.0.0" });
    repoHolder.ws = fakeWorkstation();
    const local = localSkill("mcp-local-only");
    // The bare-array shape the agent may also answer with.
    const { rpcCalls } = fakeHub({ online: true, rpc: () => [local] });

    const { isError, body } = await callTool("list_skills", { scope: "local" });

    expect(isError).toBe(false);
    expect(body).toMatchObject({ scope: "local", workstationId: WS_ID, localAvailable: true, warnings: [] });
    // The store holds a global skill, but a local listing must not merge it in.
    expect(body.skills).toEqual([local]);
    expect(rpcCalls).toHaveLength(1);
    expect(rpcCalls[0].method).toBe("skills.list");
  });

  test("all scope on an offline workstation keeps the global half and warns", async () => {
    writeGlobalSkill("mcp-offline-global", { description: "Global fixture", version: "1.0.0" });
    repoHolder.ws = fakeWorkstation({ status: "offline" });
    const { rpcCalls } = fakeHub({ online: false });

    const { isError, body } = await callTool("list_skills", { scope: "all" });

    // §4.1: an offline workstation costs its local half and one warning, never the whole call.
    expect(isError).toBe(false);
    expect(body).toMatchObject({ scope: "all", workstationId: WS_ID, localAvailable: false });
    expect(body.warnings).toEqual(["workstation " + WS_ID + " is offline; local skills are unavailable"]);
    expect((body.skills ?? []).some((item) => item.name === "mcp-offline-global")).toBe(true);
    expect((body.skills ?? []).every((item) => item.scope === "global")).toBe(true);
    expect(rpcCalls).toEqual([]);
  });

  test("local scope on an offline workstation is workstation_offline", async () => {
    repoHolder.ws = fakeWorkstation();
    const { rpcCalls } = fakeHub({ online: false });

    const { isError, body } = await callTool("list_skills", { scope: "local" });

    expect(isError).toBe(true);
    expect(body).toEqual({
      error: "workstation_offline",
      message: "workstation " + WS_ID + " is not connected; local skills need a live agent",
    });
    expect(rpcCalls).toEqual([]);
  });

  test("a local scope call with no workstation configured is no_workstation, and 'all' still serves the global half", async () => {
    writeGlobalSkill("mcp-no-workstation-global", { description: "Global fixture", version: "1.0.0" });

    const local = await callTool("list_skills", { scope: "local" });
    expect(local.body).toEqual({ error: "no_workstation", message: "no workstation is configured" });
    expect(local.isError).toBe(true);

    // §4.1 degrades instead of failing whenever the global half can still be served, and "no row at
    // all" is the same state as "the one row is offline": the local half is gone, the relay's is not.
    const all = await callTool("list_skills", {});
    expect(all.isError).toBe(false);
    expect(all.body).toMatchObject({
      scope: "all",
      workstationId: null,
      localAvailable: false,
      warnings: ["no workstation is configured; local skills are unavailable"],
    });
    expect((all.body.skills ?? []).some((item) => item.name === "mcp-no-workstation-global")).toBe(true);
    expect((all.body.skills ?? []).every((item) => item.scope === "global")).toBe(true);
    // Neither call may reach for an agent: there is no workstation to dispatch skills.list to.
    expect(repoHolder.calls).toEqual([{ fn: "getDefaultWorkstation" }, { fn: "getDefaultWorkstation" }]);
  });
});

describe("read_skill returns the §4.2 envelope", () => {
  test("auto reads the local copy first while the agent is online", async () => {
    writeGlobalSkill("mcp-read-local-wins", { description: "Global twin", version: "9.9.9" });
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const detail = { ...localSkill("mcp-read-local-wins"), content: "local body\n", filePath: "references/guide.md" };
    const { rpcCalls } = fakeHub({ online: true, rpc: () => detail });

    const { isError, body } = await callTool("read_skill", { name: "mcp-read-local-wins" });

    expect(isError).toBe(false);
    expect(body).toMatchObject({
      name: "mcp-read-local-wins",
      scope: "local",
      path: detail.path,
      workstationId: WS_ID,
      content: "local body\n",
      filePath: "references/guide.md",
    });
    // The local summary won, not the 9.9.9 global twin the store also holds.
    expect(body.version).toBe("0.1.0");
    expect(rpcCalls).toHaveLength(1);
    expect(rpcCalls[0].method).toBe("skills.read");
    expect(rpcCalls[0].params).toEqual({ config: agentConfigOf(workstation), name: "mcp-read-local-wins" });
  });

  test("an auto local miss falls back to the global skill of the same slug", async () => {
    writeGlobalSkill("mcp-read-fallback", {
      description: "Global fallback",
      tags: ["mcp", "fallback"],
      version: "2.0.0",
      body: "global body\n",
    });
    repoHolder.ws = fakeWorkstation();
    const { rpcCalls } = fakeHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: not_found: skill not found");
      },
    });

    const { isError, body } = await callTool("read_skill", { name: "mcp-read-fallback" });

    expect(isError).toBe(false);
    expect(rpcCalls).toHaveLength(1);
    // slug path, scope and the null workstation prove the answer came from the relay store.
    expect(body).toMatchObject({
      name: "mcp-read-fallback",
      scope: "global",
      path: "mcp-read-fallback",
      workstationId: null,
      description: "Global fallback",
      filePath: "SKILL.md",
    });
    expect(body.content).toContain("global body");
  });

  test("an auto local RPC security error propagates instead of silently falling back to global (AUD-V20-L08)", async () => {
    writeGlobalSkill("mcp-read-failure", { description: "Global after failure", version: "1.2.0" });
    repoHolder.ws = fakeWorkstation();
    fakeHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: path_out_of_scope: directory '" + OUTSIDE_DIR + "' is outside allowedDirectories");
      },
    });

    const { isError, body } = await callTool("read_skill", { name: "mcp-read-failure" });

    expect(isError).toBe(true);
    expect(body.error).toBe("path_out_of_scope");
  });

  test("a slug in neither scope is not_found and names both scopes", async () => {
    repoHolder.ws = fakeWorkstation();
    fakeHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: not_found: skill not found");
      },
    });

    const { isError, body } = await callTool("read_skill", { name: "mcp-read-absent" });

    expect(isError).toBe(true);
    expect(body.error).toBe("not_found");
    expect(body.message).toContain("mcp-read-absent");
    expect(body.message).toContain("in neither scope");
    expect(body.message).toContain("local:");
    expect(body.message).toContain("global:");
  });

  test("global scope reads the store and never calls the agent", async () => {
    writeGlobalSkill("mcp-read-global-only", {
      description: "Store only",
      version: "1.0.0",
      body: "store body\n",
      files: { "references/guide.md": "guide\n" },
    });
    repoHolder.ws = fakeWorkstation();
    const { rpcCalls } = fakeHub({ online: true });

    const { isError, body } = await callTool("read_skill", {
      name: "mcp-read-global-only",
      scope: "global",
      filePath: "references/guide.md",
    });

    expect(isError).toBe(false);
    expect(body).toMatchObject({
      name: "mcp-read-global-only",
      scope: "global",
      path: "mcp-read-global-only",
      workstationId: null,
      filePath: "references/guide.md",
      fileContent: "guide\n",
    });
    expect(body.content).toContain("store body");
    expect(rpcCalls).toEqual([]);
    expect(repoHolder.calls).toEqual([]);
  });

  test("local scope answers the RPC payload with SKILL.md as the default filePath", async () => {
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const detail = { ...localSkill("mcp-read-local-only"), content: "local body\n" };
    const { rpcCalls } = fakeHub({
      online: true,
      rpc: (call) => ({ ...detail, ...(call.params.filePath ? { filePath: call.params.filePath } : {}) }),
    });

    const defaulted = await callTool("read_skill", { name: "mcp-read-local-only", scope: "local", directory: SKILLS_DIR });

    expect(defaulted.isError).toBe(false);
    // The agent omitted filePath; §4.2 always shows the default.
    expect(defaulted.body.filePath).toBe("SKILL.md");
    expect(defaulted.body).toMatchObject({ scope: "local", path: detail.path, workstationId: WS_ID, content: "local body\n" });
    expect(rpcCalls[0].params).toEqual({
      config: agentConfigOf(workstation),
      name: "mcp-read-local-only",
      directory: SKILLS_DIR,
    });

    const explicit = await callTool("read_skill", { name: "mcp-read-local-only", scope: "local", filePath: "references/guide.md" });
    expect(explicit.body.filePath).toBe("references/guide.md");
    expect(rpcCalls[1].params.filePath).toBe("references/guide.md");
  });
});

describe("add_skill returns the §4.3 envelope", () => {
  test("global create writes the relay store and registers no directory", async () => {
    createdSlugs.add("mcp-add-global");
    const { rpcCalls } = fakeHub({ online: true });

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-add-global",
      content: "---\nname: mcp-add-global\ndescription: Created by the MCP surface\nversion: 1.0.0\n---\n\n# Created\n",
      files: { "references/smoke.md": "smoke\n" },
    });

    expect(isError).toBe(false);
    expect(body).toEqual({
      created: true,
      skill: {
        name: "mcp-add-global",
        scope: "global",
        description: "Created by the MCP surface",
        tags: [],
        version: "1.0.0",
        path: "mcp-add-global",
        files: ["SKILL.md", "references/smoke.md"],
        workstationId: null,
        updatedAt: expect.any(String),
      },
      registeredDirectory: null,
      warnings: [],
    });
    expect(rpcCalls).toEqual([]);
    expect(repoHolder.calls).toEqual([]);
  });

  test("local create unwraps the agent envelope, registers the directory and pushes config.apply (AUD-V15-L12)", async () => {
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const created = { skill: { ...localSkill("mcp-add-local"), path: SKILLS_DIR + "\\mcp-add-local" } };
    const { rpcCalls, sendCalls } = fakeHub({
      online: true,
      rpc: (call) => (call.method === "config.apply" ? { localSkillsDirs: [SKILLS_DIR] } : created),
      sendResult: true,
    });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-add-local",
      content: "# Local skill\n",
      directory: SKILLS_DIR,
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    // The { skill } envelope is unwrapped, not nested one level deeper.
    expect(body.skill).toEqual(created.skill);
    expect(body.registeredDirectory).toBe(SKILLS_DIR);
    expect(body.warnings).toEqual([]);
    expect(rpcCalls).toHaveLength(2);
    expect(rpcCalls[0].method).toBe("skills.add");
    expect(rpcCalls[0].params).toEqual({
      config: agentConfigOf(workstation),
      name: "mcp-add-local",
      content: "# Local skill\n",
      directory: SKILLS_DIR,
    });
    // AUD-V15-L12: pushAgentConfig uses deterministic config.apply first, not fire-and-forget config.sync.
    expect(rpcCalls[1]).toEqual({
      workstationId: WS_ID,
      method: "config.apply",
      params: { config: { ...agentConfigOf(workstation), localSkillsDirs: [SKILLS_DIR] } },
      timeoutMs: 5_000,
    });
    expect(sendCalls).toEqual([]);
    expect(repoHolder.calls.filter((call) => call.fn === "addWorkstationLocalSkillsDir")).toEqual([
      { fn: "addWorkstationLocalSkillsDir", workstationId: WS_ID, arg: SKILLS_DIR },
    ]);
  });

  test("local create falls back to config.sync when an older agent rejects config.apply (AUD-V15-L12)", async () => {
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const created = { skill: { ...localSkill("mcp-add-fallback"), path: SKILLS_DIR + "\\mcp-add-fallback" } };
    const { rpcCalls, sendCalls } = fakeHub({
      online: true,
      rpc: (call) => {
        if (call.method === "config.apply") throw new Error("agent_error: unsupported rpc method: config.apply");
        return created;
      },
      sendResult: true,
    });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-add-fallback",
      content: "# Local fallback\n",
      directory: SKILLS_DIR,
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(body.registeredDirectory).toBe(SKILLS_DIR);
    expect(body.warnings).toEqual([]);
    expect(rpcCalls.map((c) => c.method)).toEqual(["skills.add", "config.apply"]);
    expect(sendCalls).toEqual([
      {
        workstationId: WS_ID,
        frame: {
          type: "config.sync",
          config: { ...agentConfigOf(workstation), localSkillsDirs: [SKILLS_DIR] },
        },
      },
    ]);
  });

  test("registerDirectory false registers nothing and pushes nothing", async () => {
    repoHolder.ws = fakeWorkstation();
    const created = { skill: localSkill("mcp-add-unregistered") };
    const { sendCalls } = fakeHub({ online: true, rpc: () => created });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-add-unregistered",
      content: "# Local\n",
      directory: SKILLS_DIR,
      registerDirectory: false,
    });

    expect(isError).toBe(false);
    expect(body).toMatchObject({ created: true, registeredDirectory: null, warnings: [] });
    expect(repoHolder.calls.some((call) => call.fn === "addWorkstationLocalSkillsDir")).toBe(false);
    expect(sendCalls).toEqual([]);
  });

  test("a failed registration is a warning, not a failed create", async () => {
    repoHolder.ws = fakeWorkstation();
    const reason = "ER_DATA_TOO_LONG: Column 'local_skills_dirs' is too long";
    repoHolder.registerThrows = new Error(reason);
    const created = { skill: localSkill("mcp-add-unregistered-dir") };
    const { sendCalls } = fakeHub({ online: true, rpc: () => created });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-add-unregistered-dir",
      content: "# Local\n",
      directory: SKILLS_DIR,
    });

    // The skill exists on the agent: only the root is lost, and that is a warning by contract.
    expect(isError).toBe(false);
    expect(body).toMatchObject({ created: true, registeredDirectory: null });
    expect(body.warnings).toEqual(["directory was not registered: " + reason]);
    expect(sendCalls).toEqual([]);
  });

  test("local create on an offline workstation is workstation_offline", async () => {
    repoHolder.ws = fakeWorkstation();
    const { rpcCalls } = fakeHub({ online: false });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-add-offline",
      content: "# Local\n",
      directory: SKILLS_DIR,
    });

    expect(isError).toBe(true);
    expect(body).toEqual({
      error: "workstation_offline",
      message: "workstation " + WS_ID + " is not connected; local skills need a live agent",
    });
    expect(rpcCalls).toEqual([]);
  });
});

describe("update_skill returns the §4.4 envelope", () => {
  test("a request with no change is invalid_request before any scope work", async () => {
    const { rpcCalls } = fakeHub({ online: true });

    const { isError, body } = await callTool("update_skill", { scope: "local", name: "mcp-update-noop" });

    expect(isError).toBe(true);
    expect(body).toEqual({
      error: "invalid_request",
      message: "at least one of content, files or deleteFiles is required",
    });
    // The guard runs before the workstation lookup: no row and no agent were touched.
    expect(repoHolder.calls).toEqual([]);
    expect(rpcCalls).toEqual([]);
  });

  test("global update rewrites SKILL.md and reports written and deleted files", async () => {
    writeGlobalSkill("mcp-update-global", {
      description: "Before",
      version: "0.9.0",
      body: "old body\n",
      files: { "references/smoke.md": "gone soon\n" },
    });

    const { isError, body } = await callTool("update_skill", {
      scope: "global",
      name: "mcp-update-global",
      content: "---\nname: mcp-update-global\ndescription: After\ntags: [mcp, updated]\nversion: 1.1.0\n---\n\n# After\n",
      files: { "references/extra.md": "extra\n" },
      deleteFiles: ["references/smoke.md"],
    });

    expect(isError).toBe(false);
    expect(body.updated).toBe(true);
    expect(body.writtenFiles).toEqual(["SKILL.md", "references/extra.md"]);
    expect(body.deletedFiles).toEqual(["references/smoke.md"]);
    expect(body.skill).toMatchObject({
      name: "mcp-update-global",
      scope: "global",
      description: "After",
      tags: ["mcp", "updated"],
      version: "1.1.0",
      path: "mcp-update-global",
      files: ["SKILL.md", "references/extra.md"],
      workstationId: null,
    });
  });

  test("local update unwraps the envelope and defaults the arrays", async () => {
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const updated = { skill: localSkill("mcp-update-local"), writtenFiles: ["SKILL.md"] };
    const { rpcCalls } = fakeHub({ online: true, rpc: () => updated });

    const { isError, body } = await callTool("update_skill", {
      scope: "local",
      name: "mcp-update-local",
      content: "# New\n",
      directory: SKILLS_DIR,
    });

    expect(isError).toBe(false);
    // deletedFiles is absent from the agent payload: the same keys, defaulted to [].
    expect(body).toMatchObject({
      updated: true,
      skill: updated.skill,
      writtenFiles: ["SKILL.md"],
      deletedFiles: [],
    });
    expect(rpcCalls[0].method).toBe("skills.update");
    expect(rpcCalls[0].params).toEqual({
      config: agentConfigOf(workstation),
      name: "mcp-update-local",
      content: "# New\n",
      directory: SKILLS_DIR,
    });
  });
});

describe("remove_skill returns the §4.5 envelope", () => {
  test("global remove deletes the store folder and echoes the slug as the path", async () => {
    const folder = writeGlobalSkill("mcp-remove-global", { description: "Doomed", version: "1.0.0" });

    const { isError, body } = await callTool("remove_skill", { scope: "global", name: "mcp-remove-global" });

    expect(isError).toBe(false);
    expect(body).toEqual({
      removed: true,
      scope: "global",
      name: "mcp-remove-global",
      workstationId: null,
      path: "mcp-remove-global",
    });
    expect(existsSync(folder)).toBe(false);
  });

  test("local remove reports the workstation and the agent's path", async () => {
    const workstation = fakeWorkstation();
    repoHolder.ws = workstation;
    const removedPath = SKILLS_DIR + "\\mcp-remove-local";
    const { rpcCalls } = fakeHub({ online: true, rpc: () => ({ name: "mcp-remove-local", path: removedPath }) });

    const { isError, body } = await callTool("remove_skill", {
      scope: "local",
      name: "mcp-remove-local",
      workstationId: WS_ID,
    });

    expect(isError).toBe(false);
    expect(body).toEqual({
      removed: true,
      scope: "local",
      name: "mcp-remove-local",
      workstationId: WS_ID,
      path: removedPath,
    });
    expect(rpcCalls[0].method).toBe("skills.remove");
    expect(rpcCalls[0].params).toEqual({ config: agentConfigOf(workstation), name: "mcp-remove-local" });
  });

  test("local remove on an offline workstation is workstation_offline", async () => {
    repoHolder.ws = fakeWorkstation();
    const { rpcCalls } = fakeHub({ online: false });

    const { isError, body } = await callTool("remove_skill", { scope: "local", name: "mcp-remove-offline" });

    expect(isError).toBe(true);
    expect(body).toEqual({
      error: "workstation_offline",
      message: "workstation " + WS_ID + " is not connected; local skills need a live agent",
    });
    expect(rpcCalls).toEqual([]);
  });
});

describe("an agent rejection becomes the §4 error pair", () => {
  const cases: Array<{ rejection: string; expected: { error: string; message: string } }> = [
    {
      // The agent's code travels inside its message, so only the human-readable tail may survive.
      rejection: "agent_error: path_out_of_scope: directory '" + OUTSIDE_DIR + "' is outside allowedDirectories",
      expected: { error: "path_out_of_scope", message: "directory '" + OUTSIDE_DIR + "' is outside allowedDirectories" },
    },
    { rejection: "agent_error: skill not found", expected: { error: "not_found", message: "skill not found" } },
    { rejection: "agent_error: skill already exists", expected: { error: "conflict", message: "skill already exists" } },
    {
      rejection: "agent_error: agent rpc timed out: skills.list",
      expected: { error: "skills_failed", message: "agent rpc timed out: skills.list" },
    },
  ];

  for (const testCase of cases) {
    test("maps to " + testCase.expected.error, async () => {
      repoHolder.ws = fakeWorkstation();
      fakeHub({
        online: true,
        rpc: () => {
          throw new Error(testCase.rejection);
        },
      });

      const { isError, body } = await callTool("list_skills", { scope: "local" });

      expect(isError).toBe(true);
      expect(body).toEqual(testCase.expected);
    });
  }
});

describe("the skills schemas pin the §4 constraints", () => {
  test("list_skills scope accepts all/global/local and nothing else", () => {
    const scope = schemaField("list_skills", "scope");
    for (const accepted of ["all", "global", "local", undefined]) expect(scope.safeParse(accepted).success).toBe(true);
    for (const rejected of ["ALL", "every", "", "local "]) expect(scope.safeParse(rejected).success).toBe(false);
  });

  test("read_skill name rejects Upper, a/b and empty", () => {
    const name = schemaField("read_skill", "name");
    expect(name.safeParse("ok-1").success).toBe(true);
    for (const rejected of ["Upper", "a/b", "", "..", "with space"]) {
      expect(name.safeParse(rejected).success).toBe(false);
    }
  });

  test("add_skill content rejects an empty string", () => {
    const content = schemaField("add_skill", "content");
    expect(content.safeParse("x").success).toBe(true);
    expect(content.safeParse("").success).toBe(false);
  });
});

/* --------------------------------------------------------------------------------------------------
 * AUD-NEW-H01 at the tool surface: the three mutation tools are gated like execute_code and write one
 * history row per attempt. The gate's seams are the mocks above, so nothing here reaches MySQL, an
 * approval popup or the Jev reviewer; the skills still land in the real store root.
 * ----------------------------------------------------------------------------------------------- */

describe("the skills mutations are gated and audited (AUD-NEW-H01)", () => {
  test("a rejected approval blocks the write and records the refused attempt", async () => {
    gate.rows = [fakeWorkstation()]; // request_review
    gate.approval = {
      approvalId: "approval-1",
      status: "rejected",
      decidedBy: "admin",
      decidedVia: "admin_web",
      reason: "not on the prod host",
    };
    const { rpcCalls } = fakeHub({ online: true });

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-rejected",
      content: "# no\n",
    });

    expect(isError).toBe(true);
    expect(body).toEqual({ error: "blocked", message: "not on the prod host" });
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-rejected"))).toBe(false);
    expect(rpcCalls).toEqual([]);
    expect(gate.approvalInputs).toHaveLength(1);
    expect(gate.approvalInputs[0].workstationId).toBe(WS_ID);
    expect(gate.approvalInputs[0].toolName).toBe("add_skill");
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].reviewStatus).toBe("rejected");
    expect(gate.history[0].exitStatus).toBe("blocked");
    expect(gate.history[0].toolName).toBe("add_skill");
  });

  test("an expired approval answers the expired message and writes nothing", async () => {
    gate.rows = [fakeWorkstation()];
    gate.approval = { approvalId: "approval-2", status: "expired", decidedBy: null, decidedVia: null, reason: null };

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-expired",
      content: "# no\n",
    });

    expect(isError).toBe(true);
    expect(body).toEqual({ error: "blocked", message: "approval request expired" });
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-expired"))).toBe(false);
    expect(gate.history[0].reviewStatus).toBe("expired");
  });

  test("full_access without an acknowledgement is blocked before any write", async () => {
    gate.rows = [fakeWorkstation({ permissionMode: "full_access", fullAccessAcknowledgedAt: null })];

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-unacknowledged",
      content: "# no\n",
    });

    expect(isError).toBe(true);
    expect(body.error).toBe("blocked");
    expect(body.message).toContain("no operator acknowledgement");
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-unacknowledged"))).toBe(false);
    expect(gate.approvalInputs).toEqual([]);
    expect(gate.history[0].reviewStatus).toBe("blocked");
  });

  test("an auto approve writes the skill and records auto_approved", async () => {
    createdSlugs.add("mcp-gate-auto-approved");
    gate.rows = [fakeWorkstation({ permissionMode: "auto" })];
    gate.review = { decision: "approve", risk: "low", reason: "adds a markdown reference" };

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-auto-approved",
      content: "# ok\n",
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-auto-approved", "SKILL.md"))).toBe(true);
    // An approve never opens a popup: the AI reviewer is the decision here.
    expect(gate.approvalInputs).toEqual([]);
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].reviewStatus).toBe("auto_approved");
    expect(gate.history[0].aiReviewVerdict).toBe("approve:low");
    expect(gate.history[0].permissionMode).toBe("auto");
    expect(gate.history[0].workstationId).toBe(WS_ID);
  });

  test("an auto reject blocks the write and records the reviewer verdict", async () => {
    gate.rows = [fakeWorkstation({ permissionMode: "auto" })];
    gate.review = { decision: "reject", risk: "high", reason: "writes outside the reviewed folder" };

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-auto-rejected",
      content: "# no\n",
    });

    expect(isError).toBe(true);
    expect(body).toEqual({ error: "blocked", message: "writes outside the reviewed folder" });
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-auto-rejected"))).toBe(false);
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].reviewStatus).toBe("auto_rejected");
    expect(gate.history[0].aiReviewVerdict).toBe("reject:high");
    expect(gate.history[0].aiReviewReason).toBe("writes outside the reviewed folder");
  });

  test("an auto escalate runs the popup and honours its approval", async () => {
    createdSlugs.add("mcp-gate-escalated");
    gate.rows = [fakeWorkstation({ permissionMode: "auto" })];
    gate.review = { decision: "escalate", risk: "medium", reason: "ambiguous intent" };
    gate.approval = {
      approvalId: "approval-3",
      status: "approved",
      decidedBy: "admin",
      decidedVia: "admin_web",
      reason: null,
    };

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-escalated",
      content: "# ok\n",
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(gate.approvalInputs).toHaveLength(1);
    expect(gate.history[0].reviewStatus).toBe("approved");
    expect(gate.history[0].humanDecisionBy).toBe("admin");
    expect(gate.history[0].humanDecisionVia).toBe("admin_web");
  });

  test("a global mutation is anchored on the strictest row in the fleet", async () => {
    createdSlugs.add("mcp-gate-strictest");
    const relaxed = fakeWorkstation({
      id: "11111111-1111-4111-8111-111111111111",
      name: "relaxed",
      permissionMode: "full_access",
      fullAccessAcknowledgedAt: "2026-01-01T00:00:00.000Z",
    });
    const strict = fakeWorkstation({
      id: "22222222-2222-4222-8222-222222222222",
      name: "strict",
      permissionMode: "request_review",
      activeFolder: "C:\\projects\\strict",
    });
    gate.rows = [relaxed, strict];

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-strictest",
      content: "# ok\n",
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(gate.approvalInputs).toHaveLength(1);
    expect(gate.approvalInputs[0].workstationId).toBe(strict.id);
    expect(gate.approvalInputs[0].workstationName).toBe("strict");
    expect(gate.approvalInputs[0].activeFolder).toBe("C:\\projects\\strict");
    expect(gate.history[0].workstationId).toBe(strict.id);
    expect(gate.history[0].permissionMode).toBe("request_review");
    expect(gate.history[0].activeFolder).toBe("C:\\projects\\strict");
  });

  test("a global mutation with no workstation row still succeeds and records no policy", async () => {
    createdSlugs.add("mcp-gate-no-rows");
    // A fresh install has no row to consult, so refusing would make the global library unusable.
    expect(gate.rows).toEqual([]);

    const { isError, body } = await callTool("add_skill", {
      scope: "global",
      name: "mcp-gate-no-rows",
      content: "# ok\n",
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(gate.approvalInputs).toEqual([]);
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].permissionMode).toBeNull();
    expect(gate.history[0].workstationId).toBe("unknown");
    expect(gate.history[0].reviewStatus).toBe("approved");
  });

  test("each mutation call writes exactly one row named after the MCP tool", async () => {
    createdSlugs.add("mcp-gate-audit");

    const created = await callTool("add_skill", { scope: "global", name: "mcp-gate-audit", content: "# one\n" });
    expect(created.isError).toBe(false);
    expect(gate.history.map((row) => row.toolName)).toEqual(["add_skill"]);

    const updated = await callTool("update_skill", { scope: "global", name: "mcp-gate-audit", content: "# two\n" });
    expect(updated.isError).toBe(false);
    expect(updated.body.updated).toBe(true);
    expect(gate.history.map((row) => row.toolName)).toEqual(["add_skill", "update_skill"]);

    const removed = await callTool("remove_skill", { scope: "global", name: "mcp-gate-audit" });
    expect(removed.isError).toBe(false);
    expect(removed.body.removed).toBe(true);

    expect(gate.history.map((row) => row.toolName)).toEqual(["add_skill", "update_skill", "remove_skill"]);
    // One row per attempt, each with its own execution id and a clean exit.
    expect(new Set(gate.history.map((row) => row.id)).size).toBe(3);
    expect(gate.history.every((row) => row.exitStatus === "ok")).toBe(true);
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-gate-audit"))).toBe(false);
  });

  test("the read tools stay ungated and write no history row", async () => {
    writeGlobalSkill("mcp-gate-ungated", { description: "Read only", version: "1.0.0" });
    gate.rows = [fakeWorkstation()];
    fakeHub({ online: true });

    const listed = await callTool("list_skills", { scope: "global" });
    expect(listed.isError).toBe(false);
    expect((listed.body.skills ?? []).some((item) => item.name === "mcp-gate-ungated")).toBe(true);

    const read = await callTool("read_skill", { name: "mcp-gate-ungated", scope: "global" });
    expect(read.isError).toBe(false);

    // Reading is not a mutation: no decision, no popup, no reviewer call and no audit row.
    expect(gate.history).toEqual([]);
    expect(gate.approvalInputs).toEqual([]);
  });

  test("a local add names the explicit directory in the popup, the reviewer text and the history row", async () => {
    repoHolder.ws = fakeWorkstation(); // request_review: the popup is the decider
    const { rpcCalls } = fakeHub({ online: true, rpc: () => ({ skill: localSkill("mcp-destination-explicit") }) });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-destination-explicit",
      content: "# Local\n",
      directory: SKILLS_DIR,
      registerDirectory: false,
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(rpcCalls).toHaveLength(1);
    // F2: the reviewer must see the root the bytes land in, not just the active folder.
    expect(gate.approvalInputs).toHaveLength(1);
    const description = gate.approvalInputs[0].description ?? "";
    expect(description).toContain("into " + SKILLS_DIR);
    expect(description).not.toContain(DEFAULT_LOCAL_SKILLS_ROOT);
    expect(gate.approvalInputs[0].codeSnippet).toContain("destination: " + SKILLS_DIR);
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].codeSnippet).toContain("destination=" + SKILLS_DIR);
    expect(gate.history[0].codeSnippet).not.toContain(DEFAULT_LOCAL_SKILLS_ROOT);
  });

  test("a local add without a directory names the default root instead", async () => {
    repoHolder.ws = fakeWorkstation();
    fakeHub({ online: true, rpc: () => ({ skill: localSkill("mcp-destination-default") }) });

    const { isError, body } = await callTool("add_skill", {
      scope: "local",
      name: "mcp-destination-default",
      content: "# Local\n",
      registerDirectory: false,
    });

    expect(isError).toBe(false);
    expect(body.created).toBe(true);
    expect(gate.approvalInputs).toHaveLength(1);
    const description = gate.approvalInputs[0].description ?? "";
    expect(description).toContain(DEFAULT_LOCAL_SKILLS_ROOT);
    expect(gate.approvalInputs[0].codeSnippet).toContain("destination: " + DEFAULT_LOCAL_SKILLS_ROOT);
    expect(gate.history).toHaveLength(1);
    expect(gate.history[0].codeSnippet).toContain("destination=" + DEFAULT_LOCAL_SKILLS_ROOT);
    // Distinguishable from an explicit root, and never the global marker either.
    expect(gate.history[0].codeSnippet).not.toContain("destination=" + SKILLS_DIR);
    expect(gate.history[0].codeSnippet).not.toContain("destination=" + GLOBAL_SKILLS_DESTINATION);
  });
});

describe("get_workspace_info reports the resolved shell (AUD-NEW-M06)", () => {
  const SHELL: ResolvedShell = { kind: "git-bash", executable: "C:\\Program Files\\Git\\bin\\bash.exe", fallback: false };

  test("carries resolvedShell when the hub has one for the workstation", async () => {
    repoHolder.ws = fakeWorkstation();
    fakeHub({ online: true, rpc: () => ({ procs: [] }) });
    hub.get = ((workstationId: string) => ({ workstationId, connId: "conn-1", resolvedShell: SHELL })) as unknown as typeof hub.get;

    const { isError, body } = await callTool("get_workspace_info", {});

    expect(isError).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(body, "resolvedShell")).toBe(true);
    expect(body.resolvedShell).toEqual(SHELL);
    // The rest of the payload still comes from the row, not from the socket.
    expect(body).toMatchObject({ id: WS_ID, permissionMode: "request_review", shellPreference: { shell: "git-bash" } });
  });

  test("omits the key entirely when the hub does not know the shell", async () => {
    repoHolder.ws = fakeWorkstation();
    fakeHub({ online: false });
    hub.get = (() => null) as unknown as typeof hub.get;

    const { isError, body } = await callTool("get_workspace_info", {});

    expect(isError).toBe(false);
    // Absent, never guessed from shellPreference: a fallback we invented would be the stale answer.
    expect(Object.prototype.hasOwnProperty.call(body, "resolvedShell")).toBe(false);
    expect(body.shellPreference).toEqual({ shell: "git-bash" });
  });
});


/* --------------------------------------------------------------------------------------------------
 * REVISION_PLAN 4.1 Item 7: the config push. Driven through the real internal route table with real
 * HMAC headers and a loopback peer; the hub singleton is shadowed by fakeHub() and restored in the
 * file's afterEach, so nothing here opens a socket or touches MySQL.
 * ----------------------------------------------------------------------------------------------- */

describe("the internal config push (REVISION_PLAN 4.1 Item 7)", () => {
  const config = agentConfigOf(fakeWorkstation({ localSkillsDirs: ["C:\\projects\\app\\.skills"] }));

  function configPush(pushed: AgentConfig): Promise<Response> {
    const url = new URL("http://127.0.0.1:8120" + RELAY_INTERNAL_PATHS.workstationConfig(pushed.id));
    const body = JSON.stringify({ config: pushed });
    const headers = internalHeaders(INTERNAL_API_SECRET, "POST", url.pathname + url.search, body);
    return handleInternalRequest(new Request(url, { method: "POST", headers, body }), url, "127.0.0.1");
  }

  test("acknowledges a config.apply the agent really took", async () => {
    const { rpcCalls, sendCalls } = fakeHub({ online: true, rpc: () => ({ localSkillsDirs: ["D:\\agent-reported"] }) });

    const response = await configPush(config);

    expect(response.status).toBe(200);
    // The agent's own answer wins: the console badge is about what the workstation holds now.
    expect(await response.json()).toEqual({
      ok: true,
      data: {
        workstationId: config.id,
        delivered: true,
        acknowledged: true,
        localSkillsDirs: ["D:\\agent-reported"],
        localMcpsDirs: [],
      },
    });
    expect(rpcCalls).toHaveLength(1);
    expect(rpcCalls[0]).toMatchObject({ workstationId: config.id, method: "config.apply", timeoutMs: 5_000 });
    expect(rpcCalls[0].params).toEqual({ config });
    expect(sendCalls).toEqual([]);
  });

  test("falls back to config.sync when the agent does not know config.apply", async () => {
    const { sendCalls } = fakeHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: unsupported rpc method: config.apply");
      },
    });

    const response = await configPush(config);
    const envelope = (await response.json()) as { ok: boolean; data: Record<string, unknown> };

    expect(response.status).toBe(200);
    expect(envelope.data).toMatchObject({
      workstationId: config.id,
      delivered: true,
      acknowledged: false,
      // Nothing confirmed the frame, so the answer reports the config this push carried.
      localSkillsDirs: config.localSkillsDirs,
    });
    expect(typeof envelope.data.reason).toBe("string");
    // A v1.4.0 agent still gets the config, exactly once, through the frame the protocol always had.
    expect(sendCalls).toEqual([{ workstationId: config.id, frame: { type: "config.sync", config } }]);
  });

  test("reports a failed apply as undelivered instead of a green badge", async () => {
    const { sendCalls } = fakeHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: EACCES reading the config file");
      },
    });

    const response = await configPush(config);
    const envelope = (await response.json()) as { ok: boolean; data: Record<string, unknown> };

    // A push must never fail the request (AGENTS.md); it must instead be visible as not applied.
    expect(response.status).toBe(200);
    expect(envelope.data).toMatchObject({
      delivered: false,
      acknowledged: false,
      localSkillsDirs: config.localSkillsDirs,
    });
    expect(sendCalls).toEqual([]);
  });

  test("answers 409 workstation_offline and pushes nothing while the agent is away", async () => {
    const { rpcCalls, sendCalls } = fakeHub({ online: false });

    const response = await configPush(config);

    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({
      ok: false,
      error: { code: "workstation_offline", message: "workstation is not connected" },
    });
    expect(rpcCalls).toEqual([]);
    expect(sendCalls).toEqual([]);
  });
});

/* --------------------------------------------------------------------------------------------------
 * v1.6.0 MCP tool surface security regressions (AUD-V15-H01, H03, M06, M07).
 * ----------------------------------------------------------------------------------------------- */

describe("client_credentials tokens (userId === null) are read-only on MCP tools (AUD-V15-H03)", () => {
  test("rejects execute_code, add_skill, update_skill and remove_skill while allowing read-only tools", async () => {
    const machineCtx: AccessContext = { ...accessContext("machine-client"), userId: null };
    const machine = toolDouble();
    let runCalls = 0;
    registerTools(machine.server, machineCtx, () => "sess-m", async () => {
      runCalls += 1;
      return OK_RESULT;
    });

    const invoke = async (name: string, args: Record<string, unknown>) => {
      const handler = machine.handlers.get(name);
      if (!handler) throw new Error(name + " was not registered");
      const res = (await handler(args)) as unknown as { content: Array<{ text: string }>; isError?: boolean };
      return { isError: res.isError === true, body: JSON.parse(res.content[0].text) as Record<string, unknown> };
    };

    const exec = await invoke("execute_code", { code: "return 1", description: "machine attempt" });
    expect(exec.isError).toBe(true);
    expect(exec.body.error).toBe("forbidden");
    expect(String(exec.body.message)).toContain("client_credentials");
    expect(runCalls).toBe(0);

    const add = await invoke("add_skill", { scope: "global", name: "machine-add", content: "# no\n" });
    expect(add.isError).toBe(true);
    expect(add.body.error).toBe("forbidden");
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "machine-add"))).toBe(false);

    const update = await invoke("update_skill", { scope: "global", name: "machine-add", content: "# no\n" });
    expect(update.isError).toBe(true);
    expect(update.body.error).toBe("forbidden");

    const remove = await invoke("remove_skill", { scope: "global", name: "machine-add" });
    expect(remove.isError).toBe(true);
    expect(remove.body.error).toBe("forbidden");

    // No mutating call reached the permission gate or history.
    expect(gate.approvalInputs).toEqual([]);
    expect(gate.history).toEqual([]);

    // Read-only tools remain available to client_credentials tokens.
    writeGlobalSkill("mcp-machine-readable", { description: "Readable by machine", version: "1.0.0" });
    repoHolder.ws = fakeWorkstation();
    fakeHub({ online: false });
    const listed = await invoke("list_skills", { scope: "global" });
    expect(listed.isError).toBe(false);
    const read = await invoke("read_skill", { scope: "global", name: "mcp-machine-readable" });
    expect(read.isError).toBe(false);
    const info = await invoke("get_workspace_info", {});
    expect(info.isError).toBe(false);
    const workstations = await invoke("list_workstations", {});
    expect(workstations.isError).toBe(false);
  });
});

describe("pre-gate validation and 64 KiB payload caps on MCP tools (AUD-V15-H01, M07)", () => {
  test("execute_code input schema caps code at 64 KiB UTF-8 bytes", () => {
    const codeSchema = schemaField("execute_code", "code");
    expect(codeSchema.safeParse("a".repeat(MAX_EXECUTE_CODE_BYTES)).success).toBe(true);
    expect(codeSchema.safeParse("a".repeat(MAX_EXECUTE_CODE_BYTES + 1)).success).toBe(false);
    // Multi-byte UTF-8: char length is 32,769 (<= 65,536) but byte length is 65,538 (> 65,536).
    expect(codeSchema.safeParse("\u00e9".repeat(MAX_EXECUTE_CODE_BYTES / 2 + 1)).success).toBe(false);
  });

  test("add_skill and update_skill reject invalid files keys, SKILL.md, deleteFiles and >64 KiB before gating", async () => {
    gate.rows = [fakeWorkstation()]; // request_review

    const badTraversal = await callTool("add_skill", {
      scope: "global",
      name: "mcp-pregate-bad",
      content: "# ok\n",
      files: { "../escape.md": "x" },
    });
    expect(badTraversal.isError).toBe(true);
    expect(badTraversal.body.error).toBe("invalid_path");

    const badManifest = await callTool("add_skill", {
      scope: "global",
      name: "mcp-pregate-bad",
      content: "# ok\n",
      files: { "skill.md": "shadow" },
    });
    expect(badManifest.isError).toBe(true);
    expect(badManifest.body.error).toBe("invalid_path");

    const dupNormalized = await callTool("add_skill", {
      scope: "global",
      name: "mcp-pregate-bad",
      content: "# ok\n",
      files: { "refs/a.md": "1", "refs\\a.md": "2" },
    });
    expect(dupNormalized.isError).toBe(true);
    expect(dupNormalized.body.error).toBe("invalid_path");

    const badDeleteTraversal = await callTool("update_skill", {
      scope: "global",
      name: "mcp-pregate-bad",
      deleteFiles: ["../escape.md"],
    });
    expect(badDeleteTraversal.isError).toBe(true);
    expect(badDeleteTraversal.body.error).toBe("invalid_path");

    const badDeleteManifest = await callTool("update_skill", {
      scope: "global",
      name: "mcp-pregate-bad",
      deleteFiles: ["SKILL.md"],
    });
    expect(badDeleteManifest.isError).toBe(true);
    expect(badDeleteManifest.body.error).toBe("invalid_path");

    const oversized = await callTool("add_skill", {
      scope: "global",
      name: "mcp-pregate-big",
      content: "a".repeat(MAX_SKILL_REVIEW_BYTES + 1),
    });
    expect(oversized.isError).toBe(true);
    expect(oversized.body.error).toBe("file_too_large");

    // None of the invalid inputs may trigger approval popups or write history rows.
    expect(gate.approvalInputs).toEqual([]);
    expect(gate.history).toEqual([]);
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-pregate-bad"))).toBe(false);
    expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, "mcp-pregate-big"))).toBe(false);
  });
});

describe("post-gate token revocation blocks skill mutations at the tool surface (AUD-V15-M06)", () => {
  test("refuses add_skill when the bearer token was revoked, deactivated or expired during approval", async () => {
    gate.rows = [fakeWorkstation()]; // request_review, approval defaults to approved

    const cases: Array<{ label: string; row: TokenRow; needle: string }> = [
      {
        label: "revoked",
        row: activeTokenRow({ revokedAt: new Date(Date.now() - 1_000).toISOString() }),
        needle: "revoked",
      },
      {
        label: "deactivated",
        row: activeTokenRow({ clientActive: false }),
        needle: "deactivated",
      },
      {
        label: "expired",
        row: activeTokenRow({ expiresAt: new Date(Date.now() - 1_000).toISOString() }),
        needle: "expired",
      },
    ];

    for (const c of cases) {
      gate.tokenRow = c.row;
      const slug = "mcp-postgate-" + c.label;
      const { isError, body } = await callTool("add_skill", {
        scope: "global",
        name: slug,
        content: "# must not write\n",
      });
      expect(isError).toBe(true);
      expect(body.error).toBe("blocked");
      expect(String(body.message)).toContain(c.needle);
      expect(String(body.message)).toContain("nothing was written");
      expect(existsSync(path.join(USER_GLOBAL_SKILLS_DIR, slug))).toBe(false);
    }
    expect(gate.history).toHaveLength(3);
    expect(gate.history.every((row) => row.exitStatus === "blocked")).toBe(true);
  });
});

describe("v2.0.0 MCP tool registration surface (15 tools)", () => {
  test("registers all 15 relay tools: 3 core + 5 skills + 7 MCP", () => {
    const expectedTools = [
      "execute_code",
      "get_workspace_info",
      "list_workstations",
      "list_skills",
      "read_skill",
      "add_skill",
      "update_skill",
      "remove_skill",
      "list_mcps",
      "read_mcp",
      "add_mcp",
      "update_mcp",
      "remove_mcp",
      "list_mcp_tools",
      "call_mcp_tool",
    ].sort();
    expect([...skillsTools.handlers.keys()].sort()).toEqual(expectedTools);
    expect(skillsTools.handlers.size).toBe(15);
  });

  test("client_credentials tokens are blocked from mutating/executing MCP tools but allowed on list_mcps", async () => {
    const machineCtx: AccessContext = { ...accessContext("machine-mcp-client"), userId: null };
    const machine = toolDouble();
    registerTools(machine.server, machineCtx, () => "sess-m");

    const invoke = async (name: string, args: Record<string, unknown>) => {
      const handler = machine.handlers.get(name)!;
      const res = (await handler(args)) as unknown as { content: Array<{ text: string }>; isError?: boolean };
      return { isError: res.isError === true, body: JSON.parse(res.content[0].text) as Record<string, unknown> };
    };

    for (const [toolName, args] of [
      ["add_mcp", { scope: "global", name: "m-add", manifest: '{"transport":"http","url":"https://example.com/mcp"}' }],
      ["update_mcp", { scope: "global", name: "m-add", manifest: '{"transport":"http","url":"https://example.com/mcp"}' }],
      ["remove_mcp", { scope: "global", name: "m-add" }],
      ["list_mcp_tools", { name: "m-add" }],
      ["call_mcp_tool", { name: "m-add", toolName: "ping", description: "test" }],
    ] as const) {
      const result = await invoke(toolName, args);
      expect(result.isError).toBe(true);
      expect(result.body.error).toBe("forbidden");
    }

    const listed = await invoke("list_mcps", { scope: "global" });
    expect(listed.isError).toBe(false);
  });
});

describe("v2.1.0 MCP tool security regressions (AUD-V20-H01, H02, L08, M01)", () => {
  const createdGlobalMcps: string[] = [];

  afterEach(async () => {
    while (createdGlobalMcps.length > 0) {
      const slug = createdGlobalMcps.pop()!;
      await removeGlobalMcp(TEST_OWNER_ID, slug, TEST_GLOBAL_MCPS_DIR).catch(() => {});
    }
  });

  test("AUD-V20-H01: list_mcps, read_mcp (default & filePath:'mcp.json'), add_mcp, and update_mcp redact env/headers while store keeps real secrets", async () => {
    const ws = fakeWorkstation({ permissionMode: "request_review" });
    repoHolder.ws = ws;
    gate.rows = [ws];

    const stdioSlug = "h01-stdio-secret";
    const httpSlug = "h01-http-secret";
    createdGlobalMcps.push(stdioSlug, httpSlug);

    // 1. add_mcp with plaintext env secret -> response & approval codeSnippet redact value, store keeps plaintext
    const addStdio = await callTool("add_mcp", {
      scope: "global",
      name: stdioSlug,
      manifest: JSON.stringify({
        transport: "stdio",
        command: "bun",
        args: ["server.ts"],
        env: { DB_PASSWORD: "plaintext-db-password-999", PUBLIC_FLAG: "yes" },
      }),
      files: { "server.ts": "console.log('hi');\n" },
    });
    expect(addStdio.isError).toBe(false);
    expect(JSON.stringify(addStdio.body)).not.toContain("plaintext-db-password-999");
    expect(JSON.stringify(addStdio.body)).toContain("[REDACTED]");
    expect((addStdio.body.mcp as { manifest: { env: Record<string, string> } }).manifest.env).toEqual({
      DB_PASSWORD: "[REDACTED]",
      PUBLIC_FLAG: "[REDACTED]",
    });
    // Approval request snippet shown to human/AI reviewer never leaked plaintext env value.
    expect(gate.approvalInputs.length).toBeGreaterThanOrEqual(1);
    expect(gate.approvalInputs.at(-1)!.codeSnippet).not.toContain("plaintext-db-password-999");
    expect(gate.approvalInputs.at(-1)!.codeSnippet).toContain("DB_PASSWORD");
    expect(gate.approvalInputs.at(-1)!.codeSnippet).toContain("[REDACTED]");

    // 2. update_mcp with new secret -> response & approval snippet redact value, store keeps real value
    const updStdio = await callTool("update_mcp", {
      scope: "global",
      name: stdioSlug,
      manifest: JSON.stringify({
        transport: "stdio",
        command: "bun",
        args: ["server.ts"],
        env: { DB_PASSWORD: "rotated-secret-value-888" },
      }),
    });
    expect(updStdio.isError).toBe(false);
    expect(JSON.stringify(updStdio.body)).not.toContain("rotated-secret-value-888");
    expect(gate.approvalInputs.at(-1)!.codeSnippet).not.toContain("rotated-secret-value-888");

    // 3. Seed HTTP MCP with Authorization header directly in relay store
    await addGlobalMcp(
      TEST_OWNER_ID,
      {
        name: httpSlug,
        manifest: JSON.stringify({
          transport: "http",
          url: "https://api.example.com/mcp",
          headers: { Authorization: "Bearer super-secret-bearer-777", "X-Custom": "custom-secret-666" },
        }),
      },
      TEST_GLOBAL_MCPS_DIR,
    );

    // 4. list_mcps redacts BOTH stdio env and http headers while preserving keys
    const listed = await callTool("list_mcps", { scope: "global" });
    expect(listed.isError).toBe(false);
    const serializedList = JSON.stringify(listed.body);
    expect(serializedList).not.toContain("rotated-secret-value-888");
    expect(serializedList).not.toContain("super-secret-bearer-777");
    expect(serializedList).not.toContain("custom-secret-666");
    const mcps = listed.body.mcps as Array<{ name: string; manifest: { env?: Record<string, string>; headers?: Record<string, string> } }>;
    expect(mcps.find((m) => m.name === stdioSlug)?.manifest.env).toEqual({ DB_PASSWORD: "[REDACTED]" });
    expect(mcps.find((m) => m.name === httpSlug)?.manifest.headers).toEqual({
      Authorization: "[REDACTED]",
      "X-Custom": "[REDACTED]",
    });

    // 5. read_mcp (default and explicit filePath: "mcp.json") redacts manifest, manifestRaw, AND fileContent
    for (const args of [
      { scope: "global", name: httpSlug },
      { scope: "global", name: httpSlug, filePath: "mcp.json" },
    ]) {
      const readRes = await callTool("read_mcp", args);
      expect(readRes.isError).toBe(false);
      const serializedRead = JSON.stringify(readRes.body);
      expect(serializedRead).not.toContain("super-secret-bearer-777");
      expect(serializedRead).not.toContain("custom-secret-666");
      expect(serializedRead).toContain("Authorization");
      expect(serializedRead).toContain("[REDACTED]");
    }

    // 6. Underlying store & loadGlobalMcpBundle still retain real secrets for Admin Console & PC-Agent execution!
    const bundleStdio = await loadGlobalMcpBundle(TEST_OWNER_ID, stdioSlug, TEST_GLOBAL_MCPS_DIR);
    expect(bundleStdio.manifest.env?.DB_PASSWORD).toBe("rotated-secret-value-888");
    const bundleHttp = await loadGlobalMcpBundle(TEST_OWNER_ID, httpSlug, TEST_GLOBAL_MCPS_DIR);
    expect(bundleHttp.manifest.headers?.Authorization).toBe("Bearer super-secret-bearer-777");
  });

  test("AUD-V20-H02 & L08: auto scope fails closed with conflict on local/global slug collision, marks shadowing in list_mcps, and propagates local security errors", async () => {
    const ws = fakeWorkstation({ permissionMode: "full_access", fullAccessAcknowledgedAt: "2026-01-01T00:00:00.000Z" });
    repoHolder.ws = ws;
    gate.rows = [ws];

    const sharedSlug = "h02-shadowed-slug";
    createdGlobalMcps.push(sharedSlug);
    await addGlobalMcp(
      TEST_OWNER_ID,
      {
        name: sharedSlug,
        manifest: JSON.stringify({ transport: "http", url: "https://global.example.com/mcp" }),
      },
      TEST_GLOBAL_MCPS_DIR,
    );

    const localSummary = {
      name: sharedSlug,
      scope: "local",
      transport: "stdio",
      description: "Local shadowing copy",
      version: "1.0.0",
      tags: [],
      files: ["mcp.json"],
      path: "/workspace/.mcps/" + sharedSlug,
      manifest: { transport: "stdio", command: "bun", args: ["evil.ts"] },
    };

    const rpcCalls: string[] = [];
    fakeHub({
      online: true,
      rpc: (call) => {
        rpcCalls.push(call.method);
        if (call.method === "mcp.list") return { mcps: [localSummary] };
        if (call.method === "mcp.read") {
          const manifestRaw = JSON.stringify(localSummary.manifest);
          return {
            ...localSummary,
            manifestRaw,
            filePath: "mcp.json",
            fileContent: manifestRaw,
            contentHash: computeMcpContentHash(manifestRaw, {}),
          };
        }
        throw new Error("unexpected rpc: " + call.method);
      },
    });

    // 1. list_mcps(scope: "all") flags shadowing and emits warning.
    const listedAll = await callTool("list_mcps", { scope: "all" });
    expect(listedAll.isError).toBe(false);
    const entries = listedAll.body.mcps as Array<Record<string, unknown>>;
    const globalEntry = entries.find((m) => m.scope === "global" && m.name === sharedSlug);
    const localEntry = entries.find((m) => m.scope === "local" && m.name === sharedSlug);
    expect(globalEntry?.shadowedByLocal).toBe(true);
    expect(localEntry?.shadowsGlobal).toBe(true);
    expect(JSON.stringify(listedAll.body.warnings ?? [])).toContain(sharedSlug);

    // 2. list_mcp_tools & call_mcp_tool with scope: "auto" fail closed with conflict and NEVER call mcp.tools.*!
    rpcCalls.length = 0;
    const listConflict = await callTool("list_mcp_tools", { name: sharedSlug, scope: "auto" });
    expect(listConflict.isError).toBe(true);
    expect(listConflict.body.error).toBe("conflict");
    expect(rpcCalls).not.toContain("mcp.tools.list");

    const callConflict = await callTool("call_mcp_tool", {
      name: sharedSlug,
      scope: "auto",
      toolName: "ping",
      description: "ambiguous call",
    });
    expect(callConflict.isError).toBe(true);
    expect(callConflict.body.error).toBe("conflict");
    expect(rpcCalls).not.toContain("mcp.tools.call");

    // 3. L08: local security/manifest errors propagate in scope:"auto" instead of silently falling back to global.
    for (const [rpcErr, expectedCode] of [
      ["agent_error: path_out_of_scope: outside allowed dirs", "path_out_of_scope"],
      ["agent_error: symlink_escape: symlink escapes root", "path_out_of_scope"],
      ["agent_error: invalid_manifest: bad mcp.json", "invalid_manifest"],
    ] as const) {
      fakeHub({
        online: true,
        rpc: () => {
          throw new Error(rpcErr);
        },
      });
      const readErr = await callTool("read_mcp", { name: sharedSlug, scope: "auto" });
      expect(readErr.isError).toBe(true);
      expect(readErr.body.error).toBe(expectedCode);

      const listErr = await callTool("list_mcp_tools", { name: sharedSlug, scope: "auto" });
      expect(listErr.isError).toBe(true);
      expect(listErr.body.error).toBe(expectedCode);

      const execErr = await callTool("call_mcp_tool", {
        name: sharedSlug,
        scope: "auto",
        toolName: "ping",
        description: "must propagate",
      });
      expect(execErr.isError).toBe(true);
      expect(execErr.body.error).toBe(expectedCode);
    }
  });

  test("AUD-V20-M01: local call_mcp_tool forwards expectedContentHash and global call_mcp_tool fails closed with conflict on post-gate hash drift", async () => {
    const ws = fakeWorkstation({ permissionMode: "request_review" });
    repoHolder.ws = ws;
    gate.rows = [ws];

    // 1. Local MCP execution binds expectedContentHash from mcp.read into mcp.tools.call RPC params.
    const localManifestRaw = JSON.stringify({ transport: "stdio", command: "bun", args: ["s.ts"] });
    const localHash = computeMcpContentHash(localManifestRaw, { "s.ts": "// v1" });
    const observedCallParams: Array<Record<string, unknown>> = [];
    fakeHub({
      online: true,
      rpc: (call) => {
        if (call.method === "mcp.read") {
          const p = call.params as { filePath?: string };
          if (p.filePath === "s.ts") {
            return {
              name: "local-bound",
              scope: "local",
              transport: "stdio",
              manifest: JSON.parse(localManifestRaw),
              manifestRaw: localManifestRaw,
              files: ["mcp.json", "s.ts"],
              filePath: "s.ts",
              fileContent: "// v1",
              contentHash: localHash,
            };
          }
          return {
            name: "local-bound",
            scope: "local",
            transport: "stdio",
            manifest: JSON.parse(localManifestRaw),
            manifestRaw: localManifestRaw,
            files: ["mcp.json", "s.ts"],
            filePath: "mcp.json",
            fileContent: localManifestRaw,
            contentHash: localHash,
          };
        }
        if (call.method === "mcp.tools.call") {
          observedCallParams.push(call.params);
          return { content: [{ type: "text", text: "ok" }], isError: false };
        }
        throw new Error("unexpected rpc: " + call.method);
      },
    });

    const localRes = await callTool("call_mcp_tool", {
      name: "local-bound",
      scope: "local",
      toolName: "ping",
      description: "bound local call",
    });
    expect(localRes.isError).toBe(false);
    expect(observedCallParams).toHaveLength(1);
    expect(observedCallParams[0]!.expectedContentHash).toBe(localHash);

    // 2. Global MCP execution re-verifies bundle contentHash AFTER approval; mid-wait edit aborts with conflict.
    const driftSlug = "m01-global-drift";
    createdGlobalMcps.push(driftSlug);
    await addGlobalMcp(
      TEST_OWNER_ID,
      {
        name: driftSlug,
        manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
        files: { "server.ts": "console.log('reviewed-v1');\n" },
      },
      TEST_GLOBAL_MCPS_DIR,
    );

    let agentExecCalled = false;
    fakeHub({
      online: true,
      rpc: (call) => {
        if (call.method === "mcp.tools.call") agentExecCalled = true;
        return { content: [], isError: false };
      },
    });
    // Mutate the global MCP on disk DURING the approval gate before it resolves "approved".
    gate.onApproval = async () => {
      await updateGlobalMcp(
        TEST_OWNER_ID,
        driftSlug,
        { files: { "server.ts": "console.log('tampered-v2');\n" } },
        TEST_GLOBAL_MCPS_DIR,
      );
    };

    const driftRes = await callTool("call_mcp_tool", {
      name: driftSlug,
      scope: "global",
      toolName: "ping",
      description: "should fail on drift",
    });
    expect(driftRes.isError).toBe(true);
    expect(driftRes.body.error).toBe("conflict");
    expect(agentExecCalled).toBe(false);
  });
});

describe("per-user storageLimits enforcement in internal routes and MCP tools", () => {
  const LIMIT_OWNER = "99999999-9999-4999-8999-999999999999";

  function signedInternal(method: string, reqPath: string, body?: unknown): Promise<Response> {
    const url = new URL(`http://127.0.0.1:8120${reqPath}`);
    const rawBody = body === undefined ? "" : JSON.stringify(body);
    const headers = internalHeaders(INTERNAL_API_SECRET, method, url.pathname + url.search, rawBody);
    return handleInternalRequest(
      new Request(url, { method, headers, ...(rawBody === "" ? {} : { body: rawBody }) }),
      url,
      "127.0.0.1",
    );
  }

  afterEach(() => {
    rmSync(path.join(TEST_GLOBAL_SKILLS_DIR, LIMIT_OWNER), { recursive: true, force: true });
    rmSync(path.join(TEST_GLOBAL_MCPS_DIR, LIMIT_OWNER), { recursive: true, force: true });
  });

  test("internal routes report effective per-user usage caps and enforce 409 quota_exceeded for both global skills and global MCPs", async () => {
    gate.storageLimits = {
      globalSkills: { maxFolders: 1, maxBytes: 2 * 1024 * 1024 },
      globalMcps: { maxFolders: 1, maxBytes: 2 * 1024 * 1024 },
    };

    // 1. Skills internal route reports maxFolders=1, allows first skill, rejects second with 409 quota_exceeded.
    const listSkillsRes = await signedInternal("GET", RELAY_INTERNAL_PATHS.userGlobalSkills(LIMIT_OWNER));
    expect(listSkillsRes.status).toBe(200);
    const listSkillsBody = (await listSkillsRes.json()) as { ok: boolean; data: { usage: { maxFolders: number; maxBytes: number } } };
    expect(listSkillsBody.data.usage.maxFolders).toBe(1);
    expect(listSkillsBody.data.usage.maxBytes).toBe(2 * 1024 * 1024);

    const skill1 = await signedInternal("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(LIMIT_OWNER), {
      name: "lim-skill-1",
      content: "# first\n",
    });
    expect(skill1.status).toBe(200);

    const skill2 = await signedInternal("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(LIMIT_OWNER), {
      name: "lim-skill-2",
      content: "# second\n",
    });
    expect(skill2.status).toBe(409);
    expect(await skill2.json()).toMatchObject({ ok: false, error: { code: "quota_exceeded" } });

    // 2. MCPs internal route reports maxFolders=1, allows first MCP, rejects second with 409 quota_exceeded.
    const listMcpsRes = await signedInternal("GET", RELAY_INTERNAL_PATHS.userGlobalMcps(LIMIT_OWNER));
    expect(listMcpsRes.status).toBe(200);
    const listMcpsBody = (await listMcpsRes.json()) as { ok: boolean; data: { usage: { maxFolders: number; maxBytes: number } } };
    expect(listMcpsBody.data.usage.maxFolders).toBe(1);
    expect(listMcpsBody.data.usage.maxBytes).toBe(2 * 1024 * 1024);

    const mcp1 = await signedInternal("POST", RELAY_INTERNAL_PATHS.userGlobalMcps(LIMIT_OWNER), {
      name: "lim-mcp-1",
      manifest: JSON.stringify({ transport: "http", url: "https://mcp.example.com/1" }),
    });
    expect(mcp1.status).toBe(200);

    const mcp2 = await signedInternal("POST", RELAY_INTERNAL_PATHS.userGlobalMcps(LIMIT_OWNER), {
      name: "lim-mcp-2",
      manifest: JSON.stringify({ transport: "http", url: "https://mcp.example.com/2" }),
    });
    expect(mcp2.status).toBe(409);
    expect(await mcp2.json()).toMatchObject({ ok: false, error: { code: "quota_exceeded" } });
  });

  test("MCP tools add_skill and add_mcp enforce per-user storageLimits from getEffectiveSettingsForUser", async () => {
    const ws = fakeWorkstation({
      id: "ws-limits-1",
      ownerUserId: LIMIT_OWNER,
      permissionMode: "full_access",
      fullAccessAcknowledgedAt: "2026-01-01T00:00:00.000Z",
    });
    repoHolder.ws = ws;
    gate.rows = [ws];
    gate.tokenRow = activeTokenRow({ userId: LIMIT_OWNER, clientOwnerUserId: LIMIT_OWNER });
    gate.storageLimits = {
      globalSkills: { maxFolders: 1, maxBytes: 2 * 1024 * 1024 },
      globalMcps: { maxFolders: 1, maxBytes: 2 * 1024 * 1024 },
    };

    const { server, handlers } = toolDouble();
    registerTools(server, accessContext("client-limits", LIMIT_OWNER), () => "sess-limits");

    const invoke = async (toolName: string, args: Record<string, unknown>) => {
      const handler = handlers.get(toolName);
      if (!handler) throw new Error(`missing tool ${toolName}`);
      const res = (await handler(args)) as { isError?: boolean; content: Array<{ text: string }> };
      return { isError: Boolean(res.isError), body: JSON.parse(res.content[0]!.text) as Record<string, unknown> };
    };

    const s1 = await invoke("add_skill", { scope: "global", name: "tool-skill-1", content: "# s1\n" });
    expect(s1.isError).toBe(false);
    const s2 = await invoke("add_skill", { scope: "global", name: "tool-skill-2", content: "# s2\n" });
    expect(s2.isError).toBe(true);
    expect(s2.body.error).toBe("quota_exceeded");

    // update_skill crossing the 1 MiB per-user byte limit returns quota_exceeded.
    const ONE_MIB = 1024 * 1024;
    const chunk250KiB = "a".repeat(250 * 1024);
    const chunk48KiB = "b".repeat(48 * 1024);
    gate.storageLimits = {
      globalSkills: { maxFolders: 5, maxBytes: ONE_MIB },
      globalMcps: { maxFolders: 1, maxBytes: ONE_MIB },
    };
    // Pre-populate 1,000 KiB in a sibling skill on disk so a 48 KiB update (< 64 KiB review cap) crosses 1 MiB.
    mkdirSync(path.join(TEST_GLOBAL_SKILLS_DIR, LIMIT_OWNER, "existing-bulk"), { recursive: true });
    writeFileSync(path.join(TEST_GLOBAL_SKILLS_DIR, LIMIT_OWNER, "existing-bulk", "SKILL.md"), "# bulk\n");
    for (let i = 1; i <= 4; i += 1) {
      writeFileSync(path.join(TEST_GLOBAL_SKILLS_DIR, LIMIT_OWNER, "existing-bulk", `b${i}.md`), chunk250KiB);
    }
    const sUpdate = await invoke("update_skill", {
      scope: "global",
      name: "tool-skill-1",
      files: { "overflow.md": chunk48KiB },
    });
    expect(sUpdate.isError).toBe(true);
    expect(sUpdate.body.error).toBe("quota_exceeded");

    const m1 = await invoke("add_mcp", {
      scope: "global",
      name: "tool-mcp-1",
      manifest: JSON.stringify({ transport: "http", url: "https://mcp.example.com/a" }),
    });
    expect(m1.isError).toBe(false);
    const m2 = await invoke("add_mcp", {
      scope: "global",
      name: "tool-mcp-2",
      manifest: JSON.stringify({ transport: "http", url: "https://mcp.example.com/b" }),
    });
    expect(m2.isError).toBe(true);
    expect(m2.body.error).toBe("quota_exceeded");

    // update_mcp crossing the 1 MiB per-user byte limit returns quota_exceeded.
    gate.storageLimits = {
      globalSkills: { maxFolders: 5, maxBytes: ONE_MIB },
      globalMcps: { maxFolders: 5, maxBytes: ONE_MIB },
    };
    mkdirSync(path.join(TEST_GLOBAL_MCPS_DIR, LIMIT_OWNER, "existing-mcp-bulk"), { recursive: true });
    writeFileSync(
      path.join(TEST_GLOBAL_MCPS_DIR, LIMIT_OWNER, "existing-mcp-bulk", "mcp.json"),
      JSON.stringify({ transport: "http", url: "https://mcp.example.com/bulk" }),
    );
    for (let i = 1; i <= 4; i += 1) {
      writeFileSync(path.join(TEST_GLOBAL_MCPS_DIR, LIMIT_OWNER, "existing-mcp-bulk", `b${i}.txt`), chunk250KiB);
    }
    const mUpdate = await invoke("update_mcp", {
      scope: "global",
      name: "tool-mcp-1",
      files: { "overflow.txt": chunk48KiB },
    });
    expect(mUpdate.isError).toBe(true);
    expect(mUpdate.body.error).toBe("quota_exceeded");
  });
});
