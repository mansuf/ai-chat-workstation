/**
 * Pure logic behind the admin routes: the cases below need no MySQL and no relay process, which is
 * why they live here instead of beside the request handlers.
 */
import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import {
  closeClientSessionsPath,
  DEFAULT_USER_STORAGE_LIMITS,
  INTERNAL_NONCE_HEADER,
  INTERNAL_SIGNATURE_HEADER,
  INTERNAL_TIMESTAMP_HEADER,
  MAX_SKILL_FILE_BYTES,
  MAX_SKILL_FILES,
  parseTrustedProxies,
  PathScopeError,
  RELAY_INTERNAL_PATHS,
  STORAGE_LIMIT_BOUNDS,
  type AdminProcInfo,
  type ConfigSyncStatus,
  type LiveWorkstation,
  type PublicBootstrapResponse,
  type SettingsView,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { retryWithBackoff } from "../packages/admin-server/src/auth/bootstrap.ts";
import { isPublicApiRoute, requiresCsrf } from "../packages/admin-server/src/auth/csrf.ts";
import { FALLBACK_RELAY_MCP_URL, FALLBACK_RELAY_WS_URL, resetEnvCache } from "../packages/admin-server/src/env.ts";
import { API_SECURITY_HEADERS, ApiError, type Ctx } from "../packages/admin-server/src/http.ts";
import { resolveApiClientIp } from "../packages/admin-server/src/index.ts";
import { handleInternalEvents, MAX_INTERNAL_EVENT_BYTES } from "../packages/admin-server/src/internal/events.ts";
import { internalPeerProblem } from "../packages/admin-server/src/internal/peer-guard.ts";
import { hub } from "../packages/admin-server/src/realtime/hub.ts";
import { assertSafeRelayPath, RELAY_TIMEOUT_MS, RelayError } from "../packages/admin-server/src/relay-client.ts";
import {
  DETAIL_COLUMNS,
  escapeLikePattern,
  HISTORY_SEARCH_COLUMNS,
  historySearchCondition,
  LIST_COLUMNS,
  listHistory,
  MAX_HISTORY_SEARCH_CHARS,
  toFilterDate,
} from "../packages/admin-server/src/routes/history.ts";
import {
  closeClientSessions,
  closeClientSessionsDetailed,
  createClient,
  createSchema as createClientSchema,
  DEFAULT_GRANT_TYPES,
  deleteClient,
  GRANT_TYPES,
  patchRevokesSessions,
  patchSchema as patchClientSchema,
  redirectUriProblem,
  REVOKE_ACTIVE_TOKENS_SQL,
  REVOKE_UNUSED_AUTH_CODES_SQL,
  ROTATE_CLIENT_SECRET_SQL,
  ROTATE_OWNED_CLIENT_SECRET_SQL,
  rotateClientSecret,
  updateClient as updateOauthClient,
} from "../packages/admin-server/src/routes/oauth-clients.ts";
import {
  changePassword,
  createConcurrencyLimiter,
  DELETE_ACCOUNT_PHRASE,
  deleteAccount,
  deleteAccountSchema,
  FAILURE_WINDOW_MS,
  type FailureEntry,
  isRateLimitedIn,
  login,
  MAX_CONCURRENT_ARGON2,
  MAX_IP_FAILURES,
  MAX_PASSWORD_BYTES,
  MAX_QUEUED_ARGON2,
  MAX_TRACKED_FAILURES,
  MAX_USER_PASSWORD_FAILURES,
  passwordSchema,
  publicBootstrap,
  recordFailureIn,
  refundFailureIn,
  SemaphoreBusyError,
} from "../packages/admin-server/src/routes/auth.ts";
import { hashPassword } from "../packages/admin-server/src/auth/password.ts";
import {
  AUTO_SHELL_PREFERENCE,
  checkAbsoluteDirectory,
  disconnectAgentAfterRotation,
  initialShellPreference,
  patchSchema as patchWorkstationSchema,
  reconcileWorkstations,
  shellSchema,
  syncWorkstationConfig,
  updateWorkstation,
  validateLocalSkillsDirs,
} from "../packages/admin-server/src/routes/workstations.ts";
import {
  clampTailLines,
  DEFAULT_TAIL_LINES,
  getProcessStatus,
  killProcess,
  killProcessSchema,
  listAllProcesses,
  listWorkstationProcesses,
  mapWithConcurrency,
  MAX_PROCESS_FANOUT_CONCURRENCY,
  MAX_TAIL_LINES,
  MIN_TAIL_LINES,
  PROC_STOP_TIMEOUT_MS,
  processStatusPath,
  stopProcess,
  stopProcessSchema,
  validatePathParam,
} from "../packages/admin-server/src/routes/processes.ts";
import {
  createGlobalSkillSchema,
  deleteGlobalSkill,
  getGlobalSkill,
  MAX_SKILL_NAME_CHARS,
  skillFilesSchema,
  updateGlobalSkill,
  updateGlobalSkillSchema,
  userGlobalSkillPath,
} from "../packages/admin-server/src/routes/skills.ts";
import { readSettings, replaceSettings } from "../packages/admin-server/src/routes/settings.ts";

/* ------------------------------------------------------------------------------------------------
 * v1.5.0 admin routes (REVISION_PLAN 4.3): the handlers themselves, plus the seams they reach.
 *
 * Every handler below reads MySQL through @ai-chat-workstation/shared and talks to the relay through relay-client.ts,
 * and this suite has neither. Both modules are replaced through mock.module, and both stubs delegate
 * to the real module whenever their flag is off: the whole run shares one module registry, so a stub
 * left installed would answer for another test file.
 * ---------------------------------------------------------------------------------------------- */

interface DbWrite {
  sql: string;
  params: unknown[];
}

interface RelayCall {
  method: string;
  path: string;
  body: unknown;
  timeoutMs: number | undefined;
}

const realShared = await import("@ai-chat-workstation/shared");
const realSharedQuery = realShared.query;
const realSharedQueryOne = realShared.queryOne;
const realSharedExecute = realShared.execute;
const realSharedWithTransaction = realShared.withTransaction;
const realRelayClient = await import("../packages/admin-server/src/relay-client.ts");
const realRelayCall = realRelayClient.relayCall;

/** One ordered log of every write and every relay call, so "written, then pushed" is assertable. */
const trace: string[] = [];

const TEST_USER_ID = "11111111-1111-4111-8111-111111111111";
const WS_1 = "aaaa1111-1111-4111-8111-111111111111";
const WS_2 = "bbbb2222-2222-4222-8222-222222222222";
const WS_3 = "cccc3333-3333-4333-8333-333333333333";
const WS_MISSING = "dddd4444-4444-4444-8444-444444444444";
const LIVE_WORKSTATIONS_PATH = `${RELAY_INTERNAL_PATHS.workstations}?ownerUserId=${TEST_USER_ID}`;

const ADMIN_SESSION = {
  sessionId: "sess-1",
  userId: TEST_USER_ID,
  username: "alice",
  email: "alice@example.com",
  isActive: true,
  csrfToken: "csrf-token-1",
  expiresAt: "2099-01-01T00:00:00.000Z",
};

const db = {
  /** True only while a test in this file runs; false delegates to the real pool. */
  active: false,
  workstations: [] as unknown[],
  clients: [] as unknown[],
  settings: [] as unknown[],
  userSettings: [] as unknown[],
  users: [] as unknown[],
  sessions: [] as unknown[],
  /** affectedRows a revoke reports: the counters in the response are the database's answer, not a constant. */
  revokedTokens: 2,
  usedAuthCodes: 1,
  freezeAffectedRows: 1,
  reads: [] as DbWrite[],
  writes: [] as DbWrite[],
};

function selectRows(sql: string, params: unknown[] = []): unknown[] {
  db.reads.push({ sql, params });
  if (/FROM workstations/.test(sql)) return db.workstations;
  if (/FROM oauth_clients/.test(sql)) return db.clients;
  if (/FROM system_settings/.test(sql)) return db.settings;
  if (/FROM user_settings/.test(sql)) return db.userSettings;
  if (/FROM admin_users/.test(sql)) return db.users;
  if (/FROM admin_sessions/.test(sql)) return db.sessions;
  return [];
}

function recordWrite(sql: string, params: unknown[] = []): { affectedRows: number } {
  db.writes.push({ sql, params });
  trace.push(`db ${sql}`);
  // The fake keeps the row a save just wrote, so a handler that reads its own write back sees it.
  if (sql.includes("system_settings")) {
    const key = params[0];
    db.settings = [
      ...db.settings.filter((row) => (row as { key?: unknown }).key !== key),
      { key, value_json: params[1] },
    ];
  }
  if (sql.includes("user_settings")) {
    const userId = params[0];
    db.userSettings = [
      ...db.userSettings.filter((row) => (row as { user_id?: unknown }).user_id !== userId),
      {
        user_id: userId,
        ai_review_json: params[1],
        ai_review_policy_json: params[2],
        approval_timeout_ms: params[3],
        max_output_bytes: params[4],
        updated_at: params[5],
        storage_limits_json: params[6] ?? null,
      },
    ];
  }
  if (sql.includes("INSERT INTO oauth_clients")) {
    db.clients = [
      {
        id: params[0],
        owner_user_id: params[1],
        client_id: params[2],
        name: params[4],
        description: params[5],
        redirect_uris: params[6],
        grant_types: params[7],
        scopes: params[8],
        is_active: params[9],
        created_at: params[10],
        updated_at: params[11],
      },
    ];
  }
  if (sql.includes("UPDATE admin_users SET is_active = 0")) return { affectedRows: db.freezeAffectedRows };
  if (sql.includes("oauth_tokens")) return { affectedRows: db.revokedTokens };
  if (sql.includes("oauth_auth_codes")) return { affectedRows: db.usedAuthCodes };
  return { affectedRows: 1 };
}

/** The connection withTransaction hands out: the same seam as a plain execute, without a commit. */
const fakeConnection = {
  execute: async (sql: string, params: unknown[] = []) => [recordWrite(sql, params), []] as const,
};

mock.module("@ai-chat-workstation/shared", () => ({
  ...realShared,
  query: async (sql: string, params: unknown[] = []): Promise<unknown[]> =>
    db.active ? selectRows(sql) : realSharedQuery(sql, params),
  queryOne: async (sql: string, params: unknown[] = []): Promise<unknown> =>
    db.active ? (selectRows(sql)[0] ?? null) : realSharedQueryOne(sql, params),
  execute: async (sql: string, params: unknown[] = []): Promise<unknown> =>
    db.active ? recordWrite(sql, params) : realSharedExecute(sql, params),
  withTransaction: async (work: (conn: unknown) => Promise<unknown>): Promise<unknown> =>
    db.active ? work(fakeConnection) : realSharedWithTransaction(work as never),
}));

const relay = {
  /** True only while a test in this file runs; false delegates to the real HMAC client. */
  active: false,
  calls: [] as RelayCall[],
  /** What the relay answers for a call. Unset is a relay that cannot be reached. */
  answer: null as ((call: RelayCall) => unknown) | null,
};

mock.module("../packages/admin-server/src/relay-client.ts", () => ({
  ...realRelayClient,
  relayCall: async (method: string, path: string, body?: unknown, timeoutMs?: number): Promise<unknown> => {
    if (!relay.active) return realRelayCall(method, path, body, timeoutMs);
    const call: RelayCall = { method, path, body, timeoutMs };
    relay.calls.push(call);
    trace.push(`relay ${method} ${path}`);
    if (!relay.answer) {
      throw new realRelayClient.RelayError("relay_unreachable", "relay request failed: connect ECONNREFUSED");
    }
    return relay.answer(call);
  },
}));

beforeEach(() => {
  db.active = true;
  db.workstations = [];
  db.clients = [];
  db.settings = [];
  db.userSettings = [];
  db.users = [];
  db.sessions = [];
  db.revokedTokens = 2;
  db.usedAuthCodes = 1;
  db.freezeAffectedRows = 1;
  db.reads = [];
  db.writes = [];
  relay.active = true;
  relay.calls = [];
  relay.answer = null;
  trace.length = 0;
});

afterEach(() => {
  db.active = false;
  relay.active = false;
  relay.answer = null;
});

/** The router's own ctx: a real Request and URL, so parseBody and searchParams behave as they do live. */
function fakeCtx(
  path: string,
  params: Record<string, string> = {},
  body?: unknown,
  method = "GET",
  extraHeaders: Record<string, string> = {},
  ip = "127.0.0.1",
  session: Ctx["session"] = ADMIN_SESSION,
): Ctx {
  const url = new URL(`http://admin.local${path}`);
  const headers: Record<string, string> = {};
  const init: RequestInit = { method };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    headers["content-type"] = "application/json";
  }
  Object.assign(headers, extraHeaders);
  if (Object.keys(headers).length > 0) init.headers = headers;
  return { req: new Request(url, init), url, params, session, ip };
}

/** The rejection contract is (status, code, message); a bare throw is not something the console can render. */
async function apiErrorOf(action: Promise<Response>): Promise<ApiError> {
  try {
    await action;
  } catch (err) {
    expect(err).toBeInstanceOf(ApiError);
    return err as ApiError;
  }
  throw new Error("the handler accepted a request it should have refused");
}

/** relayCall routing by path: an unexpected path is a test bug, not a silent 200. */
function answerByPath(answers: Record<string, (call: RelayCall) => unknown>): void {
  relay.answer = (call) => {
    const answer = answers[call.path];
    if (!answer) throw new Error(`unexpected relay call: ${call.method} ${call.path}`);
    return answer(call);
  };
}

function liveEntry(workstationId: string): LiveWorkstation {
  return {
    workstationId,
    hostname: "pc",
    osPlatform: "win32",
    agentVersion: "1.5.0",
    connectedAt: "2024-05-01T00:00:00.000Z",
    lastSeenAt: "2024-05-01T00:00:05.000Z",
  };
}

/** One MySQL row, hand-built because mapWorkstation is the mapper under the handlers. */
function workstationRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: WS_1,
    owner_user_id: TEST_USER_ID,
    name: "workstation-c",
    hostname: "workstation-c",
    os_platform: "win32",
    arch: "x64",
    agent_version: "1.5.0",
    status: "online",
    last_seen_at: "2024-05-01 00:00:05",
    active_folder: "/data/proj",
    allowed_directories: JSON.stringify(["/data"]),
    local_skills_dirs: JSON.stringify(["/data/skills"]),
    local_mcps_dirs: JSON.stringify([]),
    blocked_commands: JSON.stringify([]),
    blocked_commands_enabled: 1,
    shell_preference: JSON.stringify({ shell: "bash" }),
    permission_mode: "request_review",
    full_access_acknowledged_at: null,
    is_default: 0,
    created_at: "2024-01-01 00:00:00",
    updated_at: "2024-01-01 00:00:00",
    ...overrides,
  };
}

function clientRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "client-row-id",
    owner_user_id: TEST_USER_ID,
    client_id: "acw-abc123",
    name: "gemini-web",
    description: null,
    redirect_uris: JSON.stringify(["https://gemini.example.com/oauth/cb"]),
    grant_types: JSON.stringify(["authorization_code", "refresh_token"]),
    scopes: JSON.stringify(["mcp"]),
    is_active: 1,
    created_at: "2024-01-01 00:00:00",
    updated_at: "2024-01-01 00:00:00",
    ...overrides,
  };
}

function procFixture(overrides: Partial<AdminProcInfo> = {}): AdminProcInfo {
  return {
    procId: "proc-1",
    pid: 4001,
    command: "bun run dev",
    cwd: "/data/proj",
    status: "running",
    exitCode: null,
    signal: null,
    startedAt: "2024-05-01T00:00:00.000Z",
    endedAt: null,
    uptimeMs: 1_500,
    ownerId: "acw-abc123",
    ...overrides,
  };
}

const VALID_URIS = ["https://gemini.example.com/oauth/cb", "http://localhost:3000/cb"];

describe("OAuth client create schema (AUD-C08)", () => {
  test("a null description from the console is accepted", () => {
    const parsed = createClientSchema.safeParse({
      name: "gemini-web",
      description: null,
      redirectUris: VALID_URIS,
      scopes: ["mcp"],
    });
    expect(parsed.success).toBe(true);
    if (parsed.success) expect(parsed.data.description).toBeNull();
  });

  test("an omitted description and an over-long one behave like patch", () => {
    const base = { name: "gemini-web", redirectUris: VALID_URIS, scopes: ["mcp"] };
    expect(createClientSchema.safeParse(base).success).toBe(true);
    expect(patchClientSchema.safeParse({ description: null }).success).toBe(true);
    expect(createClientSchema.safeParse({ ...base, description: "x".repeat(513) }).success).toBe(false);
    expect(patchClientSchema.safeParse({ description: "x".repeat(513) }).success).toBe(false);
  });

  test("isActive is accepted by create and defaults to active", () => {
    const base = { name: "gemini-web", redirectUris: VALID_URIS, scopes: ["mcp"] };
    const inactive = createClientSchema.safeParse({ ...base, isActive: false });
    expect(inactive.success).toBe(true);
    if (inactive.success) expect(inactive.data.isActive ?? true).toBe(false);

    const omitted = createClientSchema.safeParse(base);
    expect(omitted.success).toBe(true);
    if (omitted.success) expect(omitted.data.isActive ?? true).toBe(true);

    expect(createClientSchema.safeParse({ ...base, isActive: "false" }).success).toBe(false);
  });
});

describe("OAuth redirect URIs (AUD-M10)", () => {
  test("https: anywhere and http: on loopback only", () => {
    for (const uri of [
      "https://gemini.example.com/cb",
      "http://localhost:3000/cb",
      "http://127.0.0.1:8123/cb",
      "http://[::1]:9000/cb",
      "HTTPS://Gemini.example.com/cb",
    ]) {
      expect(redirectUriProblem(uri)).toBeNull();
    }
  });

  test("javascript:, data:, file: and plain http: to a remote host are refused", () => {
    for (const uri of [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///etc/passwd",
      "http://evil.example.com/cb",
      "gemini://callback",
      "not a url",
    ]) {
      expect(redirectUriProblem(uri)).not.toBeNull();
    }
  });

  test("create and patch share one schema and one readable message", () => {
    const base = { name: "gemini-web", scopes: ["mcp"] };
    const rejected = createClientSchema.safeParse({ ...base, redirectUris: ["javascript:alert(1)"] });
    expect(rejected.success).toBe(false);
    if (!rejected.success) {
      const message = rejected.error.issues.map((issue) => `${issue.path.join(".")}: ${issue.message}`).join("; ");
      expect(message).toContain("redirectUris.0");
      expect(message).toContain("https:");
    }
    expect(patchClientSchema.safeParse({ redirectUris: ["file:///etc/passwd"] }).success).toBe(false);
    expect(patchClientSchema.safeParse({ redirectUris: ["https://gemini.example.com/cb"] }).success).toBe(true);
    // Length and array bounds are unchanged.
    expect(createClientSchema.safeParse({ ...base, redirectUris: [] }).success).toBe(false);
    expect(createClientSchema.safeParse({ ...base, redirectUris: [`https://ok.example.com/${"x".repeat(600)}`] }).success).toBe(false);
    expect(
      createClientSchema.safeParse({
        ...base,
        redirectUris: Array.from({ length: 21 }, (_, index) => `https://ok.example.com/${index}`),
      }).success,
    ).toBe(false);
  });
});

describe("allowed directory validation (AUD-M09)", () => {
  test("foreign-style Windows paths stay valid", () => {
    expect(() => checkAbsoluteDirectory("C:\\Work\\proj")).not.toThrow();
    expect(() => checkAbsoluteDirectory("\\\\server\\share\\proj")).not.toThrow();
    expect(() => checkAbsoluteDirectory("/srv/app")).not.toThrow();
  });

  test("a NUL byte is rejected with its code instead of being returned raw", () => {
    let caught: unknown = null;
    try {
      checkAbsoluteDirectory("C:\\Work\\proj\\\u0000");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(PathScopeError);
    expect((caught as PathScopeError).code).toBe("null_byte");
  });

  test("a bare UNC root and a bare drive root are rejected", () => {
    for (const root of ["\\\\", "\\"]) {
      expect(() => checkAbsoluteDirectory(root)).toThrow(PathScopeError);
    }
  });

  test("relative paths and drive-relative paths are still rejected", () => {
    expect(() => checkAbsoluteDirectory("work/proj")).toThrow(PathScopeError);
    expect(() => checkAbsoluteDirectory("C:")).toThrow(PathScopeError);
  });
});

describe("history search (AUD-M11)", () => {
  test("q covers tools, code, folder and both output streams", () => {
    expect([...HISTORY_SEARCH_COLUMNS]).toEqual([
      "h.tool_name",
      "h.code_snippet",
      "h.active_folder",
      "h.stdout_text",
      "h.stderr_text",
    ]);
    const condition = historySearchCondition("rm -rf");
    expect(condition.sql.split(" OR ")).toHaveLength(5);
    for (const column of HISTORY_SEARCH_COLUMNS) expect(condition.sql).toContain(`${column} LIKE ? ESCAPE '!'`);
    expect(condition.params).toEqual(Array.from({ length: 5 }, () => "%rm -rf%"));
  });

  test("LIKE wildcards in user input are escaped", () => {
    expect(escapeLikePattern("100%")).toBe("100!%");
    expect(escapeLikePattern("a_b")).toBe("a!_b");
    expect(escapeLikePattern("!important")).toBe("!!important");
    expect(escapeLikePattern("back\\slash")).toBe("back\\slash");
    // A literal percent no longer becomes "match every row".
    expect(historySearchCondition("100%").params[0]).toBe("%100!%%");
  });
});

function workstation(overrides: Partial<Workstation>): Workstation {
  return {
    id: "w1",
    ownerUserId: TEST_USER_ID,
    name: "workstation-c",
    hostname: "workstation-c",
    osPlatform: "win32",
    arch: "x64",
    agentVersion: null,
    status: "offline",
    lastSeenAt: null,
    activeFolder: null,
    allowedDirectories: [],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "bash" },
    permissionMode: "request_review",
    fullAccessAcknowledgedAt: null,
    isDefault: false,
    createdAt: "2024-01-01T00:00:00.000Z",
    updatedAt: "2024-01-01T00:00:00.000Z",
    ...overrides,
  };
}

describe("workstation list reconciliation (AUD-M17)", () => {
  test("the live relay list overrides a stale status column", () => {
    const rows = [
      workstation({ id: "w-connected", status: "online", lastSeenAt: "2024-01-01T00:00:00.000Z" }),
      workstation({ id: "w-stale", status: "online" }),
      workstation({ id: "w-offline", status: "offline" }),
    ];
    const live: LiveWorkstation[] = [
      {
        workstationId: "w-connected",
        hostname: "workstation-c",
        osPlatform: "win32",
        agentVersion: "1.0.0",
        connectedAt: "2024-05-01T00:00:00.000Z",
        lastSeenAt: "2024-05-01T00:00:05.000Z",
      },
    ];
    const views = reconcileWorkstations(rows, live);

    expect(views[0].online).toBe(true);
    expect(views[0].status).toBe("online");
    expect(views[0].lastSeenAt).toBe("2024-05-01T00:00:05.000Z");
    // The relay answered and does not list it: it is offline, whatever the row says.
    expect(views[1].online).toBe(false);
    expect(views[1].status).toBe("offline");
    expect(views[2].online).toBe(false);
  });

  test("an unreachable relay falls back to the stored status", () => {
    const views = reconcileWorkstations(
      [workstation({ id: "w1", status: "online" }), workstation({ id: "w2", status: "offline" })],
      null,
    );
    expect(views.map((view) => view.online)).toEqual([true, false]);
    expect(views.map((view) => view.status)).toEqual(["online", "offline"]);
  });

  test("the admin timeout has to outlive the relay's 15s browse", () => {
    expect(RELAY_TIMEOUT_MS).toBeGreaterThan(15_000);
    expect(RELAY_TIMEOUT_MS).toBeLessThanOrEqual(30_000);
  });
});

describe("agent token rotation disconnects the live agent (AUD-H06)", () => {
  test("posts the disconnect to the relay once the hash is committed", async () => {
    const calls: { method: string; path: string; body: unknown }[] = [];
    const disconnected = await disconnectAgentAfterRotation("ws-1", async (method, path, body) => {
      calls.push({ method, path, body });
      return { disconnected: true };
    });

    expect(disconnected).toBe(true);
    expect(calls).toEqual([
      { method: "POST", path: RELAY_INTERNAL_PATHS.workstationDisconnect("ws-1"), body: {} },
    ]);
  });

  test("an offline workstation (409) does not fail the rotation", async () => {
    const disconnected = await disconnectAgentAfterRotation("ws-1", async () => {
      throw new RelayError("workstation_offline", "workstation is not connected", 409);
    });
    expect(disconnected).toBe(false);
  });

  test("an unreachable relay does not fail the rotation", async () => {
    const disconnected = await disconnectAgentAfterRotation("ws-1", async () => {
      throw new RelayError("relay_unreachable", "connect ECONNREFUSED");
    });
    expect(disconnected).toBe(false);
  });

  test("a 401/403 is a secret mismatch and must surface, never be swallowed", async () => {
    for (const status of [401, 403]) {
      let caught: unknown = null;
      try {
        await disconnectAgentAfterRotation("ws-1", async () => {
          throw new RelayError("unauthorized", "signature mismatch", status);
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(RelayError);
      expect((caught as RelayError).status).toBe(status);
    }
  });
});

describe("login failure map stays bounded (AUD-M18)", () => {
  test("a username spray cannot grow the map past the cap", () => {
    const failures = new Map<string, FailureEntry>();
    for (let index = 0; index < 5_000; index += 1) recordFailureIn(failures, `10.0.0.1|user${index}`, 1_000, 100);
    expect(failures.size).toBeLessThanOrEqual(100);
    expect(MAX_TRACKED_FAILURES).toBeLessThanOrEqual(10_000);
  });

  test("a spray never evicts the lockout protecting a real account", () => {
    const failures = new Map<string, FailureEntry>();
    const now = 10_000;
    for (let attempt = 0; attempt < 5; attempt += 1) recordFailureIn(failures, "10.0.0.1|admin", now);
    expect(isRateLimitedIn(failures, "10.0.0.1|admin", now)).toBe(true);

    for (let index = 0; index < 1_000; index += 1) recordFailureIn(failures, `10.0.0.1|spray${index}`, now);
    expect(isRateLimitedIn(failures, "10.0.0.1|admin", now)).toBe(true);
    expect(failures.size).toBeLessThanOrEqual(MAX_TRACKED_FAILURES);
  });

  test("expired entries are reclaimed first, and a lockout expires with its window", () => {
    const failures = new Map<string, FailureEntry>();
    recordFailureIn(failures, "10.0.0.1|victim", 0, 2);
    for (let attempt = 0; attempt < 5; attempt += 1) recordFailureIn(failures, "10.0.0.1|victim", 0, 2);
    expect(isRateLimitedIn(failures, "10.0.0.1|victim", 0)).toBe(true);

    const later = FAILURE_WINDOW_MS + 1;
    recordFailureIn(failures, "10.0.0.1|a", later, 2);
    recordFailureIn(failures, "10.0.0.1|b", later, 2);
    expect(failures.size).toBe(2);
    // The lockout ended with its window instead of being evicted early.
    expect(isRateLimitedIn(failures, "10.0.0.1|victim", later)).toBe(false);
  });
});

describe("admin bootstrap retry (AUD-M18)", () => {
  test("survives a transient database failure instead of crashing the boot", async () => {
    let attempts = 0;
    const result = await retryWithBackoff(
      "count",
      async () => {
        attempts += 1;
        if (attempts < 3) throw new Error("connect ECONNREFUSED 127.0.0.1:3306");
        return "row";
      },
      { attempts: 5, baseDelayMs: 0 },
    );
    expect(result).toBe("row");
    expect(attempts).toBe(3);
  });

  test("gives up with null after the last attempt, never throwing", async () => {
    let attempts = 0;
    const result = await retryWithBackoff(
      "count",
      async () => {
        attempts += 1;
        throw new Error("still down");
      },
      { attempts: 3, baseDelayMs: 0 },
    );
    expect(result).toBeNull();
    expect(attempts).toBe(3);
  });
});

/** /internal/events is loopback only (invariant 7), so every case below builds the same request. */
function internalEventsRequest(headers: Record<string, string> = {}): Request {
  return new Request("http://127.0.0.1:8121/internal/events", { method: "POST", headers, body: "{}" });
}

interface InternalEventsFailure {
  ok: boolean;
  error?: { code?: string };
}

describe("internal events peer guard (AUD-NEW-M03)", () => {
  test("accepts a direct loopback peer in every spelling", () => {
    for (const peer of ["127.0.0.1", "::1", "::ffff:127.0.0.1", "[::1]", " 127.0.0.1 "]) {
      expect(internalPeerProblem(internalEventsRequest(), peer)).toBeNull();
    }
  });

  test("refuses the WireGuard peer, the LAN and an unknown address", () => {
    for (const peer of ["198.51.100.2", "198.51.100.51", "unknown", ""]) {
      const problem = internalPeerProblem(internalEventsRequest(), peer);
      expect(problem).not.toBeNull();
      expect(problem ?? "").toContain("loopback");
    }
  });

  test("refuses a forwarded request even from loopback", () => {
    for (const header of ["x-forwarded-for", "forwarded", "x-real-ip"]) {
      const problem = internalPeerProblem(internalEventsRequest({ [header]: "127.0.0.1" }), "127.0.0.1");
      expect(problem).not.toBeNull();
      expect(problem ?? "").toContain("directly");
      expect(problem ?? "").toContain(header);
    }
  });

  test("the peer is refused before the signature is looked at", async () => {
    // The finding: a correctly signed request from the WireGuard peer used to be trusted like a local one.
    const res = await handleInternalEvents(internalEventsRequest(), "198.51.100.2");
    expect(res.status).toBe(403);
    const body = (await res.json()) as InternalEventsFailure;
    expect(body.ok).toBe(false);
    expect(body.error?.code).toBe("forbidden_peer");
  });

  test("a loopback peer with no HMAC headers is still the signature's 401", async () => {
    // The peer gate must not stand in for the signature check.
    const res = await handleInternalEvents(internalEventsRequest(), "127.0.0.1");
    expect(res.status).toBe(401);
    expect(((await res.json()) as InternalEventsFailure).error?.code).toBe("unauthorized");
  });

  test("a loopback peer behind x-forwarded-for is refused too", async () => {
    const res = await handleInternalEvents(internalEventsRequest({ "x-forwarded-for": "127.0.0.1" }), "127.0.0.1");
    expect(res.status).toBe(403);
    expect(((await res.json()) as InternalEventsFailure).error?.code).toBe("forbidden_peer");
  });
});

describe("oauth client session revoke (AUD-NEW-M04)", () => {
  test("only a deactivation revokes the client's live sessions", () => {
    expect(patchRevokesSessions({ isActive: false })).toBe(true);
    // Renaming a client or editing its scopes, description or URIs must leave its sessions alone.
    const otherFields: {
      isActive?: boolean;
      name?: string;
      scopes?: string[];
      description?: string | null;
      redirectUris?: string[];
    }[] = [
      { isActive: true },
      {},
      { name: "x" },
      { scopes: ["mcp"] },
      { description: null },
      { redirectUris: ["https://gemini.example.com/cb"] },
    ];
    for (const body of otherFields) expect(patchRevokesSessions(body)).toBe(false);
  });

  test("posts the close to the relay once", async () => {
    const calls: { method: string; path: string; body: unknown }[] = [];
    const closed = await closeClientSessions("acw-abc", async (method, path, body) => {
      calls.push({ method, path, body });
      return {};
    });

    expect(closed).toBe(true);
    expect(calls).toEqual([
      { method: "POST", path: RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc"), body: {} },
    ]);
    expect(calls[0].path).toBe(closeClientSessionsPath("acw-abc"));
  });

  test("a client id needing encoding is escaped exactly once, and slash/dot segments are refused (AUD-V20-I01)", async () => {
    const paths: string[] = [];
    await closeClientSessions("acw a?b", async (_method, path) => {
      paths.push(path);
      return {};
    });
    expect(paths[0]).toBe(closeClientSessionsPath("acw a?b"));
    expect(paths[0]).toContain("acw%20a%3Fb");
    // A double encode reaches the relay as a literal "%20" in the id and closes nothing.
    expect(paths[0]).not.toContain("%2520");
    expect(() => closeClientSessionsPath("acw-a/b")).toThrow();
    expect(() => closeClientSessionsPath("../acw")).toThrow();
  });

  test("a relay that is down or refuses never rejects the already-committed write", async () => {
    const failures = [
      new RelayError("relay_unreachable", "connect ECONNREFUSED"),
      new RelayError("unauthorized", "signature mismatch", 401),
      new RelayError("workstation_offline", "workstation is not connected", 409),
      new Error("boom"),
    ];
    for (const failure of failures) {
      let closed: boolean | null = null;
      let caught: unknown = null;
      try {
        closed = await closeClientSessions("acw-abc", async () => {
          throw failure;
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeNull();
      expect(closed).toBe(false);
    }
  });
});

/** The rejection contract is (status, code, message); a bare throw is not something the console can render. */
function skillsDirectoryError(entry: string, allowedDirectories: string[]): ApiError {
  try {
    validateLocalSkillsDirs([entry], allowedDirectories);
  } catch (err) {
    expect(err).toBeInstanceOf(ApiError);
    return err as ApiError;
  }
  throw new Error(`validateLocalSkillsDirs accepted ${JSON.stringify(entry)}`);
}

describe("local skills directories (AUD-NEW-L01)", () => {
  test("a contained entry is accepted and returned trimmed", () => {
    expect(validateLocalSkillsDirs(["/data/skills"], ["/data"])).toEqual(["/data/skills"]);
    expect(validateLocalSkillsDirs(["  /data/skills  "], ["/data"])).toEqual(["/data/skills"]);
    // An entry equal to an allowed directory is inside it, not beside it.
    expect(validateLocalSkillsDirs(["/data"], ["/data"])).toEqual(["/data"]);
    expect(validateLocalSkillsDirs(["C:\\skills"], ["C:\\"])).toEqual(["C:\\skills"]);
  });

  test("a filesystem root or a relative entry is a 422 invalid_skills_directory", () => {
    for (const entry of ["/", "C:\\", "\\\\", "../skills", "/data/../etc"]) {
      const rejected = skillsDirectoryError(entry, ["/data"]);
      expect(rejected.status).toBe(422);
      expect(rejected.code).toBe("invalid_skills_directory");
    }
  });

  test("an entry outside every allowed directory names the entry it refused", () => {
    const outside = skillsDirectoryError("/etc/skills", ["/data"]);
    expect(outside.status).toBe(422);
    expect(outside.code).toBe("skills_directory_outside_allowed");
    expect(outside.message).toContain("/etc/skills");

    expect(skillsDirectoryError("C:\\skills", ["D:\\"]).code).toBe("skills_directory_outside_allowed");
    // No allowed directory means no usable roots: the agent would silently drop the entry forever.
    expect(skillsDirectoryError("/data/skills", []).code).toBe("skills_directory_outside_allowed");
  });

  test("one bad entry refuses the whole list", () => {
    expect(() => validateLocalSkillsDirs(["/data/skills", "/etc/skills"], ["/data"])).toThrow(ApiError);
  });
});

/** One relay live entry; the connection fields are the shared LiveWorkstation contract. */
const LIVE_CONNECTION = {
  hostname: "pc",
  osPlatform: "win32",
  agentVersion: "1.0.0",
  connectedAt: "2024-05-01T00:00:00.000Z",
  lastSeenAt: "2024-05-01T00:00:05.000Z",
};

describe("platform-neutral default shell (AUD-NEW-M06)", () => {
  test("the default does not depend on this container's OS", () => {
    expect(AUTO_SHELL_PREFERENCE).toEqual({ shell: "custom" });
    expect("customPath" in AUTO_SHELL_PREFERENCE).toBe(false);
    expect("args" in AUTO_SHELL_PREFERENCE).toBe(false);
    // The old bug derived the default from process.platform: win32 -> pwsh, everything else -> bash.
    expect(["bash", "pwsh"]).not.toContain(AUTO_SHELL_PREFERENCE.shell);
  });

  test("every new row gets its own copy", () => {
    const first = initialShellPreference();
    const second = initialShellPreference();
    expect(first).toEqual(AUTO_SHELL_PREFERENCE);
    expect(second).toEqual(AUTO_SHELL_PREFERENCE);
    expect(first).not.toBe(AUTO_SHELL_PREFERENCE);
    expect(first).not.toBe(second);
    first.customPath = "/usr/local/bin/fish";
    first.args = ["-lc"];
    expect(AUTO_SHELL_PREFERENCE).toEqual({ shell: "custom" });
    expect(initialShellPreference()).toEqual({ shell: "custom" });
  });

  test("the schema accepts the automatic form, a real path and the named shells", () => {
    expect(shellSchema.safeParse({ shell: "custom" }).success).toBe(true);
    expect(shellSchema.safeParse({ shell: "custom", customPath: "" }).success).toBe(false);
    expect(shellSchema.safeParse({ shell: "custom", customPath: "   " }).success).toBe(false);
    expect(shellSchema.safeParse({ shell: "custom", customPath: "/usr/local/bin/fish" }).success).toBe(true);
    expect(shellSchema.safeParse({ shell: "bash" }).success).toBe(true);
    expect(shellSchema.safeParse({ shell: "tcsh" }).success).toBe(false);
    expect(patchWorkstationSchema.safeParse({ shellPreference: { shell: "custom" } }).success).toBe(true);
  });

  test("the shell the agent resolved rides along, and a malformed one is dropped", () => {
    const rows = [
      workstation({ id: "w-live" }),
      workstation({ id: "w-no-shell" }),
      workstation({ id: "w-bad-kind" }),
      workstation({ id: "w-bad-exec" }),
      workstation({ id: "w-bad-flag" }),
    ];
    const live = [
      {
        ...LIVE_CONNECTION,
        workstationId: "w-live",
        resolvedShell: { kind: "pwsh", executable: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", fallback: false },
      },
      { ...LIVE_CONNECTION, workstationId: "w-no-shell" },
      { ...LIVE_CONNECTION, workstationId: "w-bad-kind", resolvedShell: { kind: "tcsh", executable: "tcsh", fallback: false } },
      { ...LIVE_CONNECTION, workstationId: "w-bad-exec", resolvedShell: { kind: "pwsh", executable: 7, fallback: false } },
      { ...LIVE_CONNECTION, workstationId: "w-bad-flag", resolvedShell: { kind: "pwsh", executable: "pwsh", fallback: "no" } },
    ] as unknown as LiveWorkstation[];
    const views = reconcileWorkstations(rows, live);

    expect(views[0].resolvedShell).toEqual({
      kind: "pwsh",
      executable: "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
      fallback: false,
    });
    // An older relay sends nothing, and a malformed payload is no better than nothing.
    expect(views[1].resolvedShell).toBeNull();
    expect(views[2].resolvedShell).toBeNull();
    expect(views[3].resolvedShell).toBeNull();
    expect(views[4].resolvedShell).toBeNull();
    // An unreachable relay says nothing at all: the console falls back to the stored preference.
    expect("resolvedShell" in reconcileWorkstations(rows, null)[0]).toBe(false);
  });
});

describe("background process query helpers (v1.5.0 Item 4)", () => {
  test("an absent, empty or unparsable tailLines is the console default", () => {
    expect(DEFAULT_TAIL_LINES).toBe(200);
    expect(MIN_TAIL_LINES).toBe(1);
    expect(MAX_TAIL_LINES).toBe(2_000);
    for (const raw of [undefined, null, "", "garbage", "NaN", "1e999x"]) {
      expect(clampTailLines(raw)).toBe(DEFAULT_TAIL_LINES);
    }
  });

  test("a real tailLines is truncated to an integer and clamped to 1..2000", () => {
    expect(clampTailLines("1")).toBe(1);
    expect(clampTailLines(0)).toBe(MIN_TAIL_LINES);
    expect(clampTailLines(-5)).toBe(MIN_TAIL_LINES);
    expect(clampTailLines("150.9")).toBe(150);
    expect(clampTailLines(2_000)).toBe(2_000);
    expect(clampTailLines(2_001)).toBe(MAX_TAIL_LINES);
    expect(clampTailLines("999999999999")).toBe(MAX_TAIL_LINES);
    for (const raw of ["1", "150.9", 0, 99_999]) expect(Number.isInteger(clampTailLines(raw))).toBe(true);
  });

  test("the status path encodes both segments, carries tailLines in the signed query, and rejects traversal segments (AUD-V20-I01)", () => {
    expect(processStatusPath(WS_1, "proc-1", 200)).toBe(
      `${RELAY_INTERNAL_PATHS.workstationProcessStatus(WS_1, "proc-1")}?tailLines=200`,
    );
    // Safe-but-encodable query chars stay inside one percent-encoded segment so a second "?" cannot split the query.
    const encoded = processStatusPath("ws 1", "proc?tailLines=1", 25);
    expect(encoded.startsWith(RELAY_INTERNAL_PATHS.workstationProcessStatus("ws 1", "proc?tailLines=1"))).toBe(true);
    expect(encoded.split("?")).toHaveLength(2);
    expect(encoded).toContain("proc%3FtailLines%3D1");
    // Hostile slash or dot traversal segments throw immediately.
    expect(() => processStatusPath("../ws", "proc-1", 25)).toThrow();
    expect(() => processStatusPath(WS_1, "a/b", 25)).toThrow();
  });

  test("stop accepts a grace window of 0..15000 ms and nothing else", () => {
    expect(stopProcessSchema.safeParse({}).success).toBe(true);
    expect(stopProcessSchema.safeParse({ graceMs: 0 }).success).toBe(true);
    expect(stopProcessSchema.safeParse({ graceMs: 15_000 }).success).toBe(true);
    for (const graceMs of [15_001, -1, 1.5, "150", null]) {
      expect(stopProcessSchema.safeParse({ graceMs }).success).toBe(false);
    }
  });

  test("kill accepts only the two signals the agent's kill path implements", () => {
    expect(killProcessSchema.safeParse({}).success).toBe(true);
    expect(killProcessSchema.safeParse({ signal: "SIGKILL" }).success).toBe(true);
    expect(killProcessSchema.safeParse({ signal: "SIGTERM" }).success).toBe(true);
    for (const signal of ["sigkill", "SIGKILL ", "SIGINT", "", null]) {
      expect(killProcessSchema.safeParse({ signal }).success).toBe(false);
    }
  });
});

describe("process listing envelope (v1.5.0 Item 4)", () => {
  test("one workstation's listing answers workstationId and processes, never the relay's procs", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    answerByPath({ [RELAY_INTERNAL_PATHS.workstationProcesses(WS_1)]: () => ({ procs: [procFixture()] }) });

    const res = await listWorkstationProcesses(fakeCtx(`/api/workstations/${WS_1}/processes`, { id: WS_1 }));
    const body = (await res.json()) as { workstationId: string; processes: AdminProcInfo[]; procs?: unknown };

    expect(res.status).toBe(200);
    expect(body.workstationId).toBe(WS_1);
    expect(body.processes.map((proc) => proc.procId)).toEqual(["proc-1"]);
    // Both listings of this endpoint family share one vocabulary; the relay shape stays untouched.
    expect("procs" in body).toBe(false);
  });

  test("a relay that answers no process list yields an empty list, not a 500", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    answerByPath({ [RELAY_INTERNAL_PATHS.workstationProcesses(WS_1)]: () => ({}) });

    const body = (await (
      await listWorkstationProcesses(fakeCtx(`/api/workstations/${WS_1}/processes`, { id: WS_1 }))
    ).json()) as { workstationId: string; processes: AdminProcInfo[] };

    expect(body).toEqual({ workstationId: WS_1, processes: [] });
  });

  test("the fan-out gives every workstation a summary, and one failure does not fail the page", async () => {
    db.workstations = [
      workstationRow({ id: WS_1, name: "workstation-b" }),
      workstationRow({ id: WS_2, name: "workstation-c" }),
      workstationRow({ id: WS_3, name: "workstation-a", status: "offline" }),
    ];
    answerByPath({
      [LIVE_WORKSTATIONS_PATH]: () => [liveEntry(WS_1), liveEntry(WS_2)],
      [RELAY_INTERNAL_PATHS.workstationProcesses(WS_1)]: () => ({
        procs: [procFixture(), procFixture({ procId: "proc-2", pid: 4002 })],
      }),
      [RELAY_INTERNAL_PATHS.workstationProcesses(WS_2)]: () => {
        throw new RelayError("workstation_offline", "workstation is not connected", 409);
      },
    });

    const res = await listAllProcesses(fakeCtx("/api/processes"));
    const body = (await res.json()) as {
      workstations: Record<string, unknown>[];
      processes: (AdminProcInfo & { workstationId: string; workstationName: string })[];
      procs?: unknown;
    };

    expect(res.status).toBe(200);
    expect("procs" in body).toBe(false);
    expect(body.workstations.map((row) => row.workstationId)).toEqual([WS_1, WS_2, WS_3]);
    expect(body.workstations[0]).toEqual({
      workstationId: WS_1,
      workstationName: "workstation-b",
      online: true,
      ok: true,
      processCount: 2,
      error: null,
    });
    // The failing relay loses its own row and nothing else.
    expect(body.workstations[1]).toEqual({
      workstationId: WS_2,
      workstationName: "workstation-c",
      online: true,
      ok: false,
      processCount: 0,
      error: "workstation is not connected",
    });
    // Offline is listed explicitly, with no rows, instead of being omitted.
    expect(body.workstations[2]).toEqual({
      workstationId: WS_3,
      workstationName: "workstation-a",
      online: false,
      ok: false,
      processCount: 0,
      error: null,
    });
    // The console filters on error !== null, so an absent key would read an online-ok row as a failure.
    for (const row of body.workstations) {
      expect("error" in row).toBe(true);
      expect(typeof row.error === "string" || row.error === null).toBe(true);
    }
    expect(body.processes.map((proc) => `${proc.workstationId}/${proc.procId}`)).toEqual([
      `${WS_1}/proc-1`,
      `${WS_1}/proc-2`,
    ]);
    expect(body.processes.every((proc) => proc.workstationName === "workstation-b")).toBe(true);
  });

  test("a relay payload without procs is one row's error, not a broken page", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    answerByPath({
      [LIVE_WORKSTATIONS_PATH]: () => [liveEntry(WS_1)],
      [RELAY_INTERNAL_PATHS.workstationProcesses(WS_1)]: () => ({ unexpected: true }),
    });

    const body = (await (await listAllProcesses(fakeCtx("/api/processes"))).json()) as {
      workstations: Record<string, unknown>[];
      processes: unknown[];
    };

    expect(body.workstations[0].ok).toBe(false);
    expect(body.workstations[0].error).toBe("relay returned an unexpected process payload");
    expect(body.processes).toEqual([]);
  });

  test("an unreachable relay is a page of error rows, never a 500", async () => {
    db.workstations = [workstationRow({ id: WS_1, status: "online" })];

    const res = await listAllProcesses(fakeCtx("/api/processes"));
    const body = (await res.json()) as { workstations: Record<string, unknown>[]; processes: unknown[] };

    expect(res.status).toBe(200);
    expect(body.workstations[0].error).toBe("relay request failed: connect ECONNREFUSED");
    expect(body.workstations[0].ok).toBe(false);
    expect(body.processes).toEqual([]);
  });
});

describe("process status and control passthrough (v1.5.0 Item 4)", () => {
  test("tailLines is clamped here, because the relay forwards what it is signed with", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    const seen: string[] = [];
    relay.answer = (call) => {
      seen.push(call.path);
      return { ...procFixture(), stdout: "", stderr: "", stdoutTruncated: false, stderrTruncated: false };
    };

    for (const [query, expected] of [
      ["", "?tailLines=200"],
      ["?tailLines=9999", "?tailLines=2000"],
      ["?tailLines=abc", "?tailLines=200"],
      ["?tailLines=50", "?tailLines=50"],
    ] as const) {
      const res = await getProcessStatus(
        fakeCtx(`/api/workstations/${WS_1}/processes/proc-1${query}`, { id: WS_1, procId: "proc-1" }),
      );
      expect(res.status).toBe(200);
      expect(seen.at(-1)).toBe(RELAY_INTERNAL_PATHS.workstationProcessStatus(WS_1, "proc-1") + expected);
    }
    expect(seen).toHaveLength(4);
  });

  test("the status answer is wrapped as { process }", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    const status = { ...procFixture(), stdout: "tick", stderr: "", stdoutTruncated: false, stderrTruncated: false };
    relay.answer = () => status;

    const body = (await (
      await getProcessStatus(fakeCtx(`/api/workstations/${WS_1}/processes/proc-1`, { id: WS_1, procId: "proc-1" }))
    ).json()) as { process: unknown };

    expect(body).toEqual({ process: status });
  });

  test("stop forwards the grace window with the longer relay deadline", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    relay.answer = () => ({ stopped: true, stillRunning: false });
    const path = RELAY_INTERNAL_PATHS.workstationProcessStop(WS_1, "proc-1");

    const res = await stopProcess(
      fakeCtx(`/api/workstations/${WS_1}/processes/proc-1/stop`, { id: WS_1, procId: "proc-1" }, { graceMs: 500 }, "POST"),
    );

    expect(await res.json()).toEqual({ stopped: true, stillRunning: false });
    expect(relay.calls).toEqual([{ method: "POST", path, body: { graceMs: 500 }, timeoutMs: PROC_STOP_TIMEOUT_MS }]);
    // The relay budgets 20 s for a Windows soft stop; an equal deadline here would cut it off mid-wait.
    expect(PROC_STOP_TIMEOUT_MS).toBeGreaterThan(RELAY_TIMEOUT_MS);
  });

  test("kill forwards only the signal", async () => {
    db.workstations = [workstationRow({ id: WS_1 })];
    relay.answer = () => ({ killed: true });
    const path = RELAY_INTERNAL_PATHS.workstationProcessKill(WS_1, "proc-1");

    const res = await killProcess(
      fakeCtx(`/api/workstations/${WS_1}/processes/proc-1/kill`, { id: WS_1, procId: "proc-1" }, { signal: "SIGKILL" }, "POST"),
    );

    expect(await res.json()).toEqual({ killed: true });
    expect(relay.calls).toEqual([{ method: "POST", path, body: { signal: "SIGKILL" }, timeoutMs: undefined }]);
  });

  test("a grace window or a signal outside the contract is a 422 with no relay call", async () => {
    const graceRejected = await apiErrorOf(
      stopProcess(
        fakeCtx(`/api/workstations/${WS_1}/processes/proc-1/stop`, { id: WS_1, procId: "proc-1" }, { graceMs: 15_001 }, "POST"),
      ),
    );
    expect(graceRejected.status).toBe(422);
    expect(graceRejected.code).toBe("validation_failed");
    expect(graceRejected.message).toContain("graceMs");

    const signalRejected = await apiErrorOf(
      killProcess(
        fakeCtx(`/api/workstations/${WS_1}/processes/proc-1/kill`, { id: WS_1, procId: "proc-1" }, { signal: "SIGINT" }, "POST"),
      ),
    );
    expect(signalRejected.status).toBe(422);
    expect(signalRejected.message).toContain("signal");
    expect(relay.calls).toEqual([]);
  });
});

describe("global skill path and request schemas (v2.1.0)", () => {
  test("userGlobalSkillPath encodes userId and name, rejects traversal segments, and uses URLSearchParams for filePath (incl. single quote)", () => {
    expect(userGlobalSkillPath(TEST_USER_ID, "pdf-tools", "")).toBe(
      `/internal/users/${TEST_USER_ID}/skills/global/pdf-tools`,
    );
    expect(userGlobalSkillPath(TEST_USER_ID, "pdf-tools", "")).toBe(
      RELAY_INTERNAL_PATHS.userGlobalSkill(TEST_USER_ID, "pdf-tools"),
    );
    // Traversal / separator segments throw immediately rather than building a sneaky path.
    expect(() => userGlobalSkillPath(TEST_USER_ID, "pdf/tools", "")).toThrow();
    expect(() => userGlobalSkillPath(TEST_USER_ID, "../../etc", "")).toThrow();
    expect(userGlobalSkillPath(TEST_USER_ID, "pdf-tools", "references/REFERENCE.md")).toBe(
      `/internal/users/${TEST_USER_ID}/skills/global/pdf-tools?filePath=references%2FREFERENCE.md`,
    );
    // Encoded cleanly via URLSearchParams (space -> '+', '&' -> '%26', '=' -> '%3D', single quote -> '%27').
    const withSpecials = userGlobalSkillPath(TEST_USER_ID, "pdf-tools", "a b&c=d");
    expect(withSpecials).toContain("?filePath=a+b%26c%3Dd");
    expect(withSpecials).not.toContain("%2520");
    expect(withSpecials.split("?")).toHaveLength(2);
    // Single-quote filePath survives assertSafeRelayPath canonicalization (AUD-V20-I01).
    const withQuote = userGlobalSkillPath(TEST_USER_ID, "pdf-tools", "notes/it's-ok.md");
    expect(withQuote).toContain("it%27s-ok.md");
    expect(() => assertSafeRelayPath(withQuote, "http://127.0.0.1:8120")).not.toThrow();
  });

  test("create and update bound what a request may carry, from the shared caps", () => {
    expect(createGlobalSkillSchema.safeParse({ name: "pdf-tools", content: "# pdf" }).success).toBe(true);
    expect(createGlobalSkillSchema.safeParse({ name: "", content: "" }).success).toBe(false);
    expect(createGlobalSkillSchema.safeParse({ name: "x".repeat(MAX_SKILL_NAME_CHARS + 1), content: "" }).success).toBe(false);
    // A byte cap read as a character cap can only ever be looser than the store it protects.
    expect(createGlobalSkillSchema.safeParse({ name: "pdf", content: "x".repeat(MAX_SKILL_FILE_BYTES + 1) }).success).toBe(false);
    expect(createGlobalSkillSchema.safeParse({ name: "pdf", content: "", files: { "": "x" } }).success).toBe(false);
    expect(createGlobalSkillSchema.safeParse({ name: "pdf", content: "", files: { ["r".repeat(513)]: "x" } }).success).toBe(false);
    expect(createGlobalSkillSchema.safeParse({ name: "pdf", content: "", files: { "refs/a.md": "x" } }).success).toBe(true);

    expect(updateGlobalSkillSchema.safeParse({}).success).toBe(true);
    const names = (count: number): string[] => Array.from({ length: count }, (_, index) => `f${index}.md`);
    // deleteFiles is bounded by the shared per-skill file cap: a skill cannot hold more files than that.
    expect(updateGlobalSkillSchema.safeParse({ deleteFiles: names(MAX_SKILL_FILES) }).success).toBe(true);
    expect(updateGlobalSkillSchema.safeParse({ deleteFiles: names(MAX_SKILL_FILES + 1) }).success).toBe(false);
  });

  test("a read carries filePath in the signed query and omits it when the console sends none", async () => {
    const seen: string[] = [];
    relay.answer = (call) => {
      seen.push(call.path);
      return { name: "pdf-tools", content: "# pdf" };
    };

    const detail = (await (
      await getGlobalSkill(fakeCtx("/api/skills/global/pdf-tools?filePath=references%2FREFERENCE.md", { name: "pdf-tools" }))
    ).json()) as { name: string; content: string };
    expect(detail).toEqual({ name: "pdf-tools", content: "# pdf" });

    // A blank parameter is the console's "no file", not a request to read a file named "".
    await getGlobalSkill(fakeCtx("/api/skills/global/pdf-tools?filePath=%20", { name: "pdf-tools" }));
    expect(seen).toEqual([
      `${RELAY_INTERNAL_PATHS.userGlobalSkill(TEST_USER_ID, "pdf-tools")}?filePath=references%2FREFERENCE.md`,
      RELAY_INTERNAL_PATHS.userGlobalSkill(TEST_USER_ID, "pdf-tools"),
    ]);
  });
});

describe("OAuth revocation on secret rotation and deactivation (v1.5.0 Item 2)", () => {
  test("a rotated secret revokes the live tokens and unused codes before the sessions are closed", async () => {
    db.clients = [clientRow()];
    answerByPath({ [RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc123")]: () => ({ closed: 1 }) });

    const res = await rotateClientSecret(
      fakeCtx("/api/oauth-clients/client-row-id/rotate-secret", { id: "client-row-id" }, {}, "POST"),
    );
    const body = (await res.json()) as {
      clientSecret: string;
      revokedTokens: number;
      usedAuthCodes: number;
      sessionsClosed: boolean;
    };

    expect(res.status).toBe(200);
    expect(body.clientSecret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    // The counters are the database's answer; a rotation that revoked nothing must say zero, not two.
    expect(body.revokedTokens).toBe(2);
    expect(body.usedAuthCodes).toBe(1);
    expect(body.sessionsClosed).toBe(true);

    // One transaction, three statements, rotation first so a client holding the old secret already fails.
    expect(db.writes.map((write) => write.sql)).toEqual([
      ROTATE_OWNED_CLIENT_SECRET_SQL,
      REVOKE_ACTIVE_TOKENS_SQL,
      REVOKE_UNUSED_AUTH_CODES_SQL,
    ]);
    expect(db.writes[0].params).toEqual([
      expect.stringMatching(/^\$argon2id\$/),
      expect.stringMatching(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/),
      "client-row-id",
      TEST_USER_ID,
    ]);
    // The plaintext secret is answered once and never written: only its hash reaches the row.
    expect(db.writes[0].params).not.toContain(body.clientSecret);
    // Both busts are keyed by the OAuth client_id on the row, not by the row's primary key.
    expect(db.writes[1].params[1]).toBe("acw-abc123");
    expect(db.writes[2].params[1]).toBe("acw-abc123");
    expect(REVOKE_ACTIVE_TOKENS_SQL).toContain("revoked_at IS NULL");
    expect(REVOKE_UNUSED_AUTH_CODES_SQL).toContain("used_at IS NULL");
    // One rotation is one instant: both guards carry the same stamp.
    expect(db.writes[1].params[0]).toBe(db.writes[2].params[0]);

    const closePath = RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc123");
    expect(relay.calls).toEqual([{ method: "POST", path: closePath, body: {}, timeoutMs: undefined }]);
    expect(trace.at(-1)).toBe(`relay POST ${closePath}`);
  });

  test("a relay that cannot close sessions is reported, never rolled back", async () => {
    db.clients = [clientRow()];
    relay.answer = () => {
      throw new RelayError("relay_unreachable", "connect ECONNREFUSED");
    };

    const res = await rotateClientSecret(
      fakeCtx("/api/oauth-clients/client-row-id/rotate-secret", { id: "client-row-id" }, {}, "POST"),
    );
    const body = (await res.json()) as { sessionsClosed: boolean; revokedTokens: number };

    expect(res.status).toBe(200);
    expect(body.sessionsClosed).toBe(false);
    expect(body.revokedTokens).toBe(2);
    expect(db.writes).toHaveLength(3);
  });

  test("deactivating a client revokes its tokens and codes with the write, then closes its sessions", async () => {
    db.clients = [clientRow()];
    answerByPath({ [RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc123")]: () => ({ closed: 2 }) });

    const res = await updateOauthClient(
      fakeCtx("/api/oauth-clients/client-row-id", { id: "client-row-id" }, { isActive: false }, "PATCH"),
    );
    const body = (await res.json()) as { client: { id: string; clientId: string }; clientSecret?: string };

    expect(res.status).toBe(200);
    expect(body.client.id).toBe("client-row-id");
    // A deactivation is not a rotation: nothing here may answer a secret.
    expect("clientSecret" in body).toBe(false);

    expect(db.writes[0].sql.startsWith("UPDATE oauth_clients SET")).toBe(true);
    expect(db.writes[0].params).toContain(0);
    expect(db.writes.slice(1).map((write) => write.sql)).toEqual([REVOKE_ACTIVE_TOKENS_SQL, REVOKE_UNUSED_AUTH_CODES_SQL]);
    for (const write of db.writes.slice(1)) expect(write.params[1]).toBe("acw-abc123");
    const closePath = RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc123");
    expect(relay.calls.map((call) => call.path)).toEqual([closePath]);
    expect(trace.at(-1)).toBe(`relay POST ${closePath}`);
  });

  test("renaming a client writes one row and touches no token", async () => {
    db.clients = [clientRow()];

    const res = await updateOauthClient(
      fakeCtx("/api/oauth-clients/client-row-id", { id: "client-row-id" }, { name: "renamed" }, "PATCH"),
    );

    expect(res.status).toBe(200);
    expect(db.writes).toHaveLength(1);
    expect(db.writes[0].params[0]).toBe("renamed");
    expect(db.writes[0].params.slice(-2)).toEqual(["client-row-id", TEST_USER_ID]);
    // No bust and no close: an edit must not kill the tokens this client already issued.
    expect(relay.calls).toEqual([]);
  });

  test("a rotate for a client that is not there is a 404 with nothing revoked", async () => {
    const rejected = await apiErrorOf(
      rotateClientSecret(fakeCtx("/api/oauth-clients/missing/rotate-secret", { id: "missing" }, {}, "POST")),
    );

    expect(rejected.status).toBe(404);
    expect(rejected.code).toBe("not_found");
    expect(db.writes).toEqual([]);
    expect(relay.calls).toEqual([]);
  });
});

describe("settings save invalidates the relay per-user cache (v2.2.0)", () => {
  /** A console save: baseUrl with a trailing slash, an untouched key field and a partial policy. */
  const SAVE = {
    userSettings: {
      aiReview: {
        baseUrl: "https://jev.example.com/",
        endpointPath: "/v1/systemone",
        apiKey: "",
        model: "jev-1.14.0",
        timeoutMs: 30_000,
      },
      aiReviewPolicy: {
        allowedRules: ["  reads markdown  "],
        deniedRules: [],
        escalateRules: [],
        maxAutoApproveRisk: "low" as const,
        minApproveProbability: 0.75,
        concernActions: { ambiguous_intent: "reject" as const },
        customInstructions: "keep diffs small",
      },
      approvalTimeoutMs: 120_000,
      maxOutputBytes: 262_144,
    },
  };

  test("the save writes only user_settings, then invalidates the user's relay cache", async () => {
    relay.answer = (call) => {
      if (call.path === RELAY_INTERNAL_PATHS.storageLimits) {
        return {
          globalSkills: { maxFolders: 200, maxBytes: 64 * 1024 * 1024 },
          globalMcps: { maxFolders: 100, maxBytes: 64 * 1024 * 1024 },
        };
      }
      return { ok: true, envKeyConfigured: false };
    };

    const res = await replaceSettings(fakeCtx("/api/settings", {}, SAVE, "PUT"));
    const body = (await res.json()) as {
      userSettings: {
        aiReview: {
          apiKey: string;
          baseUrl: string;
          endpointPath?: string;
          model: string;
          timeoutMs: number;
        };
        aiReviewPolicy: {
          minApproveProbability: number;
          allowedRules: string[];
          concernActions: Record<string, string>;
        };
      };
      aiReviewerStatus: { configured: boolean; source: string };
      storageLimitsHostCaps: { globalSkills: { maxFolders: number }; globalMcps: { maxFolders: number } };
    };

    expect(res.status).toBe(200);
    expect("role" in body).toBe(false);
    expect("systemSettings" in body).toBe(false);
    expect(db.writes).toHaveLength(1);
    expect(db.writes[0].sql).toContain("INSERT INTO user_settings");
    expect(db.writes[0].params[0]).toBe(TEST_USER_ID);
    // The console's trailing slash is normalised before it is stored or echoed back.
    expect(body.userSettings.aiReview.baseUrl).toBe("https://jev.example.com");
    expect(body.userSettings.aiReview.endpointPath).toBe("/v1/systemone");
    expect(body.storageLimitsHostCaps.globalSkills.maxFolders).toBe(200);
    // A partial policy is filled from the defaults, and the rules come back trimmed.
    expect(body.userSettings.aiReviewPolicy.minApproveProbability).toBe(0.75);
    expect(body.userSettings.aiReviewPolicy.allowedRules).toEqual(["reads markdown"]);
    expect(body.userSettings.aiReviewPolicy.concernActions).toMatchObject({
      ambiguous_intent: "reject",
      scope_escape: "reject",
      destructive: "reject",
    });
    // The stored ai_review_json omits the empty key so same-origin server fallback remains intact.
    const storedAi = JSON.parse(String(db.writes[0].params[1])) as { apiKey?: string; baseUrl: string };
    expect("apiKey" in storedAi).toBe(false);
    expect(storedAi.baseUrl).toBe("https://jev.example.com");

    // The relay reloads the user's cache only after the user_settings row is committed.
    expect(relay.calls).toEqual([
      { method: "GET", path: RELAY_INTERNAL_PATHS.aiReviewStatus, body: undefined, timeoutMs: undefined },
      { method: "GET", path: RELAY_INTERNAL_PATHS.storageLimits, body: undefined, timeoutMs: undefined },
      { method: "POST", path: RELAY_INTERNAL_PATHS.userSettingsInvalidate(TEST_USER_ID), body: {}, timeoutMs: undefined },
    ]);
    const invalidateIdx = trace.indexOf(`relay POST ${RELAY_INTERNAL_PATHS.userSettingsInvalidate(TEST_USER_ID)}`);
    const dbIdx = trace.findLastIndex((entry) => entry.startsWith("db INSERT INTO user_settings"));
    expect(invalidateIdx).toBeGreaterThan(dbIdx);
  });

  test("an invalidation that cannot be delivered never fails the save", async () => {
    relay.answer = () => {
      throw new RelayError("relay_unreachable", "connect ECONNREFUSED");
    };

    const res = await replaceSettings(fakeCtx("/api/settings", {}, SAVE, "PUT"));

    expect(res.status).toBe(200);
    expect(db.writes).toHaveLength(1);
    expect(((await res.json()) as { userSettings: unknown }).userSettings).toBeDefined();
  });

  test("a policy outside the shared bounds or a systemSettings payload is a 422 before anything is written", async () => {
    const rejectedPolicy = await apiErrorOf(
      replaceSettings(
        fakeCtx(
          "/api/settings",
          {},
          {
            userSettings: {
              ...SAVE.userSettings,
              aiReviewPolicy: { ...SAVE.userSettings.aiReviewPolicy, minApproveProbability: 0.4 },
            },
          },
          "PUT",
        ),
      ),
    );

    expect(rejectedPolicy.status).toBe(422);
    expect(rejectedPolicy.code).toBe("validation_failed");
    expect(rejectedPolicy.message).toContain("minApproveProbability");

    const rejectedSystem = await apiErrorOf(
      replaceSettings(
        fakeCtx(
          "/api/settings",
          {},
          {
            systemSettings: { approvalTimeoutMs: 60_000 },
          },
          "PUT",
        ),
      ),
    );
    expect(rejectedSystem.status).toBe(422);
    expect(rejectedSystem.code).toBe("validation_failed");
    expect(db.writes).toEqual([]);
    expect(relay.calls).toEqual([]);
  });
});

describe("workstation config sync status (v1.5.0 Item 7)", () => {
  test("PATCH answers { workstation, sync } and pushes the saved row to the agent", async () => {
    db.workstations = [workstationRow()];
    answerByPath({
      [RELAY_INTERNAL_PATHS.workstationConfig(WS_1)]: () => ({
        delivered: true,
        acknowledged: true,
        localSkillsDirs: ["/data/skills"],
        localMcpsDirs: [],
      }),
    });

    const res = await updateWorkstation(fakeCtx(`/api/workstations/${WS_1}`, { id: WS_1 }, { name: "renamed" }, "PATCH"));
    const body = (await res.json()) as { workstation: { id: string }; sync: ConfigSyncStatus };

    expect(res.status).toBe(200);
    expect(body.workstation.id).toBe(WS_1);
    expect(body.sync).toEqual({
      delivered: true,
      acknowledged: true,
      localSkillsDirs: ["/data/skills"],
      localMcpsDirs: [],
    });
    // The row is written first: a push can only ever report on a save that already happened.
    expect(trace[0].startsWith("db UPDATE workstations SET")).toBe(true);
    expect(trace.at(-1)).toBe(`relay POST ${RELAY_INTERNAL_PATHS.workstationConfig(WS_1)}`);
    // The push carries the stored roots, so the agent applies what the console shows.
    const push = relay.calls[0].body as {
      config: { id: string; allowedDirectories: string[]; localSkillsDirs: string[]; localMcpsDirs: string[] };
    };
    expect(push.config.id).toBe(WS_1);
    expect(push.config.allowedDirectories).toEqual(["/data"]);
    expect(push.config.localSkillsDirs).toEqual(["/data/skills"]);
    expect(push.config.localMcpsDirs).toEqual([]);
  });

  test("rejects non-UUID workstation ids with 400 invalid_workstation_id and canonicalizes uppercase UUIDs (AUD-V20-L03)", async () => {
    for (const badId of ["w1", "ws-1", "missing", "not-a-uuid"]) {
      const patchErr = await apiErrorOf(
        updateWorkstation(fakeCtx(`/api/workstations/${badId}`, { id: badId }, { name: "x" }, "PATCH")),
      );
      expect(patchErr.status).toBe(400);
      expect(patchErr.code).toBe("invalid_workstation_id");

      const syncErr = await apiErrorOf(
        syncWorkstationConfig(fakeCtx(`/api/workstations/${badId}/sync-config`, { id: badId }, {}, "POST")),
      );
      expect(syncErr.status).toBe(400);
      expect(syncErr.code).toBe("invalid_workstation_id");
    }

    // Uppercase UUID input is canonicalized to lowercase before hitting DB / relay hub.
    const upperId = WS_1.toUpperCase();
    db.workstations = [workstationRow({ id: WS_1 })];
    answerByPath({
      [RELAY_INTERNAL_PATHS.workstationConfig(WS_1)]: () => ({ delivered: true, acknowledged: true }),
    });
    const res = await syncWorkstationConfig(
      fakeCtx(`/api/workstations/${upperId}/sync-config`, { id: upperId }, {}, "POST"),
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { workstation: { id: string } };
    expect(body.workstation.id).toBe(WS_1);
    expect(relay.calls[0]?.path).toBe(RELAY_INTERNAL_PATHS.workstationConfig(WS_1));
  });

  test("an offline agent is a delivered:false badge, and the save still commits", async () => {
    db.workstations = [workstationRow()];
    relay.answer = () => {
      throw new RelayError("workstation_offline", "workstation is not connected", 409);
    };

    const res = await updateWorkstation(fakeCtx(`/api/workstations/${WS_1}`, { id: WS_1 }, { name: "renamed" }, "PATCH"));
    const body = (await res.json()) as { sync: ConfigSyncStatus };

    expect(res.status).toBe(200);
    expect(body.sync.delivered).toBe(false);
    expect(body.sync.acknowledged).toBe(false);
    expect(body.sync.reason).toBe("workstation is not connected");
    // The roots we asked for stand in for the ones the agent never reported.
    expect(body.sync.localSkillsDirs).toEqual(["/data/skills"]);
    // The write is not undone by the failed push; the push only happens after it.
    expect(db.writes.filter((write) => write.sql.startsWith("UPDATE workstations SET"))).toHaveLength(1);
    expect(trace.map((entry) => entry.split(" ")[0])).toEqual(["db", "relay"]);
  });

  test("a legacy relay that only says delivered:true is not read as a failure", async () => {
    db.workstations = [workstationRow()];
    answerByPath({ [RELAY_INTERNAL_PATHS.workstationConfig(WS_1)]: () => ({ delivered: true }) });

    const body = (await (
      await updateWorkstation(fakeCtx(`/api/workstations/${WS_1}`, { id: WS_1 }, { name: "renamed" }, "PATCH"))
    ).json()) as { sync: ConfigSyncStatus };

    // No acknowledgement simply means the agent never confirmed; nothing was reported missing.
    expect(body.sync).toEqual({
      delivered: true,
      acknowledged: false,
      localSkillsDirs: ["/data/skills"],
      localMcpsDirs: [],
    });
    expect(body.sync.reason).toBeUndefined();
  });

  test("updating allowedDirectories without localSkillsDirs re-validates the stored roots", async () => {
    db.workstations = [workstationRow()];

    const rejected = await apiErrorOf(
      updateWorkstation(fakeCtx(`/api/workstations/${WS_1}`, { id: WS_1 }, { allowedDirectories: ["/srv/app"] }, "PATCH")),
    );

    // A row whose skills roots can never resolve again is refused, not committed with a warning.
    expect(rejected.status).toBe(422);
    expect(rejected.code).toBe("skills_directory_outside_allowed");
    expect(rejected.message).toContain("/data/skills");
    expect(db.writes).toEqual([]);
    expect(relay.calls).toEqual([]);
  });

  test("a new allowed set that still contains the stored root keeps it untouched", async () => {
    db.workstations = [workstationRow()];
    answerByPath({ [RELAY_INTERNAL_PATHS.workstationConfig(WS_1)]: () => ({ delivered: true }) });

    const res = await updateWorkstation(
      fakeCtx(`/api/workstations/${WS_1}`, { id: WS_1 }, { allowedDirectories: ["/data"] }, "PATCH"),
    );
    const body = (await res.json()) as { workstation: { localSkillsDirs: string[] } };

    expect(res.status).toBe(200);
    // The allowed list is normalised to an absolute path, which differs per platform; only its
    // presence in the UPDATE is under test here.
    const written = JSON.parse(String(db.writes[0].params[0])) as string[];
    expect(written).toHaveLength(1);
    // localSkillsDirs was not resent, so the stored value is re-checked and left as it is.
    expect(db.writes[0].sql).not.toContain("local_skills_dirs");
    expect(body.workstation.localSkillsDirs).toEqual(["/data/skills"]);
  });

  test("POST sync-config is the retry button: same { workstation, sync }, no write", async () => {
    db.workstations = [workstationRow()];
    answerByPath({
      [RELAY_INTERNAL_PATHS.workstationConfig(WS_1)]: () => ({ delivered: true, acknowledged: true }),
    });

    const res = await syncWorkstationConfig(
      fakeCtx(`/api/workstations/${WS_1}/sync-config`, { id: WS_1 }, {}, "POST"),
    );
    const body = (await res.json()) as { workstation: { id: string }; sync: ConfigSyncStatus };

    expect(res.status).toBe(200);
    expect(body.workstation.id).toBe(WS_1);
    expect(body.sync).toEqual({
      delivered: true,
      acknowledged: true,
      localSkillsDirs: ["/data/skills"],
      localMcpsDirs: [],
    });
    expect(db.writes).toEqual([]);
  });

  test("sync-config for an unknown workstation UUID is a 404 with no relay call", async () => {
    const rejected = await apiErrorOf(
      syncWorkstationConfig(fakeCtx(`/api/workstations/${WS_MISSING}/sync-config`, { id: WS_MISSING }, {}, "POST")),
    );

    expect(rejected.status).toBe(404);
    expect(rejected.code).toBe("not_found");
    expect(relay.calls).toEqual([]);
  });
});

describe("login hardening, rate limits, and Argon2 concurrency limiter (AUD-V15-M01)", () => {
  test("login refuses Sec-Fetch-Site: cross-site with 403 before parsing or touching rate limits", async () => {
    for (const fetchSite of ["cross-site", "CROSS-SITE", " cross-site "]) {
      const rejected = await apiErrorOf(
        login(
          fakeCtx(
            "/api/auth/login",
            {},
            "not even json",
            "POST",
            { "content-type": "text/plain", "sec-fetch-site": fetchSite },
            "198.51.100.10",
          ),
        ),
      );
      expect(rejected.status).toBe(403);
      expect(rejected.code).toBe("forbidden");
    }
  });

  test("login refuses non-JSON Content-Type with 415", async () => {
    for (const contentType of ["text/plain", "application/x-www-form-urlencoded"]) {
      const rejected = await apiErrorOf(
        login(
          fakeCtx(
            "/api/auth/login",
            {},
            JSON.stringify({ username: "admin", password: "secret" }),
            "POST",
            { "content-type": contentType },
            "198.51.100.11",
          ),
        ),
      );
      expect(rejected.status).toBe(415);
      expect(rejected.code).toBe("unsupported_media_type");
    }
  });

  test("passwords over MAX_PASSWORD_BYTES (including multi-byte UTF-8) are refused with 422 before Argon2id", async () => {
    expect(MAX_PASSWORD_BYTES).toBe(1024);

    // 1025 ASCII bytes and 342 3-byte UTF-8 chars (1026 bytes, < 1024 code units).
    const overAscii = "a".repeat(MAX_PASSWORD_BYTES + 1);
    const overMultibyte = "€".repeat(342);
    expect(overMultibyte.length).toBeLessThan(MAX_PASSWORD_BYTES);
    expect(Buffer.byteLength(overMultibyte, "utf8")).toBeGreaterThan(MAX_PASSWORD_BYTES);

    for (const password of [overAscii, overMultibyte]) {
      const rejected = await apiErrorOf(
        login(fakeCtx("/api/auth/login", {}, { username: "admin", password }, "POST", {}, "198.51.100.12")),
      );
      expect(rejected.status).toBe(422);
      expect(rejected.code).toBe("validation_failed");

      expect(passwordSchema.safeParse({ currentPassword: password, newPassword: "valid-password-12" }).success).toBe(false);
      expect(passwordSchema.safeParse({ currentPassword: "valid-password-12", newPassword: password }).success).toBe(false);
    }
  });

  test("per-IP rate limit caps username spraying and refundFailureIn rolls back pre-reserved slots cleanly", () => {
    expect(MAX_IP_FAILURES).toBe(20);
    const ipMap = new Map<string, FailureEntry>();
    const now = 50_000;
    for (let i = 0; i < MAX_IP_FAILURES - 1; i += 1) {
      recordFailureIn(ipMap, "198.51.100.20", now, MAX_TRACKED_FAILURES, MAX_IP_FAILURES);
    }
    expect(isRateLimitedIn(ipMap, "198.51.100.20", now, MAX_IP_FAILURES)).toBe(false);

    recordFailureIn(ipMap, "198.51.100.20", now, MAX_TRACKED_FAILURES, MAX_IP_FAILURES);
    expect(isRateLimitedIn(ipMap, "198.51.100.20", now, MAX_IP_FAILURES)).toBe(true);

    refundFailureIn(ipMap, "198.51.100.20");
    expect(isRateLimitedIn(ipMap, "198.51.100.20", now, MAX_IP_FAILURES)).toBe(false);

    // Refunding the last reserved slot removes the entry; unknown keys are no-ops.
    const single = new Map<string, FailureEntry>();
    recordFailureIn(single, "k1", now);
    expect(single.has("k1")).toBe(true);
    refundFailureIn(single, "k1");
    expect(single.has("k1")).toBe(false);
    expect(() => refundFailureIn(single, "missing")).not.toThrow();
  });

  test("parallel login attempts reserve failure slots synchronously so a burst cannot bypass the lockout", async () => {
    // 6 simultaneous attempts for the same (ip, username): 5 reserve slots synchronously before
    // Argon2id runs and fail with 401; the 6th is refused immediately with 429 rate_limited.
    const ip = "198.51.100.30";
    const attempts = Array.from({ length: 6 }, () =>
      login(
        fakeCtx("/api/auth/login", {}, { username: "burst-user", password: "wrong-password" }, "POST", {}, ip),
      ).then(
        (res) => ({ kind: "response" as const, status: res.status }),
        (err) => ({ kind: "error" as const, status: err instanceof ApiError ? err.status : 500 }),
      ),
    );
    const results = await Promise.all(attempts);
    expect(results.filter((r) => r.kind === "response" && r.status === 429)).toHaveLength(1);
    expect(results.filter((r) => r.kind === "error" && r.status === 401)).toHaveLength(5);
  });

  test("createConcurrencyLimiter bounds concurrency, queues waiters, and throws SemaphoreBusyError when saturated", async () => {
    expect(MAX_CONCURRENT_ARGON2).toBe(2);
    expect(MAX_QUEUED_ARGON2).toBe(4);

    const limiter = createConcurrencyLimiter(2, 1, 500);
    let inFlight = 0;
    let peakInFlight = 0;
    const releases: Array<() => void> = [];

    const hold = (): Promise<string> =>
      limiter(
        () =>
          new Promise<string>((resolve) => {
            inFlight += 1;
            peakInFlight = Math.max(peakInFlight, inFlight);
            releases.push(() => {
              inFlight -= 1;
              resolve("done");
            });
          }),
      );

    // 2 active + 1 queued fills capacity; 4th immediately throws SemaphoreBusyError.
    const p1 = hold();
    const p2 = hold();
    const p3 = hold();
    await expect(limiter(async () => "overflow")).rejects.toBeInstanceOf(SemaphoreBusyError);
    expect(peakInFlight).toBe(2);

    // Draining releases queued task and keeps peakInFlight at 2.
    releases.shift()?.();
    await p1;
    releases.shift()?.();
    await p2;
    releases.shift()?.();
    expect(await p3).toBe("done");
    expect(peakInFlight).toBe(2);

    // A queued waiter that times out rejects with SemaphoreBusyError and leaves the limiter healthy.
    const shortTimeout = createConcurrencyLimiter(1, 1, 25);
    let releaseBlocker!: () => void;
    const blocker = shortTimeout(
      () =>
        new Promise<void>((resolve) => {
          releaseBlocker = resolve;
        }),
    );
    await expect(shortTimeout(async () => "late")).rejects.toBeInstanceOf(SemaphoreBusyError);
    releaseBlocker();
    await blocker;
    expect(await shortTimeout(async () => "recovered")).toBe("recovered");
  });
});

describe("OAuth client grants, redirect URI hardening, and detailed session close (AUD-V15-H03, L01, L08)", () => {
  test("DEFAULT_GRANT_TYPES excludes client_credentials and createClient uses it when omitted", async () => {
    expect([...DEFAULT_GRANT_TYPES]).toEqual(["authorization_code", "refresh_token"]);
    expect(DEFAULT_GRANT_TYPES).not.toContain("client_credentials");
    expect([...GRANT_TYPES]).toEqual(["authorization_code", "refresh_token", "client_credentials"]);

    const res = await createClient(
      fakeCtx(
        "/api/oauth-clients",
        {},
        { name: "gemini-web", redirectUris: VALID_URIS, scopes: ["mcp"] },
        "POST",
      ),
    );
    const body = (await res.json()) as { client: { grantTypes: string[] } };
    expect(res.status).toBe(200);
    expect(body.client.grantTypes).toEqual(["authorization_code", "refresh_token"]);
    expect(body.client.grantTypes).not.toContain("client_credentials");
  });

  test("explicit grantTypes validates allowed values and deduplicates on create/patch", async () => {
    expect(
      createClientSchema.safeParse({
        name: "m2m",
        redirectUris: VALID_URIS,
        scopes: ["mcp"],
        grantTypes: ["authorization_code", "refresh_token", "client_credentials"],
      }).success,
    ).toBe(true);
    expect(
      createClientSchema.safeParse({
        name: "bad",
        redirectUris: VALID_URIS,
        scopes: ["mcp"],
        grantTypes: [],
      }).success,
    ).toBe(false);
    expect(
      createClientSchema.safeParse({
        name: "bad",
        redirectUris: VALID_URIS,
        scopes: ["mcp"],
        grantTypes: ["implicit"],
      }).success,
    ).toBe(false);
    expect(patchClientSchema.safeParse({ grantTypes: ["password"] }).success).toBe(false);
    expect(patchClientSchema.safeParse({ grantTypes: ["client_credentials"] }).success).toBe(true);

    const res = await createClient(
      fakeCtx(
        "/api/oauth-clients",
        {},
        {
          name: "m2m",
          redirectUris: VALID_URIS,
          scopes: ["mcp"],
          grantTypes: ["client_credentials", "client_credentials"],
        },
        "POST",
      ),
    );
    const body = (await res.json()) as { client: { grantTypes: string[] } };
    expect(body.client.grantTypes).toEqual(["client_credentials"]);
  });

  test("redirectUriProblem rejects userinfo and fragments (including bare #) (AUD-V15-L08)", () => {
    for (const uri of [
      "https://u:p@example.com/cb",
      "https://user@example.com/cb",
      "http://u:p@localhost:3000/cb",
      "https://example.com/cb#frag",
      "https://example.com/cb#",
      "http://127.0.0.1:3000/cb#state",
    ]) {
      expect(redirectUriProblem(uri)).not.toBeNull();
      expect(patchClientSchema.safeParse({ redirectUris: [uri] }).success).toBe(false);
    }
  });

  test("closeClientSessionsDetailed parses closedSessions/closed and degrades cleanly on error (AUD-V15-L01)", async () => {
    expect(await closeClientSessionsDetailed("acw-1", async () => ({ closedSessions: 4 }))).toEqual({
      ok: true,
      closed: 4,
    });
    expect(await closeClientSessionsDetailed("acw-1", async () => ({ closed: 2 }))).toEqual({
      ok: true,
      closed: 2,
    });
    expect(await closeClientSessionsDetailed("acw-1", async () => ({ closedSessions: 0 }))).toEqual({
      ok: true,
      closed: 0,
    });
    for (const weird of [{}, { closedSessions: -1 }, { closedSessions: 1.5 }, { closedSessions: "3" }, null]) {
      expect(await closeClientSessionsDetailed("acw-1", async () => weird)).toEqual({ ok: true, closed: null });
    }
    expect(
      await closeClientSessionsDetailed("acw-1", async () => {
        throw new RelayError("relay_unreachable", "connect ECONNREFUSED");
      }),
    ).toEqual({ ok: false, closed: null });
  });

  test("rotate, deactivate, and delete responses include closedSessions alongside sessionsClosed (AUD-V15-L01)", async () => {
    db.clients = [clientRow()];
    answerByPath({ [RELAY_INTERNAL_PATHS.oauthClientCloseSessions("acw-abc123")]: () => ({ closedSessions: 3 }) });

    const rotated = (await (
      await rotateClientSecret(fakeCtx("/api/oauth-clients/client-row-id/rotate-secret", { id: "client-row-id" }, {}, "POST"))
    ).json()) as { sessionsClosed: boolean; closedSessions: number | null };
    expect(rotated.sessionsClosed).toBe(true);
    expect(rotated.closedSessions).toBe(3);

    const deactivated = (await (
      await updateOauthClient(fakeCtx("/api/oauth-clients/client-row-id", { id: "client-row-id" }, { isActive: false }, "PATCH"))
    ).json()) as { sessionsClosed: boolean; closedSessions: number | null };
    expect(deactivated.sessionsClosed).toBe(true);
    expect(deactivated.closedSessions).toBe(3);

    const deleted = (await (
      await deleteClient(fakeCtx("/api/oauth-clients/client-row-id", { id: "client-row-id" }, undefined, "DELETE"))
    ).json()) as { ok: boolean; sessionsClosed: boolean; closedSessions: number | null };
    expect(deleted).toEqual({ ok: true, sessionsClosed: true, closedSessions: 3 });

    // Relay failure surfaces sessionsClosed: false, closedSessions: null without failing the delete.
    relay.answer = () => {
      throw new RelayError("relay_unreachable", "connect ECONNREFUSED");
    };
    const deletedOffline = (await (
      await deleteClient(fakeCtx("/api/oauth-clients/client-row-id", { id: "client-row-id" }, undefined, "DELETE"))
    ).json()) as { ok: boolean; sessionsClosed: boolean; closedSessions: number | null };
    expect(deletedOffline).toEqual({ ok: true, sessionsClosed: false, closedSessions: null });
  });
});

describe("settings SSRF, origin-change secret clearing, and omitted-policy preservation (AUD-V15-H02, M10)", () => {
  const STORED_USER_AI_REVIEW = {
    baseUrl: "https://jev.example.com",
    endpointPath: "/v1/systemone",
    apiKey: "sk-stored-live-key",
    model: "jev-1.14.0",
    timeoutMs: 30_000,
  };
  const STORED_USER_POLICY = {
    allowedRules: ["keep my custom rule"],
    deniedRules: ["no curl"],
    escalateRules: [],
    maxAutoApproveRisk: "low",
    minApproveProbability: 0.85,
    concernActions: { ambiguous_intent: "reject" },
    customInstructions: "operator note",
  };

  function seedUserSettingsRow(): void {
    db.userSettings = [
      {
        user_id: TEST_USER_ID,
        ai_review_json: JSON.stringify(STORED_USER_AI_REVIEW),
        ai_review_policy_json: JSON.stringify(STORED_USER_POLICY),
        approval_timeout_ms: 120_000,
        max_output_bytes: 262_144,
        updated_at: "2026-01-01 00:00:00",
      },
    ];
  }

  test("changing baseUrl origin without a new apiKey clears the stored personal secret instead of forwarding it (AUD-V15-H02)", async () => {
    seedUserSettingsRow();
    relay.answer = () => ({ ok: true, envKeyConfigured: false });

    const res = await replaceSettings(
      fakeCtx(
        "/api/settings",
        {},
        {
          userSettings: {
            aiReview: { baseUrl: "https://other.example.com", apiKey: "", model: "jev-1.14.0", timeoutMs: 30_000 },
            approvalTimeoutMs: 120_000,
            maxOutputBytes: 262_144,
          },
        },
        "PUT",
      ),
    );
    const body = (await res.json()) as {
      userSettings: { aiReview: { apiKey: string; baseUrl: string } };
      aiReviewerStatus: { configured: boolean; source: string };
    };
    expect(res.status).toBe(200);
    expect(body.userSettings.aiReview.baseUrl).toBe("https://other.example.com");
    expect(body.userSettings.aiReview.apiKey).toBe("");
    expect(body.aiReviewerStatus.source).toBe("none");
    const persisted = JSON.parse(String(db.writes[0].params[1])) as Record<string, unknown>;
    expect("apiKey" in persisted).toBe(false);
  });

  test("keeping the same origin preserves the stored personal apiKey and omitting policy preserves stored user rules (AUD-V15-H02, M10)", async () => {
    seedUserSettingsRow();
    relay.answer = () => ({ ok: true, envKeyConfigured: false });

    const res = await replaceSettings(
      fakeCtx(
        "/api/settings",
        {},
        {
          userSettings: {
            aiReview: { baseUrl: "https://jev.example.com/v2", apiKey: "", model: "jev-1.14.0", timeoutMs: 30_000 },
            approvalTimeoutMs: 120_000,
            maxOutputBytes: 262_144,
          },
        },
        "PUT",
      ),
    );
    const body = (await res.json()) as {
      userSettings: {
        aiReview: { apiKey: string };
        aiReviewPolicy: {
          allowedRules: string[];
          deniedRules: string[];
          maxAutoApproveRisk: string;
          minApproveProbability: number;
          customInstructions: string;
        };
      };
      aiReviewerStatus: { configured: boolean; source: string };
    };
    expect(res.status).toBe(200);
    expect(body.userSettings.aiReview.apiKey).toBe("********");
    expect(body.aiReviewerStatus.source).toBe("user");
    // Stored policy survived the partial PUT that omitted `aiReviewPolicy`.
    expect(body.userSettings.aiReviewPolicy.allowedRules).toEqual(["keep my custom rule"]);
    expect(body.userSettings.aiReviewPolicy.deniedRules).toEqual(["no curl"]);
    expect(body.userSettings.aiReviewPolicy.maxAutoApproveRisk).toBe("low");
    expect(body.userSettings.aiReviewPolicy.minApproveProbability).toBe(0.85);
    expect(body.userSettings.aiReviewPolicy.customInstructions).toBe("operator note");
  });

  test("SSRF baseUrls are rejected with 422 invalid_settings before touching DB", async () => {
    relay.answer = () => ({ ok: true, envKeyConfigured: false });
    for (const badUrl of [
      "http://jev.example.com",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::ffff:127.0.0.1]",
      "https://u:p@jev.example.com",
      "https://jev.example.com?x=1",
    ]) {
      const rejected = await apiErrorOf(
        replaceSettings(
          fakeCtx(
            "/api/settings",
            {},
            {
              userSettings: {
                aiReview: { baseUrl: badUrl, model: "jev-1.14.0", timeoutMs: 30_000 },
                approvalTimeoutMs: 120_000,
                maxOutputBytes: 262_144,
              },
            },
            "PUT",
          ),
        ),
      );
      expect(rejected.status).toBe(422);
      expect(rejected.code).toBe("invalid_settings");
    }
    expect(db.writes).toEqual([]);
  });
});

describe("skills, processes, history, and internal-event bounds (AUD-V15-M15, L09, L10)", () => {
  test("skillFilesSchema rejects more than MAX_SKILL_FILES keys", () => {
    const atLimit = Object.fromEntries(Array.from({ length: MAX_SKILL_FILES }, (_, i) => [`f${i}.md`, "ok"]));
    const overLimit = Object.fromEntries(Array.from({ length: MAX_SKILL_FILES + 1 }, (_, i) => [`f${i}.md`, "ok"]));
    expect(skillFilesSchema.safeParse(atLimit).success).toBe(true);
    expect(skillFilesSchema.safeParse(overLimit).success).toBe(false);
    expect(createGlobalSkillSchema.safeParse({ name: "pdf", content: "# pdf", files: overLimit }).success).toBe(false);
    expect(updateGlobalSkillSchema.safeParse({ files: overLimit }).success).toBe(false);
  });

  test("global skill handlers reject invalid :name route params with 400 before calling the relay", async () => {
    for (const badName of ["", ".", "..", "../etc", "a/b", "foo\u0000bar"]) {
      const getErr = await apiErrorOf(getGlobalSkill(fakeCtx("/api/skills/global/x", { name: badName })));
      expect(getErr.status).toBe(400);
      expect(getErr.code).toBe("invalid_skill_name");

      const putErr = await apiErrorOf(
        updateGlobalSkill(fakeCtx("/api/skills/global/x", { name: badName }, { content: "x" }, "PUT")),
      );
      expect(putErr.status).toBe(400);
      expect(putErr.code).toBe("invalid_skill_name");

      const delErr = await apiErrorOf(deleteGlobalSkill(fakeCtx("/api/skills/global/x", { name: badName }, undefined, "DELETE")));
      expect(delErr.status).toBe(400);
      expect(delErr.code).toBe("invalid_skill_name");
    }
    expect(relay.calls).toEqual([]);
  });

  test("validatePathParam rejects dot segments, encoded dots, separators, and NUL bytes", async () => {
    expect(validatePathParam("workstation id", "ws-1")).toBe("ws-1");
    expect(validatePathParam("process id", "proc_01.a-b")).toBe("proc_01.a-b");

    for (const bad of ["", undefined, ".", "..", "%2e%2e", "a/b", "a\\b", "ws\u00001", "-bad", "a".repeat(129)]) {
      let caught: unknown = null;
      try {
        validatePathParam("id", bad);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      expect((caught as ApiError).status).toBe(400);
      expect((caught as ApiError).code).toBe("invalid_param");
    }

    // Route handlers reject hostile params with 400 and never call the relay.
    const listErr = await apiErrorOf(listWorkstationProcesses(fakeCtx("/api/workstations/../processes", { id: ".." })));
    expect(listErr.status).toBe(400);
    expect(listErr.code).toBe("invalid_param");

    const statusErr = await apiErrorOf(
      getProcessStatus(fakeCtx("/api/workstations/ws-1/processes/..", { id: "ws-1", procId: ".." })),
    );
    expect(statusErr.status).toBe(400);
    expect(relay.calls).toEqual([]);
  });

  test("mapWithConcurrency caps fan-out concurrency at MAX_PROCESS_FANOUT_CONCURRENCY (8) and preserves order", async () => {
    expect(MAX_PROCESS_FANOUT_CONCURRENCY).toBe(8);
    expect(await mapWithConcurrency([], 8, async (x) => x)).toEqual([]);

    const items = Array.from({ length: 24 }, (_, i) => i);
    let active = 0;
    let peak = 0;
    const settled = await mapWithConcurrency(items, MAX_PROCESS_FANOUT_CONCURRENCY, async (item) => {
      active += 1;
      peak = Math.max(peak, active);
      await Bun.sleep(5);
      active -= 1;
      if (item % 7 === 0) throw new Error(`fail-${item}`);
      return item * 10;
    });

    expect(peak).toBeLessThanOrEqual(MAX_PROCESS_FANOUT_CONCURRENCY);
    expect(peak).toBeGreaterThan(1);
    expect(settled).toHaveLength(items.length);
    for (let i = 0; i < items.length; i += 1) {
      const outcome = settled[i]!;
      if (i % 7 === 0) {
        expect(outcome.status).toBe("rejected");
      } else {
        expect(outcome).toEqual({ status: "fulfilled", value: i * 10 });
      }
    }
  });

  test("toFilterDate rejects impossible calendar dates with 400 invalid_date and accepts valid dates (AUD-V15-L10)", () => {
    expect(toFilterDate(null, false)).toBeNull();
    expect(toFilterDate("   ", true)).toBeNull();
    expect(toFilterDate("2026-02-28", false)).toBe("2026-02-28 00:00:00");
    expect(toFilterDate("2026-02-28", true)).toBe("2026-02-28 23:59:59");
    expect(toFilterDate("2024-02-29", false)).toBe("2024-02-29 00:00:00");
    expect(toFilterDate("2026-02-28T12:30:45Z", false)).toBe("2026-02-28 12:30:45");

    for (const invalid of [
      "2026-02-29",
      "2026-02-31",
      "2026-04-31",
      "2026-13-01",
      "2026-00-10",
      "2026-02-31T00:00:00Z",
      "2026-02-28T25:00:00Z",
      "1969-12-31",
      "not-a-date",
    ]) {
      let caught: unknown = null;
      try {
        toFilterDate(invalid, false);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      expect((caught as ApiError).status).toBe(400);
      expect((caught as ApiError).code).toBe("invalid_date");
    }
  });

  test("history LIST_COLUMNS omits heavy LONGTEXT columns and MAX_HISTORY_SEARCH_CHARS caps q at 256 (AUD-V15-M15)", async () => {
    expect(MAX_HISTORY_SEARCH_CHARS).toBe(256);
    for (const heavyColumn of ["stdout_text", "stderr_text", "result_json", "tool_calls_json"]) {
      expect(LIST_COLUMNS).not.toContain(heavyColumn);
      expect(DETAIL_COLUMNS).toContain(heavyColumn);
    }
    expect(LIST_COLUMNS).toContain("LEFT(h.code_snippet, 512)");

    const okRes = await listHistory(fakeCtx(`/api/history?q=${"a".repeat(MAX_HISTORY_SEARCH_CHARS)}`));
    expect(okRes.status).toBe(200);

    const tooLong = await apiErrorOf(listHistory(fakeCtx(`/api/history?q=${"a".repeat(MAX_HISTORY_SEARCH_CHARS + 1)}`)));
    expect(tooLong.status).toBe(400);
    expect(tooLong.code).toBe("invalid_filter");
  });

  test("handleInternalEvents checks HMAC headers before reading body and enforces MAX_INTERNAL_EVENT_BYTES (AUD-V15-M15)", async () => {
    expect(MAX_INTERNAL_EVENT_BYTES).toBe(256 * 1024);

    // Missing HMAC headers must be rejected BEFORE consuming the body stream.
    let bodyPulled = false;
    const unreadStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          bodyPulled = true;
          controller.enqueue(new TextEncoder().encode("{}"));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    const missingAuth = await handleInternalEvents(
      new Request("http://127.0.0.1:8121/internal/events", { method: "POST", body: unreadStream }),
      "127.0.0.1",
    );
    expect(missingAuth.status).toBe(401);
    expect(bodyPulled).toBe(false);
    for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
      expect(missingAuth.headers.get(name)).toBe(value);
    }

    // Missing nonce header also returns 401 before touching body.
    let bodyPulledNoNonce = false;
    const unreadStream2 = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          bodyPulledNoNonce = true;
          controller.enqueue(new TextEncoder().encode("{}"));
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
    const missingNonce = await handleInternalEvents(
      new Request("http://127.0.0.1:8121/internal/events", {
        method: "POST",
        headers: {
          [INTERNAL_TIMESTAMP_HEADER]: String(Date.now()),
          [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
        },
        body: unreadStream2,
      }),
      "127.0.0.1",
    );
    expect(missingNonce.status).toBe(401);
    expect(bodyPulledNoNonce).toBe(false);

    // Oversized payload with auth headers present is rejected with 413 payload_too_large.
    const authHeaders = {
      [INTERNAL_TIMESTAMP_HEADER]: String(Date.now()),
      [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
      [INTERNAL_NONCE_HEADER]: "0123456789abcdef0123456789abcdef",
    };
    const oversized = await handleInternalEvents(
      new Request("http://127.0.0.1:8121/internal/events", {
        method: "POST",
        headers: authHeaders,
        body: "x".repeat(MAX_INTERNAL_EVENT_BYTES + 1),
      }),
      "127.0.0.1",
    );
    expect(oversized.status).toBe(413);
    expect(((await oversized.json()) as InternalEventsFailure).error?.code).toBe("payload_too_large");
    for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
      expect(oversized.headers.get(name)).toBe(value);
    }
  });
});

describe("public bootstrap, TRUSTED_PROXIES, custom endpointPath, and storageLimits routes", () => {
  test("GET /api/public/bootstrap returns 200 signed out (zero user fields), 200 signed in, dynamic URLs/fallbacks, no-store + security headers, and defaultLimits", async () => {
    expect(isPublicApiRoute("GET", "/api/public/bootstrap")).toBe(true);
    expect(requiresCsrf("GET", "/api/public/bootstrap")).toBe(false);

    const prevPublicBase = process.env.PUBLIC_BASE_URL;
    const prevRelayUrl = process.env.RELAY_URL;
    const prevAllowReg = process.env.ALLOW_REGISTRATION;
    try {
      // 1. Signed out with no env URLs -> falls back to example.com defaults & relay storage caps.
      delete process.env.PUBLIC_BASE_URL;
      delete process.env.RELAY_URL;
      process.env.ALLOW_REGISTRATION = "true";
      resetEnvCache();

      relay.answer = (call) => {
        if (call.path === RELAY_INTERNAL_PATHS.storageLimits) {
          return {
            globalSkills: { maxFolders: 320, maxBytes: 128 * 1024 * 1024 },
            globalMcps: { maxFolders: 150, maxBytes: 96 * 1024 * 1024 },
          };
        }
        throw new Error(`unexpected relay call: ${call.path}`);
      };

      const guestRes = await publicBootstrap(fakeCtx("/api/public/bootstrap", {}, undefined, "GET", {}, "127.0.0.1", null));
      expect(guestRes.status).toBe(200);
      expect(guestRes.headers.get("cache-control")).toBe("no-store");
      for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
        expect(guestRes.headers.get(name)).toBe(value);
      }
      const guest = (await guestRes.json()) as PublicBootstrapResponse;
      expect(guest).toEqual({
        authenticated: false,
        registrationEnabled: true,
        relayMcpUrl: FALLBACK_RELAY_MCP_URL,
        relayWsUrl: FALLBACK_RELAY_WS_URL,
        defaultLimits: {
          globalSkills: { maxFolders: 320, maxBytes: 128 * 1024 * 1024 },
          globalMcps: { maxFolders: 150, maxBytes: 96 * 1024 * 1024 },
        },
      });
      expect("user" in guest).toBe(false);
      expect("csrfToken" in guest).toBe(false);

      // 2. Signed in via session cookie with PUBLIC_BASE_URL & RELAY_URL set, ALLOW_REGISTRATION=false, and relay unreachable -> falls back to DEFAULT_USER_STORAGE_LIMITS.
      process.env.PUBLIC_BASE_URL = "https://relay.custom.example/";
      process.env.RELAY_URL = "wss://ws.custom.example/ws/agent";
      process.env.ALLOW_REGISTRATION = "false";
      resetEnvCache();
      relay.answer = null; // unreachable

      db.sessions = [
        {
          id: "sess-boot-1",
          user_id: TEST_USER_ID,
          csrf_token: "csrf-boot-1",
          expires_at: "2099-01-01 00:00:00",
          username: "alice",
          email: "alice@example.com",
          is_active: 1,
          created_at: "2026-01-01 00:00:00",
          updated_at: "2026-01-02 00:00:00",
        },
      ];

      const authedRes = await publicBootstrap(
        fakeCtx(
          "/api/public/bootstrap",
          {},
          undefined,
          "GET",
          { cookie: "acw_session=raw-session-token" },
          "127.0.0.1",
          null,
        ),
      );
      expect(authedRes.status).toBe(200);
      expect(authedRes.headers.get("cache-control")).toBe("no-store");
      const authedBody = (await authedRes.json()) as PublicBootstrapResponse;
      expect(authedBody.authenticated).toBe(true);
      expect(authedBody.registrationEnabled).toBe(false);
      expect(authedBody.relayMcpUrl).toBe("https://relay.custom.example/mcp");
      expect(authedBody.relayWsUrl).toBe("wss://ws.custom.example/ws/agent");
      expect(authedBody.csrfToken).toBe("csrf-boot-1");
      expect(authedBody.user?.username).toBe("alice");
      expect(authedBody.user?.email).toBe("alice@example.com");
      expect(authedBody.defaultLimits).toEqual(DEFAULT_USER_STORAGE_LIMITS);
    } finally {
      if (prevPublicBase === undefined) delete process.env.PUBLIC_BASE_URL;
      else process.env.PUBLIC_BASE_URL = prevPublicBase;
      if (prevRelayUrl === undefined) delete process.env.RELAY_URL;
      else process.env.RELAY_URL = prevRelayUrl;
      if (prevAllowReg === undefined) delete process.env.ALLOW_REGISTRATION;
      else process.env.ALLOW_REGISTRATION = prevAllowReg;
      resetEnvCache();
    }
  });

  test("TRUSTED_PROXIES isolates /api/auth/login rate limits per forwarded client while /internal/events stays raw-peer and refuses proxy headers", async () => {
    const prevTrusted = process.env.TRUSTED_PROXIES;
    try {
      process.env.TRUSTED_PROXIES = "127.0.0.1";
      resetEnvCache();

      const trusted = parseTrustedProxies("127.0.0.1");
      const reqUserA = new Request("http://admin.local/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.51" },
        body: JSON.stringify({ username: "proxy_lockout_target", password: "wrong-password-123" }),
      });
      const reqUserB = new Request("http://admin.local/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.52" },
        body: JSON.stringify({ username: "proxy_lockout_target", password: "wrong-password-123" }),
      });

      const ipA = resolveApiClientIp("127.0.0.1", reqUserA, trusted);
      const ipB = resolveApiClientIp("127.0.0.1", reqUserB, trusted);
      expect(ipA).toBe("203.0.113.51");
      expect(ipB).toBe("203.0.113.52");

      // 5 failed logins from forwarded client A trigger 429 on client A's 6th attempt.
      for (let i = 0; i < 5; i += 1) {
        const err = await apiErrorOf(
          login(fakeCtx("/api/auth/login", {}, { username: "proxy_lockout_target", password: "wrong-password-123" }, "POST", {}, ipA, null)),
        );
        expect(err.status).toBe(401);
      }
      const lockedA = await login(
        fakeCtx("/api/auth/login", {}, { username: "proxy_lockout_target", password: "wrong-password-123" }, "POST", {}, ipA, null),
      );
      expect(lockedA.status).toBe(429);

      // Client B behind the same 127.0.0.1 proxy is NOT locked out (gets 401 invalid_credentials, not 429).
      const errB = await apiErrorOf(
        login(fakeCtx("/api/auth/login", {}, { username: "proxy_lockout_target", password: "wrong-password-123" }, "POST", {}, ipB, null)),
      );
      expect(errB.status).toBe(401);

      // Meanwhile POST /internal/events MUST still reject forwarded headers even when TRUSTED_PROXIES=127.0.0.1!
      for (const header of ["x-forwarded-for", "forwarded", "x-real-ip"]) {
        const blocked = await handleInternalEvents(
          new Request("http://127.0.0.1:8121/internal/events", {
            method: "POST",
            headers: { [header]: "127.0.0.1" },
            body: "{}",
          }),
          "127.0.0.1",
        );
        expect(blocked.status).toBe(403);
        expect(((await blocked.json()) as InternalEventsFailure).error?.code).toBe("forbidden_peer");
      }
    } finally {
      if (prevTrusted === undefined) delete process.env.TRUSTED_PROXIES;
      else process.env.TRUSTED_PROXIES = prevTrusted;
      resetEnvCache();
    }
  });

  test("PUT /api/settings validates endpointPath, enforces tightened AUD-V15-H02 on endpointPath change, and allows blank baseUrl to clear override", async () => {
    db.settings = [
      {
        key: "ai_review",
        value_json: JSON.stringify({
          baseUrl: "https://jev.example.com",
          endpointPath: "/v1/systemone",
          apiKey: "",
          model: "jev-1.14.0",
          timeoutMs: 30_000,
        }),
      },
    ];
    db.userSettings = [
      {
        user_id: TEST_USER_ID,
        ai_review_json: JSON.stringify({
          baseUrl: "https://jev.example.com",
          endpointPath: "/v1/systemone",
          apiKey: "sk-personal-secret",
          model: "jev-1.14.0",
          timeoutMs: 30_000,
        }),
        ai_review_policy_json: null,
        approval_timeout_ms: 120_000,
        max_output_bytes: 262_144,
        storage_limits_json: null,
        updated_at: "2026-01-01 00:00:00",
      },
    ];
    relay.answer = (call) => {
      if (call.path === RELAY_INTERNAL_PATHS.aiReviewStatus) {
        return {
          envKeyConfigured: true,
          envBaseUrlConfigured: true,
          serverKeyConfigured: true,
          serverDefaultBaseUrl: "https://jev.example.com",
          serverDefaultEndpointPath: "/v1/systemone",
          serverDefaultModel: "jev-1.14.0",
          serverDefaultTimeoutMs: 30_000,
        };
      }
      if (call.path === RELAY_INTERNAL_PATHS.storageLimits) {
        return DEFAULT_USER_STORAGE_LIMITS;
      }
      return { invalidated: true };
    };

    // 1. Invalid endpointPath returns 422 invalid_ai_review_endpoint_path without touching DB.
    for (const badPath of ["v2/decide", "/v1/../secret", "/v1/decide?x=1", "/v1/decide#frag", "/v1//dup"]) {
      const err = await apiErrorOf(
        replaceSettings(
          fakeCtx("/api/settings", {}, { userSettings: { aiReview: { endpointPath: badPath } } }, "PUT"),
        ),
      );
      expect(err.status).toBe(422);
      expect(err.code).toBe("invalid_ai_review_endpoint_path");
    }
    expect(db.writes).toHaveLength(0);

    // 2. Changing endpointPath on the SAME origin without a fresh key clears the stored user apiKey AND blocks server key inheritance!
    const changedPathRes = await replaceSettings(
      fakeCtx(
        "/api/settings",
        {},
        { userSettings: { aiReview: { baseUrl: "https://jev.example.com", endpointPath: "/v2/decide", apiKey: "" } } },
        "PUT",
      ),
    );
    expect(changedPathRes.status).toBe(200);
    const changedPathView = (await changedPathRes.json()) as SettingsView;
    expect(changedPathView.userSettings.aiReview.endpointPath).toBe("/v2/decide");
    expect(changedPathView.userSettings.aiReview.apiKey).toBe("");
    expect(changedPathView.aiReviewerStatus.source).toBe("none");
    expect(changedPathView.aiReviewerStatus.configured).toBe(false);
    expect(changedPathView.aiReviewerStatus.serverDefaultEndpointPath).toBe("/v1/systemone");

    // 3. Clearing baseUrl with "" and resetting endpointPath to "" reverts to server default cleanly.
    const clearedRes = await replaceSettings(
      fakeCtx(
        "/api/settings",
        {},
        { userSettings: { aiReview: { baseUrl: "", endpointPath: "" } } },
        "PUT",
      ),
    );
    expect(clearedRes.status).toBe(200);
    const clearedView = (await clearedRes.json()) as SettingsView;
    expect(clearedView.userSettings.aiReview.baseUrl).toBe("https://jev.example.com");
    expect(clearedView.userSettings.aiReview.endpointPath).toBe("/v1/systemone");
    expect(clearedView.aiReviewerStatus.source).toBe("server");
    expect(clearedView.aiReviewerStatus.configured).toBe(true);
  });

  test("PUT /api/settings validates storageLimits against live host caps (422 above cap or below min) and persists valid storage_limits_json", async () => {
    const hostCaps = {
      globalSkills: { maxFolders: 50, maxBytes: 16 * 1024 * 1024 },
      globalMcps: { maxFolders: 25, maxBytes: 8 * 1024 * 1024 },
    };
    relay.answer = (call) => {
      if (call.path === RELAY_INTERNAL_PATHS.storageLimits) return hostCaps;
      if (call.path === RELAY_INTERNAL_PATHS.aiReviewStatus) return { envKeyConfigured: false };
      return { invalidated: true };
    };

    // Above host cap, below min, and non-integer all fail with 422 invalid_storage_limits and zero DB writes.
    const badPayloads = [
      { globalSkills: { maxFolders: 51 } },
      { globalSkills: { maxFolders: 0 } },
      { globalSkills: { maxFolders: 12.5 } },
      { globalSkills: { maxBytes: 16 * 1024 * 1024 + 1 } },
      { globalSkills: { maxBytes: STORAGE_LIMIT_BOUNDS.globalSkillsMaxBytes.min - 1 } },
      { globalMcps: { maxFolders: 26 } },
      { globalMcps: { maxBytes: 8 * 1024 * 1024 + 1 } },
      { globalMcps: { maxBytes: 512 } },
    ];
    for (const storageLimits of badPayloads) {
      const err = await apiErrorOf(
        replaceSettings(fakeCtx("/api/settings", {}, { userSettings: { storageLimits } }, "PUT")),
      );
      expect(err.status).toBe(422);
      expect(err.code).toBe("invalid_storage_limits");
    }
    expect(db.writes).toHaveLength(0);

    // Valid limits within host caps persist into storage_limits_json and echo back cleanly.
    const validLimits = {
      globalSkills: { maxFolders: 40, maxBytes: 10 * 1024 * 1024 },
      globalMcps: { maxFolders: 15, maxBytes: 4 * 1024 * 1024 },
    };
    const putRes = await replaceSettings(
      fakeCtx("/api/settings", {}, { userSettings: { storageLimits: validLimits } }, "PUT"),
    );
    expect(putRes.status).toBe(200);
    const putView = (await putRes.json()) as SettingsView;
    expect(putView.userSettings.storageLimits).toEqual(validLimits);
    expect(putView.storageLimitsHostCaps).toEqual(hostCaps);
    expect(db.writes).toHaveLength(1);
    expect(JSON.parse(String(db.writes[0].params[6]))).toEqual(validLimits);

    // Subsequent GET /api/settings reads back persisted storage_limits_json.
    const getRes = await readSettings(fakeCtx("/api/settings"));
    expect(getRes.status).toBe(200);
    const getView = (await getRes.json()) as SettingsView;
    expect(getView.userSettings.storageLimits).toEqual(validLimits);
    expect(getView.storageLimitsHostCaps).toEqual(hostCaps);
  });
});

/* ------------------------------------------------------------------------------------------------
 * Account deletion (POST /api/auth/account/delete): full database + relay storage + session wipe
 * ---------------------------------------------------------------------------------------------- */

describe("POST /api/auth/account/delete", () => {
  test("deleteAccountSchema requires currentPassword, bounded confirmPhrase (<= 64 chars), and exact phrase", () => {
    expect(
      deleteAccountSchema.safeParse({
        currentPassword: "correct-horse-battery-staple",
        confirmPhrase: DELETE_ACCOUNT_PHRASE,
      }).success,
    ).toBe(true);
    expect(
      deleteAccountSchema.safeParse({
        currentPassword: "",
        confirmPhrase: DELETE_ACCOUNT_PHRASE,
      }).success,
    ).toBe(false);
    expect(
      deleteAccountSchema.safeParse({
        currentPassword: "correct-horse-battery-staple",
        confirmPhrase: "delete my account",
      }).success,
    ).toBe(false);
    expect(
      deleteAccountSchema.safeParse({
        currentPassword: "correct-horse-battery-staple",
        confirmPhrase: " ".repeat(100) + DELETE_ACCOUNT_PHRASE,
      }).success,
    ).toBe(false);
  });

  test("refuses cross-site Sec-Fetch-Site requests on changePassword and deleteAccount (AUD-V33-M01)", async () => {
    for (const [fn, path, body] of [
      [
        changePassword,
        "/api/auth/password",
        { currentPassword: "old-password-12345", newPassword: "new-password-12345" },
      ],
      [
        deleteAccount,
        "/api/auth/account/delete",
        { currentPassword: "old-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
      ],
    ] as const) {
      let caught: unknown = null;
      try {
        await fn(fakeCtx(path, {}, body, "POST", { "sec-fetch-site": "cross-site" }, "10.10.0.99"));
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      expect((caught as ApiError).status).toBe(403);
      expect((caught as ApiError).code).toBe("forbidden");
    }
    expect(db.reads).toHaveLength(0);
    expect(relay.calls).toHaveLength(0);
  });

  test("rejects wrong password with 403 without touching relay or mutating rows", async () => {
    const hash = await hashPassword("correct-password-12345");
    db.users = [{ id: TEST_USER_ID, password_hash: hash }];

    let caught: unknown = null;
    try {
      await deleteAccount(
        fakeCtx(
          "/api/auth/account/delete",
          {},
          { currentPassword: "wrong-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
          "POST",
          {},
          "10.10.0.1",
        ),
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as ApiError).status).toBe(403);
    expect((caught as ApiError).code).toBe("invalid_password");
    expect(relay.calls).toHaveLength(0);
    expect(db.writes).toHaveLength(0);
  });

  test("returns 409 account_deletion_in_progress when atomic freeze sees affectedRows !== 1 (AUD-V33-H01)", async () => {
    const hash = await hashPassword("correct-password-12345");
    db.users = [{ id: TEST_USER_ID, password_hash: hash }];
    db.freezeAffectedRows = 0;

    let caught: unknown = null;
    try {
      await deleteAccount(
        fakeCtx(
          "/api/auth/account/delete",
          {},
          { currentPassword: "correct-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
          "POST",
          {},
          "10.10.0.8",
        ),
      );
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect((caught as ApiError).status).toBe(409);
    expect((caught as ApiError).code).toBe("account_deletion_in_progress");
    expect(relay.calls).toHaveLength(0);
  });

  test("freezes before relay purge, restores is_active=1 and returns sanitized 502 on relay failure (AUD-V33-H01, AUD-V33-L02)", async () => {
    const hash = await hashPassword("correct-password-12345");
    db.users = [{ id: TEST_USER_ID, password_hash: hash }];

    // 1. Relay unreachable
    relay.answer = null;
    let unreachableErr: unknown = null;
    try {
      await deleteAccount(
        fakeCtx(
          "/api/auth/account/delete",
          {},
          { currentPassword: "correct-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
          "POST",
          {},
          "10.10.0.2",
        ),
      );
    } catch (err) {
      unreachableErr = err;
    }
    expect(unreachableErr).toBeInstanceOf(ApiError);
    expect((unreachableErr as ApiError).status).toBe(502);
    expect((unreachableErr as ApiError).code).toBe("relay_purge_failed");
    // Must not leak raw ECONNREFUSED or internal loopback details (AUD-V33-L02)
    expect((unreachableErr as ApiError).message).not.toContain("ECONNREFUSED");
    expect(db.writes.map((w) => w.sql)).toEqual([
      "UPDATE admin_users SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1",
      "UPDATE admin_users SET is_active = 1, updated_at = ? WHERE id = ?",
    ]);
    expect(trace.indexOf("db UPDATE admin_users SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1")).toBeLessThan(
      trace.indexOf(`relay POST ${RELAY_INTERNAL_PATHS.userRevoke(TEST_USER_ID)}`),
    );

    // 2. Relay returns purgedStorage: false
    db.writes = [];
    relay.calls = [];
    trace.length = 0;
    relay.answer = () => ({
      closedSessions: 1,
      disconnectedWorkstations: 1,
      expiredApprovals: 0,
      purgedStorage: false,
    });
    let partialErr: unknown = null;
    try {
      await deleteAccount(
        fakeCtx(
          "/api/auth/account/delete",
          {},
          { currentPassword: "correct-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
          "POST",
          {},
          "10.10.0.3",
        ),
      );
    } catch (err) {
      partialErr = err;
    }
    expect(partialErr).toBeInstanceOf(ApiError);
    expect((partialErr as ApiError).status).toBe(502);
    expect((partialErr as ApiError).code).toBe("relay_purge_failed");
    expect(db.writes.map((w) => w.sql)).toEqual([
      "UPDATE admin_users SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1",
      "UPDATE admin_users SET is_active = 1, updated_at = ? WHERE id = ?",
    ]);
  });

  test("freezes user, purges relay storage, deletes all tables (incl. client_credentials tokens), closes SSE streams, and clears session cookie", async () => {
    const hash = await hashPassword("correct-password-12345");
    db.users = [{ id: TEST_USER_ID, password_hash: hash }];
    relay.answer = () => ({
      closedSessions: 2,
      disconnectedWorkstations: 1,
      expiredApprovals: 1,
      purgedStorage: true,
    });

    const userAbort = new AbortController();
    const sseRes = hub.stream(
      new Request("http://127.0.0.1:8121/api/events", { signal: userAbort.signal }),
      { sessionId: "sess-1", userId: TEST_USER_ID, expiresAt: "2099-01-01T00:00:00.000Z" },
    );
    const reader = sseRes.body!.getReader();
    await reader.read(); // drain ": connected"

    try {
      const res = await deleteAccount(
        fakeCtx(
          "/api/auth/account/delete",
          {},
          { currentPassword: "correct-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
          "POST",
          {},
          "10.10.0.4",
        ),
      );
      expect(res.status).toBe(200);
      const setCookie = res.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("acw_session=");
      expect(setCookie).toContain("Max-Age=0");

      const payload = (await res.json()) as {
        ok: boolean;
        deleted: boolean;
        revocation: { purgedStorage: boolean; closedSessions: number; disconnectedWorkstations: number };
      };
      expect(payload.ok).toBe(true);
      expect(payload.deleted).toBe(true);
      expect(payload.revocation.purgedStorage).toBe(true);

      // Order: atomic freeze -> relay revoke+purge -> transactional deletes
      const freezeIdx = trace.indexOf("db UPDATE admin_users SET is_active = 0, updated_at = ? WHERE id = ? AND is_active = 1");
      const relayIdx = trace.indexOf(`relay POST ${RELAY_INTERNAL_PATHS.userRevoke(TEST_USER_ID)}`);
      const deleteUserIdx = trace.indexOf("db DELETE FROM admin_users WHERE id = ?");
      expect(freezeIdx).toBeGreaterThanOrEqual(0);
      expect(relayIdx).toBeGreaterThan(freezeIdx);
      expect(deleteUserIdx).toBeGreaterThan(relayIdx);

      // Relay revoke called with purgeStorage: true
      expect(relay.calls).toHaveLength(1);
      expect(relay.calls[0]?.method).toBe("POST");
      expect(relay.calls[0]?.path).toBe(RELAY_INTERNAL_PATHS.userRevoke(TEST_USER_ID));
      expect(relay.calls[0]?.body).toEqual({ purgeStorage: true });

      const writesSql = db.writes.map((w) => w.sql);
      // Explicit client_credentials + user-owned token/code deletes (AUD-V33-M02)
      expect(
        writesSql.some((s) => s.includes("DELETE t FROM oauth_tokens t") && s.includes("c.owner_user_id = ?")),
      ).toBe(true);
      expect(
        writesSql.some((s) => s.includes("DELETE a FROM oauth_auth_codes a") && s.includes("c.owner_user_id = ?")),
      ).toBe(true);

      for (const expectedTable of [
        "DELETE FROM approval_requests WHERE owner_user_id = ?",
        "DELETE FROM command_history WHERE owner_user_id = ?",
        "DELETE FROM user_settings WHERE user_id = ?",
        "DELETE FROM oauth_clients WHERE owner_user_id = ?",
        "DELETE FROM workstations WHERE owner_user_id = ?",
        "DELETE FROM admin_sessions WHERE user_id = ?",
        "DELETE FROM admin_users WHERE id = ?",
      ]) {
        expect(writesSql).toContain(expectedTable);
      }

      // Verify every write bound TEST_USER_ID
      for (const write of db.writes) {
        expect(write.params).toContain(TEST_USER_ID);
      }

      // SSE stream for deleted user is closed immediately
      const nextRead = await reader.read();
      expect(nextRead.done).toBe(true);
    } finally {
      userAbort.abort();
      await reader.cancel().catch(() => undefined);
    }
  });

  test("enforces per-user failure cap across rotating IPs on deleteAccount (AUD-V33-L01)", async () => {
    const hash = await hashPassword("correct-password-12345");
    const rateUserId = "99999999-9999-4999-8999-999999999999";
    const rateSession = { ...ADMIN_SESSION, userId: rateUserId };
    db.users = [{ id: rateUserId, password_hash: hash }];

    for (let i = 0; i < MAX_USER_PASSWORD_FAILURES; i += 1) {
      let err: unknown = null;
      try {
        await deleteAccount(
          fakeCtx(
            "/api/auth/account/delete",
            {},
            { currentPassword: "wrong-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
            "POST",
            {},
            `10.99.0.${i + 1}`,
            rateSession,
          ),
        );
      } catch (caught) {
        err = caught;
      }
      expect(err).toBeInstanceOf(ApiError);
      expect((err as ApiError).status).toBe(403);
    }

    const limitedRes = await deleteAccount(
      fakeCtx(
        "/api/auth/account/delete",
        {},
        { currentPassword: "correct-password-12345", confirmPhrase: DELETE_ACCOUNT_PHRASE },
        "POST",
        {},
        "10.99.1.1",
        rateSession,
      ),
    );
    expect(limitedRes.status).toBe(429);
  });
});
