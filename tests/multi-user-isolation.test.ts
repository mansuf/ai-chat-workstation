/**
 * v2.2.0 multi-user tenant isolation & flat-user self-registration security test suite (Invariant 14).
 *
 * Proves that every registered account is an equal tenant (no admin/user hierarchy, no /api/users),
 * self-registration enforces strict validation/rate-limits/CSRF/duplicate guards, and one tenant
 * (User A) can never view, mutate, receive live events for, execute against, decide approvals for,
 * or leak AI reviewer credentials to another tenant (User B).
 */
import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_AI_REVIEW_POLICY,
  RELAY_INTERNAL_PATHS,
  type EffectiveUserSettings,
  type SettingsView,
  type SystemSettings,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { handleApi } from "../packages/admin-server/src/api.ts";
import { ApiError, type Ctx } from "../packages/admin-server/src/http.ts";
import { resetEnvCache } from "../packages/admin-server/src/env.ts";
import { bootstrapAdmin } from "../packages/admin-server/src/auth/bootstrap.ts";
import { isPublicApiRoute, requiresCsrf } from "../packages/admin-server/src/auth/csrf.ts";
import { parseInternalEvent } from "../packages/admin-server/src/internal/events.ts";
import { createHub } from "../packages/admin-server/src/realtime/hub.ts";
import { decideApproval as adminDecideApproval, listPendingApprovals } from "../packages/admin-server/src/routes/approvals.ts";
import {
  login,
  MAX_PASSWORD_BYTES,
  MAX_REGISTER_IP_ATTEMPTS,
  me,
  register,
  registerSchema,
  USERNAME_PATTERN,
} from "../packages/admin-server/src/routes/auth.ts";
import {
  createGlobalMcp as adminCreateGlobalMcp,
  deleteGlobalMcp as adminDeleteGlobalMcp,
  getGlobalMcp as adminGetGlobalMcp,
  listGlobalMcps as adminListGlobalMcps,
  updateGlobalMcp as adminUpdateGlobalMcp,
} from "../packages/admin-server/src/routes/mcps.ts";
import { createClient, DEFAULT_MAX_OAUTH_CLIENTS_PER_USER } from "../packages/admin-server/src/routes/oauth-clients.ts";
import { API_KEY_SENTINEL, readSettings, replaceSettings, testAiReview } from "../packages/admin-server/src/routes/settings.ts";
import {
  addGlobalSkill,
  listGlobalSkills,
  migrateLegacyGlobalSkills,
  purgeUserGlobalSkills,
  readGlobalSkill,
  removeGlobalSkill,
  SkillStoreError,
  updateGlobalSkill,
} from "../packages/mcp-relay/src/skills/store.ts";
import {
  addGlobalMcp,
  listGlobalMcps,
  loadGlobalMcpBundle,
  McpStoreError,
  purgeUserGlobalMcps,
  readGlobalMcp,
  removeGlobalMcp,
  updateGlobalMcp,
} from "../packages/mcp-relay/src/mcps/store.ts";
import {
  defaultSettings,
  getEffectiveSettingsForUser,
  invalidateSettings,
  invalidateUserSettingsCache,
  mergeEffectiveUserSettings,
} from "../packages/mcp-relay/src/db/settings.repo.ts";
import type { TokenRow } from "../packages/mcp-relay/src/db/oauth.repo.ts";
import { authenticateBearer } from "../packages/mcp-relay/src/oauth/middleware.ts";
import { executeCode, tokenRevocationProblem } from "../packages/mcp-relay/src/pipeline/execute.ts";
import { gateSkillMutation } from "../packages/mcp-relay/src/pipeline/skills-gate.ts";
import { gateMcpOperation } from "../packages/mcp-relay/src/pipeline/mcp-gate.ts";
import { decideApproval } from "../packages/mcp-relay/src/pipeline/approvals.ts";

const USER_A = "11111111-1111-4111-8111-111111111111";
const USER_B = "22222222-2222-4222-8222-222222222222";
const USER_C = "33333333-3333-4333-8333-333333333333";

/* ------------------------------------------------------------------------------------------------
 * Guarded module mocks (chained onto prior module bindings; always inactive outside tests here).
 * ---------------------------------------------------------------------------------------------- */

const prevShared = await import("@ai-chat-workstation/shared");
const prevQuery = prevShared.query;
const prevQueryOne = prevShared.queryOne;
const prevExecute = prevShared.execute;
const prevWithTransaction = prevShared.withTransaction;

const prevRelayClient = await import("../packages/admin-server/src/relay-client.ts");
const prevRelayCall = prevRelayClient.relayCall;

interface MockUserRow {
  id: string;
  username: string;
  email: string | null;
  password_hash: string;
  is_active: number;
  created_at: string;
  updated_at: string;
}

interface MockApprovalDbRow {
  id: string;
  execution_id: string;
  workstation_id: string;
  owner_user_id: string;
  oauth_client_id: string | null;
  tool_name: string;
  code_snippet: string;
  description: string | null;
  active_folder: string;
  status: "pending" | "approved" | "rejected" | "expired";
  decided_by: string | null;
  decided_via: "admin_web" | "local_pc" | null;
  decision_reason: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

const mockDb = {
  active: false,
  systemSettings: new Map<string, unknown>(),
  userSettings: new Map<string, Record<string, unknown>>(),
  users: [] as MockUserRow[],
  oauthClientCount: 0,
  approvals: new Map<string, MockApprovalDbRow>(),
  writes: [] as Array<{ sql: string; params: unknown[] }>,
  duplicateUserInsertError: null as (Error & { code?: string; errno?: number }) | null,
};

const mockRelay = {
  active: false,
  calls: [] as Array<{ method: string; path: string; body: unknown; timeoutMs?: number }>,
  answer: ((_method: string, pathStr: string) => {
    if (pathStr.includes("/revoke")) {
      return { closedSessions: 1, disconnectedWorkstations: 0, purgedStorage: true };
    }
    return { ok: true, status: 200, latencyMs: 12 };
  }) as (method: string, pathStr: string, body: unknown) => unknown,
};

function handleSelect(sql: string, params: unknown[]): unknown[] {
  if (/FROM system_settings/i.test(sql)) {
    return [...mockDb.systemSettings.entries()].map(([key, value_json]) => ({ key, value_json }));
  }
  if (/FROM user_settings/i.test(sql)) {
    const userId = String(params[0] ?? "");
    const row = mockDb.userSettings.get(userId);
    return row ? [row] : [];
  }
  if (/FROM oauth_clients/i.test(sql) && /COUNT\(\*\)/i.test(sql)) {
    return [{ total: mockDb.oauthClientCount, count: mockDb.oauthClientCount }];
  }
  if (/FROM admin_users/i.test(sql)) {
    if (/COUNT\(\*\)/i.test(sql)) {
      return [{ total: mockDb.users.length }];
    }
    if (/WHERE is_active = 1 ORDER BY created_at ASC LIMIT 1/i.test(sql)) {
      const firstActive = mockDb.users.find((u) => u.is_active === 1);
      return firstActive ? [{ id: firstActive.id }] : [];
    }
    if (/WHERE u\.id = \?/i.test(sql) || /WHERE id = \?/i.test(sql)) {
      const id = String(params[0] ?? "").toLowerCase();
      return mockDb.users.filter((u) => u.id.toLowerCase() === id);
    }
    if (/WHERE email = \?/i.test(sql)) {
      const email = String(params[0] ?? "").toLowerCase();
      return mockDb.users.filter((u) => u.email !== null && u.email.toLowerCase() === email);
    }
    if (/WHERE username = \?/i.test(sql)) {
      const username = String(params[0] ?? "").toLowerCase();
      // Emulate MySQL utf8mb4_unicode_ci (case- and accent-insensitive) so app-level guards are exercised!
      const fold = (s: string) => s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
      return mockDb.users.filter((u) => fold(u.username) === fold(username));
    }
    return [...mockDb.users];
  }
  if (/FROM approval_requests/i.test(sql)) {
    if (/WHERE a\.owner_user_id = \?/i.test(sql)) {
      const ownerId = String(params[0] ?? "");
      return [...mockDb.approvals.values()].filter((r) => r.owner_user_id === ownerId && r.status === "pending");
    }
    if (/WHERE id = \? AND owner_user_id = \?/i.test(sql)) {
      const id = String(params[0] ?? "");
      const ownerId = String(params[1] ?? "");
      const row = mockDb.approvals.get(id);
      return row && row.owner_user_id === ownerId ? [row] : [];
    }
    const id = String(params[0] ?? "");
    const row = mockDb.approvals.get(id);
    return row ? [row] : [];
  }
  return [];
}

function handleWrite(sql: string, params: unknown[]): { affectedRows: number } {
  mockDb.writes.push({ sql, params });
  if (/INSERT INTO system_settings/i.test(sql)) {
    mockDb.systemSettings.set(String(params[0]), params[1]);
    return { affectedRows: 1 };
  }
  if (/INSERT INTO user_settings/i.test(sql)) {
    const userId = String(params[0]);
    mockDb.userSettings.set(userId, {
      user_id: userId,
      ai_review_json: params[1],
      ai_review_policy_json: params[2],
      approval_timeout_ms: params[3],
      max_output_bytes: params[4],
      updated_at: params[5],
      storage_limits_json: params[6] ?? null,
    });
    return { affectedRows: 1 };
  }
  if (/INSERT INTO admin_users/i.test(sql)) {
    if (mockDb.duplicateUserInsertError) {
      const err = mockDb.duplicateUserInsertError;
      mockDb.duplicateUserInsertError = null;
      throw err;
    }
    mockDb.users.push({
      id: String(params[0]),
      username: String(params[1]),
      email: params[2] === null || params[2] === undefined ? null : String(params[2]),
      password_hash: String(params[3]),
      is_active: 1,
      created_at: String(params[4]),
      updated_at: String(params[5]),
    });
    return { affectedRows: 1 };
  }
  if (/UPDATE approval_requests/i.test(sql) && /SET status = \?/i.test(sql)) {
    const status = params[0] as "approved" | "rejected";
    const id = String(params[5]);
    const ownerFilter = sql.includes("owner_user_id = ?") ? String(params[7]) : undefined;
    const row = mockDb.approvals.get(id);
    if (!row || row.status !== "pending") return { affectedRows: 0 };
    if (ownerFilter !== undefined && row.owner_user_id !== ownerFilter) return { affectedRows: 0 };
    row.status = status;
    row.decided_by = String(params[1]);
    row.decided_via = params[2] as "admin_web" | "local_pc";
    row.decision_reason = params[3] === null ? null : String(params[3]);
    return { affectedRows: 1 };
  }
  return { affectedRows: 1 };
}

const mockTxConn = {
  execute: async (sql: string, params: unknown[] = []) => {
    if (/^\s*SELECT\b/i.test(sql)) {
      return [handleSelect(sql, params), []] as const;
    }
    return [handleWrite(sql, params), []] as const;
  },
};

mock.module("@ai-chat-workstation/shared", () => ({
  ...prevShared,
  query: async (sql: string, params: unknown[] = []): Promise<unknown[]> =>
    mockDb.active ? handleSelect(sql, params) : prevQuery(sql, params),
  queryOne: async (sql: string, params: unknown[] = []): Promise<unknown> =>
    mockDb.active ? (handleSelect(sql, params)[0] ?? null) : prevQueryOne(sql, params),
  execute: async (sql: string, params: unknown[] = []): Promise<unknown> =>
    mockDb.active ? handleWrite(sql, params) : prevExecute(sql, params),
  withTransaction: async (work: (conn: unknown) => Promise<unknown>): Promise<unknown> =>
    mockDb.active ? work(mockTxConn) : prevWithTransaction(work as never),
}));

mock.module("../packages/admin-server/src/relay-client.ts", () => ({
  ...prevRelayClient,
  relayCall: async (method: string, pathStr: string, body?: unknown, timeoutMs?: number): Promise<unknown> => {
    if (!mockRelay.active) return prevRelayCall(method, pathStr, body, timeoutMs);
    mockRelay.calls.push({ method, path: pathStr, body, timeoutMs });
    return mockRelay.answer(method, pathStr, body);
  },
}));

/* ------------------------------------------------------------------------------------------------
 * Helpers
 * ---------------------------------------------------------------------------------------------- */

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createDirLink(target: string, linkPath: string): void {
  try {
    symlinkSync(target, linkPath, process.platform === "win32" ? "junction" : "dir");
  } catch {
    symlinkSync(target, linkPath, "dir");
  }
}

function makeCtx(
  routePath: string,
  session: Ctx["session"],
  opts: {
    method?: string;
    params?: Record<string, string>;
    body?: unknown;
    headers?: Record<string, string>;
    ip?: string;
  } = {},
): Ctx {
  const url = new URL(`http://admin.local${routePath}`);
  const headers: Record<string, string> = {};
  const init: RequestInit = { method: opts.method ?? "GET" };
  if (opts.body !== undefined) {
    headers["content-type"] = "application/json";
    init.body = typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
  }
  if (opts.headers) Object.assign(headers, opts.headers);
  if (Object.keys(headers).length > 0) init.headers = headers;
  return {
    req: new Request(url, init),
    url,
    params: opts.params ?? {},
    session,
    ip: opts.ip ?? "127.0.0.1",
  };
}

function makeSession(
  userId: string,
  username = "user",
  email: string | null = `${username}@example.com`,
): NonNullable<Ctx["session"]> {
  return {
    sessionId: `sess-${userId}`,
    userId,
    username,
    email,
    isActive: true,
    csrfToken: `csrf-${userId}`,
    expiresAt: "2099-01-01T00:00:00.000Z",
  };
}

async function expectApiError(promise: Promise<Response>): Promise<ApiError> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(ApiError);
    return err as ApiError;
  }
  throw new Error("expected ApiError to be thrown");
}

function makeWorkstation(overrides: Partial<Workstation> = {}): Workstation {
  return {
    id: "ws-1",
    ownerUserId: USER_A,
    name: "workstation-1",
    hostname: "host-1",
    osPlatform: "linux",
    arch: "x64",
    agentVersion: "2.0.0",
    status: "online",
    lastSeenAt: "2026-01-01T00:00:00.000Z",
    activeFolder: "/workspace/app",
    allowedDirectories: ["/workspace"],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "bash" },
    permissionMode: "full_access",
    fullAccessAcknowledgedAt: "2026-01-01T00:00:00.000Z",
    isDefault: true,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function makeEffectiveSettings(ownerUserId: string): EffectiveUserSettings {
  const sys = defaultSettings();
  return {
    userId: ownerUserId,
    aiReview: { ...sys.aiReview },
    approvalTimeoutMs: sys.approvalTimeoutMs,
    maxOutputBytes: sys.maxOutputBytes,
  };
}

afterEach(() => {
  mockDb.active = false;
  mockDb.systemSettings.clear();
  mockDb.userSettings.clear();
  mockDb.users = [];
  mockDb.approvals.clear();
  mockDb.writes = [];
  mockDb.duplicateUserInsertError = null;
  mockRelay.active = false;
  mockRelay.calls = [];
  invalidateSettings();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------------------------------
 * 1. Per-user Global Skills Store Isolation
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: relay global skills store", () => {
  test("User A skills are completely invisible and inaccessible to User B", async () => {
    const root = makeTempDir("acw-iso-skills-");

    await addGlobalSkill(USER_A, { name: "deploy-helper", content: "# User A Skill", files: { "notes.txt": "secret-a" } }, root);
    await addGlobalSkill(USER_B, { name: "b-only", content: "# User B Skill" }, root);

    const listA = await listGlobalSkills(USER_A, root);
    const listB = await listGlobalSkills(USER_B, root);
    expect(listA.map((s) => s.name)).toEqual(["deploy-helper"]);
    expect(listB.map((s) => s.name)).toEqual(["b-only"]);

    // Same slug across tenants stays completely isolated.
    await addGlobalSkill(USER_B, { name: "deploy-helper", content: "# User B Copy" }, root);
    expect((await readGlobalSkill(USER_A, "deploy-helper", undefined, root)).content).toBe("# User A Skill");
    expect((await readGlobalSkill(USER_B, "deploy-helper", undefined, root)).content).toBe("# User B Copy");

    // User B cannot read, update, or remove a skill that only User A owns.
    await addGlobalSkill(USER_A, { name: "private-a", content: "# Private A" }, root);
    for (const op of [
      () => readGlobalSkill(USER_B, "private-a", undefined, root),
      () => updateGlobalSkill(USER_B, { name: "private-a", content: "# Hijacked" }, root),
      () => removeGlobalSkill(USER_B, "private-a", root),
    ]) {
      try {
        await op();
        throw new Error("expected SkillStoreError");
      } catch (err) {
        expect(err).toBeInstanceOf(SkillStoreError);
        expect((err as SkillStoreError).code).toBe("not_found");
      }
    }
    expect((await readGlobalSkill(USER_A, "private-a", undefined, root)).content).toBe("# Private A");
  });

  test("invalid non-UUID ownerUserId is rejected fail-closed", async () => {
    const root = makeTempDir("acw-iso-skills-badid-");
    for (const badId of ["", "admin", "../escape", "11111111-1111-4111-8111-11111111111g", `${USER_A}/..`]) {
      for (const action of [
        () => listGlobalSkills(badId, root),
        () => addGlobalSkill(badId, { name: "ok-slug", content: "# Hi" }, root),
        () => purgeUserGlobalSkills(badId, root),
        () => migrateLegacyGlobalSkills(badId, root),
      ]) {
        try {
          await action();
          throw new Error(`expected invalid_request for ${JSON.stringify(badId)}`);
        } catch (err) {
          expect(err).toBeInstanceOf(SkillStoreError);
          expect((err as SkillStoreError).code).toBe("invalid_request");
        }
      }
    }
  });

  test("migrateLegacyGlobalSkills moves root skills idempotently and skips symlinks & existing folders", async () => {
    const root = makeTempDir("acw-iso-skills-mig-");
    const outside = makeTempDir("acw-iso-skills-outside-");

    // 1. Two valid legacy root skills
    mkdirSync(path.join(root, "legacy-one"), { recursive: true });
    writeFileSync(path.join(root, "legacy-one", "SKILL.md"), "# Legacy One", "utf8");
    mkdirSync(path.join(root, "legacy-two"), { recursive: true });
    writeFileSync(path.join(root, "legacy-two", "SKILL.md"), "# Legacy Two", "utf8");

    // 2. An already-migrated skill that exists in both root and primary admin namespace
    mkdirSync(path.join(root, "already-there"), { recursive: true });
    writeFileSync(path.join(root, "already-there", "SKILL.md"), "# Root Stale Copy", "utf8");
    await addGlobalSkill(USER_A, { name: "already-there", content: "# Admin Canonical Copy" }, root);

    // 3. A symlink/junction at the root pointing outside
    writeFileSync(path.join(outside, "SKILL.md"), "# Outside Target", "utf8");
    createDirLink(outside, path.join(root, "linked-skill"));

    // 4. Another user's existing UUID namespace must not be touched
    await addGlobalSkill(USER_B, { name: "user-b-skill", content: "# User B Skill" }, root);

    const first = await migrateLegacyGlobalSkills(USER_A, root);
    expect(first.migrated).toEqual(["legacy-one", "legacy-two"]);
    expect(first.skipped).toEqual(["already-there"]);

    // Migrated folders live inside USER_A and are gone from root.
    expect(existsSync(path.join(root, "legacy-one"))).toBe(false);
    expect(existsSync(path.join(root, "legacy-two"))).toBe(false);
    expect((await readGlobalSkill(USER_A, "legacy-one", undefined, root)).content).toBe("# Legacy One");
    expect((await readGlobalSkill(USER_A, "legacy-two", undefined, root)).content).toBe("# Legacy Two");
    // Already-present skill in USER_A kept its canonical content.
    expect((await readGlobalSkill(USER_A, "already-there", undefined, root)).content).toBe("# Admin Canonical Copy");
    // Symlink was skipped and outside dir is untouched.
    expect(existsSync(path.join(root, USER_A, "linked-skill"))).toBe(false);
    expect(readFileSync(path.join(outside, "SKILL.md"), "utf8")).toBe("# Outside Target");
    // User B namespace untouched.
    expect((await listGlobalSkills(USER_B, root)).map((s) => s.name)).toEqual(["user-b-skill"]);

    // Second run is idempotent: nothing newly migrated.
    const second = await migrateLegacyGlobalSkills(USER_A, root);
    expect(second.migrated).toEqual([]);
    expect(second.skipped).toEqual(["already-there"]);
  });

  test("purgeUserGlobalSkills wipes only the target user's namespace", async () => {
    const root = makeTempDir("acw-iso-skills-purge-");
    await addGlobalSkill(USER_A, { name: "a-skill", content: "# A" }, root);
    await addGlobalSkill(USER_B, { name: "b-skill", content: "# B" }, root);

    expect(await purgeUserGlobalSkills(USER_A, root)).toBe(true);
    expect(await purgeUserGlobalSkills(USER_A, root)).toBe(false);
    expect(await listGlobalSkills(USER_A, root)).toEqual([]);
    expect((await listGlobalSkills(USER_B, root)).map((s) => s.name)).toEqual(["b-skill"]);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 2. Per-user Global MCP Store Isolation
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: relay global MCP store", () => {
  const stdioManifest = (desc: string) =>
    JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"], description: desc });

  test("User A MCPs are invisible and inaccessible to User B; purge wipes only target user", async () => {
    const root = makeTempDir("acw-iso-mcps-");

    await addGlobalMcp(USER_A, { name: "git-mcp", manifest: stdioManifest("A git MCP"), files: { "server.ts": "// a" } }, root);
    await addGlobalMcp(USER_B, { name: "db-mcp", manifest: stdioManifest("B db MCP") }, root);

    expect((await listGlobalMcps(USER_A, root)).map((m) => m.name)).toEqual(["git-mcp"]);
    expect((await listGlobalMcps(USER_B, root)).map((m) => m.name)).toEqual(["db-mcp"]);

    for (const op of [
      () => readGlobalMcp(USER_B, "git-mcp", undefined, root),
      () => updateGlobalMcp(USER_B, "git-mcp", { manifest: stdioManifest("hijack") }, root),
      () => removeGlobalMcp(USER_B, "git-mcp", root),
      () => loadGlobalMcpBundle(USER_B, "git-mcp", root),
    ]) {
      try {
        await op();
        throw new Error("expected McpStoreError");
      } catch (err) {
        expect(err).toBeInstanceOf(McpStoreError);
        expect((err as McpStoreError).code).toBe("not_found");
      }
    }

    // Invalid UUID rejected
    try {
      await listGlobalMcps("not-a-uuid", root);
      throw new Error("expected McpStoreError");
    } catch (err) {
      expect(err).toBeInstanceOf(McpStoreError);
      expect((err as McpStoreError).code).toBe("invalid_request");
    }

    // Purge wipes only User A
    expect(await purgeUserGlobalMcps(USER_A, root)).toBe(true);
    expect(await purgeUserGlobalMcps(USER_A, root)).toBe(false);
    expect(await listGlobalMcps(USER_A, root)).toEqual([]);
    expect((await listGlobalMcps(USER_B, root)).map((m) => m.name)).toEqual(["db-mcp"]);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 3. Admin-server SSE Hub & parseInternalEvent Isolation
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: admin SSE hub and internal event parser", () => {
  test("parseInternalEvent requires a valid UUID ownerUserId and normalizes casing", () => {
    const ok = parseInternalEvent(
      JSON.stringify({
        type: "approval.request",
        ownerUserId: USER_A.toUpperCase(),
        payload: { id: "apr-1" },
      }),
    );
    expect(ok).toEqual({
      type: "approval.request",
      ownerUserId: USER_A,
      payload: { id: "apr-1" },
    });

    // Missing or malformed ownerUserId, bad event type, bad payload -> all rejected
    for (const bad of [
      "{not json",
      JSON.stringify({ type: "approval.request", payload: {} }),
      JSON.stringify({ type: "approval.request", ownerUserId: "", payload: {} }),
      JSON.stringify({ type: "approval.request", ownerUserId: "user-1", payload: {} }),
      JSON.stringify({ type: "unknown.event", ownerUserId: USER_A, payload: {} }),
      JSON.stringify({ type: "approval.request", ownerUserId: USER_A, payload: ["array"] }),
    ]) {
      expect(parseInternalEvent(bad)).toBeNull();
    }
  });

  test("hub delivers events strictly to matching ownerUserId and closeSubscribersForUser isolates teardown", async () => {
    const hub = createHub(16, async () => true);
    const acA1 = new AbortController();
    const acA2 = new AbortController();
    const acB = new AbortController();
    const decoder = new TextDecoder();

    const resA1 = hub.stream(new Request("http://admin.local/api/events", { signal: acA1.signal }), {
      sessionId: "sess-a1",
      userId: USER_A,
    });
    const resA2 = hub.stream(new Request("http://admin.local/api/events", { signal: acA2.signal }), {
      sessionId: "sess-a2",
      userId: USER_A,
    });
    const resB = hub.stream(new Request("http://admin.local/api/events", { signal: acB.signal }), {
      sessionId: "sess-b1",
      userId: USER_B,
    });

    const readerA1 = resA1.body!.getReader();
    const readerA2 = resA2.body!.getReader();
    const readerB = resB.body!.getReader();

    try {
      // Drain initial ": connected\n\n" comment on all three streams.
      expect(decoder.decode((await readerA1.read()).value)).toContain(": connected");
      expect(decoder.decode((await readerA2.read()).value)).toContain(": connected");
      expect(decoder.decode((await readerB.read()).value)).toContain(": connected");

      // Publish an event belonging to User A.
      await hub.publish({
        type: "approval.request",
        ownerUserId: USER_A,
        payload: { id: "apr-a-only", codeSnippet: "secretForA()" },
      });

      const chunkA1 = decoder.decode((await readerA1.read()).value);
      const chunkA2 = decoder.decode((await readerA2.read()).value);
      expect(chunkA1).toContain("apr-a-only");
      expect(chunkA1).toContain("secretForA()");
      expect(chunkA2).toContain("apr-a-only");

      // User B MUST NOT receive User A's event. Keep the pending read handle so we reuse it below.
      const pendingReadB = readerB.read();
      const readBResult = await Promise.race([
        pendingReadB.then((r) => ({ kind: "chunk" as const, text: r.value ? decoder.decode(r.value) : "" })),
        Bun.sleep(60).then(() => ({ kind: "timeout" as const })),
      ]);
      expect(readBResult.kind).toBe("timeout");

      // Empty ownerUserId fails closed and delivers to nobody.
      await hub.publish({ type: "workstation.status", ownerUserId: "", payload: { status: "online" } });
      expect(hub.clientCount()).toBe(3);

      // Closing User A's streams closes ONLY User A's 2 streams; User B stays connected and receives User B events.
      const closedCount = hub.closeSubscribersForUser(USER_A);
      expect(closedCount).toBe(2);
      expect(hub.clientCount()).toBe(1);
      expect((await readerA1.read()).done).toBe(true);
      expect((await readerA2.read()).done).toBe(true);

      await hub.publish({
        type: "workstation.status",
        ownerUserId: USER_B,
        payload: { workstationId: "ws-b", status: "online" },
      });
      const chunkB = decoder.decode((await pendingReadB).value);
      expect(chunkB).toContain("ws-b");
    } finally {
      acA1.abort();
      acA2.abort();
      acB.abort();
      await readerA1.cancel().catch(() => {});
      await readerA2.cancel().catch(() => {});
      await readerB.cancel().catch(() => {});
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * 4. Relay Settings Merge, Per-User Cache Isolation & Fail-Closed Error Handling
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: relay settings merge and cache", () => {
  const system: SystemSettings = {
    aiReview: {
      baseUrl: "https://reviewer.example.com",
      apiKey: "sk-system-secret",
      model: "systemone",
      timeoutMs: 30_000,
      policy: { ...DEFAULT_AI_REVIEW_POLICY, maxAutoApproveRisk: "medium", minApproveProbability: 0.7 },
    },
    approvalTimeoutMs: 120_000,
    maxOutputBytes: 65_536,
  };

  test("mergeEffectiveUserSettings merges per-user aiReview overrides and enforces AUD-V15-H02 sameOrigin env-key isolation", () => {
    // 1. No user_settings row -> inherits system/server defaults (including same-origin server API key).
    const mergedNull = mergeEffectiveUserSettings(USER_A, system, null);
    expect(mergedNull.userId).toBe(USER_A);
    expect(mergedNull.aiReview.baseUrl).toBe("https://reviewer.example.com");
    expect(mergedNull.aiReview.apiKey).toBe("sk-system-secret");
    expect(mergedNull.aiReview.model).toBe("systemone");
    expect(mergedNull.aiReview.timeoutMs).toBe(30_000);
    expect(mergedNull.aiReview.policy.minApproveProbability).toBe(0.7);
    expect(mergedNull.approvalTimeoutMs).toBe(120_000);
    expect(mergedNull.maxOutputBytes).toBe(65_536);

    // 2. User sets policy/limits + same-origin path override (no personal key) -> still inherits server API key.
    const mergedSameOrigin = mergeEffectiveUserSettings(USER_A, system, {
      user_id: USER_A,
      ai_review_json: JSON.stringify({
        baseUrl: "https://reviewer.example.com/v2///",
        model: "jev-custom-a",
        timeoutMs: 45_000,
      }),
      ai_review_policy_json: JSON.stringify({
        ...DEFAULT_AI_REVIEW_POLICY,
        maxAutoApproveRisk: "low",
        minApproveProbability: 0.92,
      }),
      approval_timeout_ms: 45_000,
      max_output_bytes: 32_768,
    });
    expect(mergedSameOrigin.aiReview.baseUrl).toBe("https://reviewer.example.com/v2");
    expect(mergedSameOrigin.aiReview.apiKey).toBe("sk-system-secret");
    expect(mergedSameOrigin.aiReview.model).toBe("jev-custom-a");
    expect(mergedSameOrigin.aiReview.timeoutMs).toBe(45_000);
    expect(mergedSameOrigin.aiReview.policy.maxAutoApproveRisk).toBe("low");
    expect(mergedSameOrigin.aiReview.policy.minApproveProbability).toBe(0.92);
    expect(mergedSameOrigin.approvalTimeoutMs).toBe(45_000);
    expect(mergedSameOrigin.maxOutputBytes).toBe(32_768);

    // 3. AUD-V15-H02 CRITICAL: User B configures custom baseUrl on ANOTHER origin without a personal key
    //    -> MUST NEVER inherit system/env AI_REVIEW_API_KEY!
    const mergedCrossOriginNoKey = mergeEffectiveUserSettings(USER_B, system, {
      user_id: USER_B,
      ai_review_json: JSON.stringify({
        baseUrl: "https://other-reviewer.example.org/v1/",
        model: "custom-model-b",
        timeoutMs: 20_000,
      }),
      ai_review_policy_json: null,
      approval_timeout_ms: null,
      max_output_bytes: null,
    });
    expect(mergedCrossOriginNoKey.aiReview.baseUrl).toBe("https://other-reviewer.example.org/v1");
    expect(mergedCrossOriginNoKey.aiReview.apiKey).toBe("");
    expect(mergedCrossOriginNoKey.aiReview.model).toBe("custom-model-b");
    expect(mergedCrossOriginNoKey.aiReview.timeoutMs).toBe(20_000);

    // 4. User B configures custom baseUrl on another origin WITH their own personal key -> uses personal key only.
    const mergedCrossOriginOwnKey = mergeEffectiveUserSettings(USER_B, system, {
      user_id: USER_B,
      ai_review_json: JSON.stringify({
        baseUrl: "https://other-reviewer.example.org/v1",
        apiKey: "sk-user-b-private-key",
        model: "custom-model-b",
        timeoutMs: 15_000,
      }),
      ai_review_policy_json: null,
      approval_timeout_ms: null,
      max_output_bytes: null,
    });
    expect(mergedCrossOriginOwnKey.aiReview.baseUrl).toBe("https://other-reviewer.example.org/v1");
    expect(mergedCrossOriginOwnKey.aiReview.apiKey).toBe("sk-user-b-private-key");
  });

  test("getEffectiveSettingsForUser isolates cache per user (incl. personal aiReview), invalidates selectively, and fails closed on DB error", async () => {
    invalidateSettings();
    let userReadsA = 0;
    let userReadsB = 0;

    const readSystemRows = async () => [
      { key: "ai_review", value_json: JSON.stringify({ baseUrl: "https://reviewer.example.com", apiKey: "sk-sys", model: "m1" }) },
      { key: "approval_timeout_ms", value_json: 120_000 },
      { key: "max_output_bytes", value_json: 65_536 },
    ];
    const readUserRow = async (uid: string) => {
      if (uid === USER_A) {
        userReadsA += 1;
        return {
          user_id: USER_A,
          ai_review_json: JSON.stringify({ baseUrl: "https://a.example.com", apiKey: "sk-a-only", model: "model-a" }),
          ai_review_policy_json: null,
          approval_timeout_ms: 30_000,
          max_output_bytes: 16_384,
        };
      }
      userReadsB += 1;
      return {
        user_id: USER_B,
        ai_review_json: JSON.stringify({ baseUrl: "https://b.example.com", model: "model-b" }),
        ai_review_policy_json: null,
        approval_timeout_ms: 90_000,
        max_output_bytes: 131_072,
      };
    };

    const a1 = await getEffectiveSettingsForUser(USER_A, false, { readSystemRows, readUserRow });
    const b1 = await getEffectiveSettingsForUser(USER_B, false, { readSystemRows, readUserRow });
    expect(a1.approvalTimeoutMs).toBe(30_000);
    expect(a1.aiReview.apiKey).toBe("sk-a-only");
    expect(b1.approvalTimeoutMs).toBe(90_000);
    // User B pointed at another origin without a key -> neither User A's key nor server key leaks!
    expect(b1.aiReview.apiKey).toBe("");

    // Cached repeat reads do not hit DB again.
    await getEffectiveSettingsForUser(USER_A, false, { readSystemRows, readUserRow });
    await getEffectiveSettingsForUser(USER_B, false, { readSystemRows, readUserRow });
    expect(userReadsA).toBe(1);
    expect(userReadsB).toBe(1);

    // Invalidating User A leaves User B cached.
    invalidateUserSettingsCache(USER_A);
    await getEffectiveSettingsForUser(USER_A, false, { readSystemRows, readUserRow });
    await getEffectiveSettingsForUser(USER_B, false, { readSystemRows, readUserRow });
    expect(userReadsA).toBe(2);
    expect(userReadsB).toBe(1);

    // Fail-closed on DB error: cold read throws and never poisons cache with defaults.
    invalidateSettings();
    let failCount = 0;
    const failingUserRead = async () => {
      failCount += 1;
      throw new Error("mysql connection lost");
    };
    await expect(
      getEffectiveSettingsForUser(USER_A, false, { readSystemRows, readUserRow: failingUserRead }),
    ).rejects.toThrow("mysql connection lost");
    // Second call still queries (was not cached as defaults).
    await expect(
      getEffectiveSettingsForUser(USER_A, false, { readSystemRows, readUserRow: failingUserRead }),
    ).rejects.toThrow("mysql connection lost");
    expect(failCount).toBe(2);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 5. Admin-server Flat Per-User Settings Isolation & Live Probe (v2.2.0)
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: admin-server flat per-user settings", () => {
  beforeEach(() => {
    mockDb.active = true;
    mockRelay.active = true;
    mockDb.systemSettings.set(
      "ai_review",
      JSON.stringify({
        baseUrl: "https://jev.example.com",
        endpointPath: "/v1/systemone",
        apiKey: "sk-server-fallback-plaintext",
        model: "jev-systemone",
        timeoutMs: 30_000,
        policy: DEFAULT_AI_REVIEW_POLICY,
      }),
    );
    mockDb.systemSettings.set("approval_timeout_ms", "120000");
    mockDb.systemSettings.set("max_output_bytes", "65536");
  });

  test("two equal users have fully isolated personal AI reviewer settings and neither sees systemSettings or plaintext server keys", async () => {
    const sessionA = makeSession(USER_A, "alice", "alice@example.com");
    const sessionB = makeSession(USER_B, "bob", "bob@example.com");

    mockRelay.answer = (_method, reqPath) => {
      if (reqPath === RELAY_INTERNAL_PATHS.aiReviewStatus) {
        return {
          envKeyConfigured: false,
          envBaseUrlConfigured: false,
          serverKeyConfigured: true,
          serverDefaultBaseUrl: "https://jev.example.com",
          serverDefaultEndpointPath: "/v1/systemone",
          serverDefaultModel: "jev-systemone",
          serverDefaultTimeoutMs: 30_000,
        };
      }
      if (reqPath === RELAY_INTERNAL_PATHS.storageLimits) {
        return {
          globalSkills: { maxFolders: 200, maxBytes: 64 * 1024 * 1024 },
          globalMcps: { maxFolders: 100, maxBytes: 64 * 1024 * 1024 },
        };
      }
      return { ok: true, status: 200, latencyMs: 14 };
    };

    // 1. Fresh user B reads GET /api/settings -> flat SettingsView (no role, no systemSettings), server default fallback.
    const getB = await readSettings(makeCtx("/api/settings", sessionB));
    expect(getB.status).toBe(200);
    const viewB = (await getB.json()) as SettingsView;
    expect("role" in viewB).toBe(false);
    expect("systemSettings" in viewB).toBe(false);
    expect(viewB.userSettings.aiReview).toEqual({
      baseUrl: "https://jev.example.com",
      endpointPath: "/v1/systemone",
      apiKey: "",
      model: "jev-systemone",
      timeoutMs: 30_000,
    });
    expect(viewB.aiReviewerStatus).toMatchObject({
      configured: true,
      model: "jev-systemone",
      envKeyConfigured: false,
      source: "server",
      serverDefaultBaseUrl: "https://jev.example.com",
      serverDefaultEndpointPath: "/v1/systemone",
      serverDefaultModel: "jev-systemone",
      serverDefaultTimeoutMs: 30_000,
    });
    expect(JSON.stringify(viewB)).not.toContain("sk-server-fallback-plaintext");

    // 2. PUT /api/settings with systemSettings is strictly rejected (422) with zero DB writes.
    const errSystem = await expectApiError(
      replaceSettings(
        makeCtx("/api/settings", sessionA, {
          method: "PUT",
          body: { systemSettings: { approvalTimeoutMs: 60_000 } },
        }),
      ),
    );
    expect(errSystem.status).toBe(422);
    expect(errSystem.code).toBe("validation_failed");
    expect(mockDb.writes).toHaveLength(0);

    // 3. User A saves personal AI reviewer settings + key -> masked back as sentinel, source:"user", isolated to USER_A.
    mockRelay.calls = [];
    const putA = await replaceSettings(
      makeCtx("/api/settings", sessionA, {
        method: "PUT",
        body: {
          userSettings: {
            aiReview: {
              baseUrl: "https://alice-reviewer.example.com/",
              apiKey: "sk-alice-private-key",
              model: "alice-model",
              timeoutMs: 20_000,
            },
            approvalTimeoutMs: 45_000,
            maxOutputBytes: 32_768,
          },
        },
      }),
    );
    expect(putA.status).toBe(200);
    const viewA = (await putA.json()) as SettingsView;
    expect(viewA.userSettings.aiReview).toEqual({
      baseUrl: "https://alice-reviewer.example.com",
      endpointPath: "/v1/systemone",
      apiKey: API_KEY_SENTINEL,
      model: "alice-model",
      timeoutMs: 20_000,
    });
    expect(viewA.aiReviewerStatus.configured).toBe(true);
    expect(viewA.aiReviewerStatus.source).toBe("user");
    expect(JSON.stringify(viewA)).not.toContain("sk-alice-private-key");
    expect(JSON.stringify(viewA)).not.toContain("sk-server-fallback-plaintext");
    // Only user_settings written, never system_settings; invalidates USER_A cache only.
    expect(mockDb.writes.every((w) => w.sql.includes("INSERT INTO user_settings"))).toBe(true);
    expect(mockRelay.calls.some((c) => c.path === RELAY_INTERNAL_PATHS.userSettingsInvalidate(USER_A))).toBe(true);
    expect(mockRelay.calls.some((c) => c.path === RELAY_INTERNAL_PATHS.settingsInvalidate)).toBe(false);

    // 4. User B reads settings again -> sees ZERO trace of User A's endpoint, model, key, or limits!
    const getB2 = await readSettings(makeCtx("/api/settings", sessionB));
    const viewB2 = (await getB2.json()) as SettingsView;
    expect(viewB2.userSettings.aiReview.baseUrl).toBe("https://jev.example.com");
    expect(viewB2.userSettings.aiReview.apiKey).toBe("");
    expect(viewB2.userSettings.aiReview.model).toBe("jev-systemone");
    expect(viewB2.userSettings.approvalTimeoutMs).toBe(120_000);
    expect(JSON.stringify(viewB2)).not.toContain("alice-reviewer.example.com");
    expect(JSON.stringify(viewB2)).not.toContain("sk-alice-private-key");

    // 5. User B switches baseUrl to a different origin WITHOUT providing a personal key -> source becomes "none" (AUD-V15-H02).
    const putB = await replaceSettings(
      makeCtx("/api/settings", sessionB, {
        method: "PUT",
        body: {
          userSettings: {
            aiReview: {
              baseUrl: "https://bob-custom.example.org",
              apiKey: "",
              model: "bob-model",
            },
          },
        },
      }),
    );
    expect(putB.status).toBe(200);
    const viewBCustom = (await putB.json()) as SettingsView;
    expect(viewBCustom.userSettings.aiReview.baseUrl).toBe("https://bob-custom.example.org");
    expect(viewBCustom.userSettings.aiReview.apiKey).toBe("");
    expect(viewBCustom.aiReviewerStatus.configured).toBe(false);
    expect(viewBCustom.aiReviewerStatus.source).toBe("none");

    // 6. Both User A and User B can run live AI reviewer probes, each sending THEIR OWN userId to the relay!
    mockRelay.calls = [];
    const probeA = await testAiReview(makeCtx("/api/settings/test-ai-review", sessionA, { method: "POST" }));
    const probeB = await testAiReview(makeCtx("/api/settings/test-ai-review", sessionB, { method: "POST" }));
    expect(probeA.status).toBe(200);
    expect(probeB.status).toBe(200);
    expect(mockRelay.calls).toEqual([
      {
        method: "POST",
        path: RELAY_INTERNAL_PATHS.aiReviewTest,
        body: { userId: USER_A },
        timeoutMs: 35_000,
      },
      {
        method: "POST",
        path: RELAY_INTERNAL_PATHS.aiReviewTest,
        body: { userId: USER_B },
        timeoutMs: 35_000,
      },
    ]);
  });

  test("env-only AI reviewer key on relay reports source:'server' on matching origin and clearApiKey forgets personal key", async () => {
    const sessionA = makeSession(USER_A, "alice", "alice@example.com");
    mockDb.systemSettings.set(
      "ai_review",
      JSON.stringify({
        baseUrl: "https://jev.example.com",
        endpointPath: "/v1/systemone",
        apiKey: "",
        model: "jev-1.14.0",
        timeoutMs: 30_000,
        policy: DEFAULT_AI_REVIEW_POLICY,
      }),
    );
    mockRelay.answer = (_method, reqPath) => {
      if (reqPath === RELAY_INTERNAL_PATHS.aiReviewStatus) {
        return {
          envKeyConfigured: true,
          envBaseUrlConfigured: true,
          envModel: "jev-1.14.0",
          serverKeyConfigured: true,
          serverDefaultBaseUrl: "https://jev.example.com",
          serverDefaultEndpointPath: "/v1/systemone",
          serverDefaultModel: "jev-1.14.0",
          serverDefaultTimeoutMs: 30_000,
        };
      }
      if (reqPath === RELAY_INTERNAL_PATHS.storageLimits) {
        return {
          globalSkills: { maxFolders: 200, maxBytes: 64 * 1024 * 1024 },
          globalMcps: { maxFolders: 100, maxBytes: 64 * 1024 * 1024 },
        };
      }
      return { ok: true };
    };

    const res = await readSettings(makeCtx("/api/settings", sessionA));
    expect(res.status).toBe(200);
    const view = (await res.json()) as SettingsView;
    expect(view.aiReviewerStatus).toMatchObject({
      configured: true,
      model: "jev-1.14.0",
      envKeyConfigured: true,
      source: "server",
    });

    // Save a personal key, then explicitly clear it -> falls back cleanly to "server".
    await replaceSettings(
      makeCtx("/api/settings", sessionA, {
        method: "PUT",
        body: { userSettings: { aiReview: { baseUrl: "https://jev.example.com", apiKey: "sk-personal-a" } } },
      }),
    );
    const clearedRes = await replaceSettings(
      makeCtx("/api/settings", sessionA, {
        method: "PUT",
        body: { userSettings: { aiReview: { clearApiKey: true } } },
      }),
    );
    const cleared = (await clearedRes.json()) as SettingsView;
    expect(cleared.userSettings.aiReview.apiKey).toBe("");
    expect(cleared.aiReviewerStatus.source).toBe("server");

    // AUD-V15-H02 regression (#12): when relay explicitly reports serverKeyConfigured:false alongside
    // envKeyConfigured:true (cross-origin system baseUrl), admin-server MUST trust serverKeyConfigured:false!
    mockRelay.answer = (_method, reqPath) => {
      if (reqPath === RELAY_INTERNAL_PATHS.aiReviewStatus) {
        return {
          envKeyConfigured: true,
          envBaseUrlConfigured: true,
          serverKeyConfigured: false,
          serverDefaultBaseUrl: "https://other-system.example.com",
          serverDefaultModel: "jev-1.14.0",
          serverDefaultTimeoutMs: 30_000,
        };
      }
      return { ok: true };
    };
    const crossOriginFallbackRes = await readSettings(makeCtx("/api/settings", makeSession(USER_B, "bob", "bob@example.com")));
    const crossOriginFallback = (await crossOriginFallbackRes.json()) as SettingsView;
    expect(crossOriginFallback.aiReviewerStatus.configured).toBe(false);
    expect(crossOriginFallback.aiReviewerStatus.source).toBe("none");
  });
});

/* ------------------------------------------------------------------------------------------------
 * 6. Flat Equal User Accounts, Self-Registration & /api/users Removal (v2.2.0)
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: flat equal accounts, self-registration, and /api/users removal", () => {
  beforeEach(() => {
    mockDb.active = true;
    mockRelay.active = true;
    mockDb.users = [];
  });

  test("/api/users is completely removed from admin-server (routes/users.ts deleted and router returns 404)", async () => {
    const repoRoot = path.resolve(import.meta.dir, "..");
    expect(existsSync(path.join(repoRoot, "packages", "admin-server", "src", "routes", "users.ts"))).toBe(false);

    for (const [method, urlPath] of [
      ["GET", "/api/users"],
      ["POST", "/api/users"],
      ["PATCH", `/api/users/${USER_A}`],
      ["DELETE", `/api/users/${USER_A}`],
    ] as const) {
      const url = new URL(`http://admin.local${urlPath}`);
      const res = await handleApi(new Request(url, { method }), url, "127.0.0.1");
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: { code: string; message: string } };
      expect(body.error.code).toBe("not_found");
    }
  });

  test("POST /api/auth/register is CSRF-exempt, refuses Sec-Fetch-Site: cross-site (403) and non-JSON (415)", async () => {
    expect(isPublicApiRoute("POST", "/api/auth/register")).toBe(true);
    expect(requiresCsrf("POST", "/api/auth/register")).toBe(false);

    for (const fetchSite of ["cross-site", "CROSS-SITE", " cross-site "]) {
      const err = await expectApiError(
        register(
          makeCtx("/api/auth/register", null, {
            method: "POST",
            body: { username: "alice", email: "alice@example.com", password: "a-very-strong-password-123" },
            headers: { "sec-fetch-site": fetchSite },
            ip: "198.51.100.201",
          }),
        ),
      );
      expect(err.status).toBe(403);
      expect(err.code).toBe("forbidden");
    }

    const nonJson = await expectApiError(
      register(
        makeCtx("/api/auth/register", null, {
          method: "POST",
          body: JSON.stringify({ username: "alice", email: "alice@example.com", password: "a-very-strong-password-123" }),
          headers: { "content-type": "text/plain" },
          ip: "198.51.100.202",
        }),
      ),
    );
    expect(nonJson.status).toBe(415);
    expect(nonJson.code).toBe("unsupported_media_type");
    expect(mockDb.writes).toHaveLength(0);
  });

  test("registerSchema enforces username, email, and password rules (including UTF-8 byte ceiling)", () => {
    expect(USERNAME_PATTERN.test("alice_01.dev-ok")).toBe(true);
    expect(USERNAME_PATTERN.test("alice@example.com")).toBe(false);

    // Valid
    const ok = registerSchema.safeParse({
      username: "  alice_dev-01  ",
      email: "  Alice@Example.COM  ",
      password: "a-very-strong-password-123",
    });
    expect(ok.success).toBe(true);
    if (ok.success) {
      expect(ok.data.username).toBe("alice_dev-01");
      expect(ok.data.email).toBe("alice@example.com");
    }

    // Invalid username (too short, too long, forbidden chars)
    for (const username of ["ab", "a".repeat(65), "alice smith", "alice@mail", "alice/1"]) {
      expect(
        registerSchema.safeParse({ username, email: "ok@example.com", password: "valid-password-12" }).success,
      ).toBe(false);
    }

    // Invalid email (malformed, whitespace, control char, too long)
    for (const email of ["not-an-email", "a b@example.com", "a\u0000@example.com", "a\n@example.com", `${"a".repeat(250)}@x.com`]) {
      expect(
        registerSchema.safeParse({ username: "validuser", email, password: "valid-password-12" }).success,
      ).toBe(false);
    }

    // Invalid password (<12 chars, >1024 ASCII bytes, >1024 multi-byte UTF-8 bytes)
    expect(
      registerSchema.safeParse({ username: "validuser", email: "ok@example.com", password: "short-11-ch" }).success,
    ).toBe(false);
    expect(
      registerSchema.safeParse({ username: "validuser", email: "ok@example.com", password: "a".repeat(MAX_PASSWORD_BYTES + 1) }).success,
    ).toBe(false);
    expect(
      registerSchema.safeParse({ username: "validuser", email: "ok@example.com", password: "€".repeat(342) }).success,
    ).toBe(false);
  });

  test("two equal users can self-register, sign in via username OR email, and duplicates fail with 409 before Argon2id (plus ER_DUP_ENTRY race)", async () => {
    // 1. Register Alice
    const resA = await register(
      makeCtx("/api/auth/register", null, {
        method: "POST",
        body: {
          username: "alice_equal",
          email: "Alice.Equal@Example.COM",
          password: "alice-super-secret-password",
        },
        ip: "198.51.100.210",
      }),
    );
    expect(resA.status).toBe(201);
    expect(resA.headers.get("set-cookie")).toContain("acw_session=");
    const bodyA = (await resA.json()) as {
      user: { id: string; userId: string; username: string; email: string | null; isActive: boolean; csrfToken: string };
      csrfToken: string;
    };
    expect(bodyA.user.username).toBe("alice_equal");
    expect(bodyA.user.email).toBe("alice.equal@example.com");
    expect(bodyA.user.isActive).toBe(true);
    expect("role" in bodyA.user).toBe(false);
    expect(bodyA.csrfToken).toBe(bodyA.user.csrfToken);

    const insertWrite = mockDb.writes.find((w) => /INSERT INTO admin_users/i.test(w.sql));
    expect(insertWrite?.sql).toContain("'user', 1");

    // 2. Register Bob
    const resB = await register(
      makeCtx("/api/auth/register", null, {
        method: "POST",
        body: {
          username: "bob_equal",
          email: "bob.equal@example.com",
          password: "bob-super-secret-password",
        },
        ip: "198.51.100.211",
      }),
    );
    expect(resB.status).toBe(201);
    const bodyB = (await resB.json()) as { user: { username: string; email: string } };
    expect(bodyB.user.username).toBe("bob_equal");
    expect(bodyB.user.email).toBe("bob.equal@example.com");
    expect("role" in bodyB.user).toBe(false);

    // 3. Duplicate username -> 409 username_exists (no new DB write)
    const writesBeforeDup = mockDb.writes.length;
    const dupUser = await expectApiError(
      register(
        makeCtx("/api/auth/register", null, {
          method: "POST",
          body: { username: "alice_equal", email: "new-email@example.com", password: "another-strong-password-12" },
          ip: "198.51.100.212",
        }),
      ),
    );
    expect(dupUser.status).toBe(409);
    expect(dupUser.code).toBe("username_exists");
    expect(mockDb.writes.length).toBe(writesBeforeDup);

    // 4. Duplicate email (case-insensitive) -> 409 email_exists (no new DB write)
    const dupEmail = await expectApiError(
      register(
        makeCtx("/api/auth/register", null, {
          method: "POST",
          body: { username: "alice_clone", email: "ALICE.EQUAL@EXAMPLE.COM", password: "another-strong-password-12" },
          ip: "198.51.100.213",
        }),
      ),
    );
    expect(dupEmail.status).toBe(409);
    expect(dupEmail.code).toBe("email_exists");
    expect(mockDb.writes.length).toBe(writesBeforeDup);

    // 5. Concurrent ER_DUP_ENTRY race on uq_admin_users_email -> 409 email_exists; on username -> 409 username_exists.
    mockDb.duplicateUserInsertError = Object.assign(
      new Error("Duplicate entry 'race@example.com' for key 'admin_users.uq_admin_users_email'"),
      { code: "ER_DUP_ENTRY", errno: 1062 },
    );
    const raceEmail = await expectApiError(
      register(
        makeCtx("/api/auth/register", null, {
          method: "POST",
          body: { username: "race_u1", email: "race@example.com", password: "another-strong-password-12" },
          ip: "198.51.100.214",
        }),
      ),
    );
    expect(raceEmail.status).toBe(409);
    expect(raceEmail.code).toBe("email_exists");

    mockDb.duplicateUserInsertError = Object.assign(
      new Error("Duplicate entry 'my_email_bot' for key 'admin_users.username'"),
      { code: "ER_DUP_ENTRY", errno: 1062 },
    );
    const raceUser = await expectApiError(
      register(
        makeCtx("/api/auth/register", null, {
          method: "POST",
          body: { username: "my_email_bot", email: "race2@example.com", password: "another-strong-password-12" },
          ip: "198.51.100.215",
        }),
      ),
    );
    expect(raceUser.status).toBe(409);
    expect(raceUser.code).toBe("username_exists");

    // 6. Login works with BOTH username AND case-insensitive email, returns email & no role, and rejects accent variants.
    const loginByUsername = await login(
      makeCtx("/api/auth/login", null, {
        method: "POST",
        body: { username: "alice_equal", password: "alice-super-secret-password" },
        ip: "198.51.100.216",
      }),
    );
    expect(loginByUsername.status).toBe(200);
    const loginBody1 = (await loginByUsername.json()) as { user: { username: string; email: string } };
    expect(loginBody1.user.username).toBe("alice_equal");
    expect(loginBody1.user.email).toBe("alice.equal@example.com");
    expect("role" in loginBody1.user).toBe(false);

    const loginByEmail = await login(
      makeCtx("/api/auth/login", null, {
        method: "POST",
        body: { username: "ALICE.EQUAL@example.com", password: "alice-super-secret-password" },
        ip: "198.51.100.217",
      }),
    );
    expect(loginByEmail.status).toBe(200);
    const loginBody2 = (await loginByEmail.json()) as { user: { username: string; email: string } };
    expect(loginBody2.user.username).toBe("alice_equal");
    expect(loginBody2.user.email).toBe("alice.equal@example.com");

    // Accent-mismatched username fails closed even though MySQL utf8mb4_unicode_ci returns the row.
    const accentErr = await expectApiError(
      login(
        makeCtx("/api/auth/login", null, {
          method: "POST",
          body: { username: "álice_equal", password: "alice-super-secret-password" },
          ip: "198.51.100.218",
        }),
      ),
    );
    expect(accentErr.status).toBe(401);
    expect(accentErr.code).toBe("invalid_credentials");

    // me() returns email and no role.
    const meRes = await me(makeCtx("/api/auth/me", makeSession(USER_A, "alice_equal", "alice.equal@example.com")));
    const meBody = (await meRes.json()) as { user: { username: string; email: string | null } };
    expect(meBody.user.email).toBe("alice.equal@example.com");
    expect("role" in meBody.user).toBe(false);
  });

  test("POST /api/auth/register enforces per-IP rate limit (MAX_REGISTER_IP_ATTEMPTS -> 429)", async () => {
    expect(MAX_REGISTER_IP_ATTEMPTS).toBe(10);
    const rateLimitIp = "198.51.100.250";
    // Pre-seed one user so the first 10 attempts fail quickly with 409 without spending 10 Argon2id hashes,
    // while still consuming the per-IP registration budget!
    mockDb.users = [
      {
        id: USER_A,
        username: "taken_user",
        email: "taken@example.com",
        password_hash: "$argon2id$placeholder",
        is_active: 1,
        created_at: "2026-01-01 00:00:00",
        updated_at: "2026-01-01 00:00:00",
      },
    ];

    for (let i = 0; i < MAX_REGISTER_IP_ATTEMPTS; i += 1) {
      const err = await expectApiError(
        register(
          makeCtx("/api/auth/register", null, {
            method: "POST",
            body: { username: "taken_user", email: `other${i}@example.com`, password: "a-very-strong-password-123" },
            ip: rateLimitIp,
          }),
        ),
      );
      expect(err.status).toBe(409);
    }

    // Attempt #11 from the same IP is immediately refused with 429 rate_limited + Retry-After header.
    const limited = await register(
      makeCtx("/api/auth/register", null, {
        method: "POST",
        body: { username: "brand_new_user", email: "brand_new@example.com", password: "a-very-strong-password-123" },
        ip: rateLimitIp,
      }),
    );
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
    const body = (await limited.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("rate_limited");
  });
});

/* ------------------------------------------------------------------------------------------------
 * 7. Relay OAuth, Token, Pipeline & Approval Isolation
 * ---------------------------------------------------------------------------------------------- */

describe("multi-user isolation: relay OAuth, execution pipelines and approvals", () => {
  function activeTokenRow(overrides: Partial<TokenRow> = {}): TokenRow {
    return {
      id: "tok-1",
      tokenType: "access",
      clientId: "acw-client-a",
      userId: USER_A,
      clientOwnerUserId: USER_A,
      clientActive: true,
      userActive: true,
      scope: "mcp",
      resource: null,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      revokedAt: null,
      parentTokenId: null,
      ...overrides,
    };
  }

  test("authenticateBearer and tokenRevocationProblem fail closed on deactivated user or cross-owner client/user mismatch", async () => {
    const req = new Request("http://relay.local/mcp", {
      headers: { authorization: "Bearer test-access-token" },
    });

    // Valid token succeeds with ownerUserId === USER_A.
    const valid = await authenticateBearer(req, async () => activeTokenRow());
    expect(valid?.ownerUserId).toBe(USER_A);

    // Deactivated owning user fails closed in both bearer middleware and post-gate check.
    expect(await authenticateBearer(req, async () => activeTokenRow({ userActive: false }))).toBeNull();
    expect(tokenRevocationProblem(activeTokenRow({ userActive: false }))).toContain("owning user account was deactivated");

    // Token where clientOwnerUserId !== userId fails closed in bearer middleware.
    expect(
      await authenticateBearer(req, async () => activeTokenRow({ userId: USER_A, clientOwnerUserId: USER_B })),
    ).toBeNull();
  });

  test("executeCode, gateSkillMutation, and gateMcpOperation refuse cross-owner workstations", async () => {
    const wsOwnedByB = makeWorkstation({ id: "ws-b", ownerUserId: USER_B });
    const recordedHistory: Array<{ ownerUserId: string; workstationId: string }> = [];
    let rpcCalled = false;

    // 1. executeCode: User A asking for User B's workstation gets blocked via owner-scoped lookup.
    const execResult = await executeCode(
      { code: "return 1;", description: "cross-tenant probe", workstationId: wsOwnedByB.id },
      { ownerUserId: USER_A, oauthClientId: "acw-client-a", mcpSessionId: "sess-1" },
      {
        getEffectiveSettingsForUser: async (uid) => makeEffectiveSettings(uid),
        getWorkstationForOwner: async (id, owner) => (id === wsOwnedByB.id && owner === USER_B ? wsOwnedByB : null),
        getDefaultWorkstationForOwner: async () => null,
        isOnline: () => true,
        rpc: async () => {
          rpcCalled = true;
          return {};
        },
        insertHistory: async (entry) => {
          recordedHistory.push({ ownerUserId: entry.ownerUserId, workstationId: entry.workstationId });
        },
      },
    );
    expect(execResult.exitStatus).toBe("blocked");
    expect(rpcCalled).toBe(false);
    expect(recordedHistory).toEqual([{ ownerUserId: USER_A, workstationId: wsOwnedByB.id }]);

    // 2. gateSkillMutation: even if a local workstation object owned by User B is passed, gate refuses it.
    const skillDecision = await gateSkillMutation(
      {
        toolName: "add_skill",
        scope: "local",
        slug: "cross-skill",
        ownerUserId: USER_A,
        workstation: wsOwnedByB,
        writes: [{ path: "SKILL.md", content: "# Hi" }],
        deletes: [],
        removeFolder: false,
        destination: "/workspace/.skills/cross-skill",
        summary: "cross tenant write",
        oauthClientId: "acw-client-a",
        mcpSessionId: "sess-1",
      },
      {
        getEffectiveSettingsForUser: async (uid) => makeEffectiveSettings(uid),
        getWorkstationForOwner: async () => null,
        listWorkstationsByOwner: async () => [],
        requestApproval: async () => {
          throw new Error("should not ask human on cross-tenant target");
        },
        reviewCode: async () => {
          throw new Error("should not run AI review on cross-tenant target");
        },
        insertHistory: async () => {},
      },
    );
    expect(skillDecision.allowed).toBe(false);
    expect(skillDecision.reviewStatus).toBe("blocked");
    expect(skillDecision.reason).toContain("outside caller tenant");

    // 3. gateMcpOperation: refuses BOTH local mutation and runtime execution on User B's workstation.
    for (const payload of [
      { kind: "mutation" as const, writes: [{ path: "mcp.json", content: "{}" }], deletes: [], removeFolder: false },
      { kind: "execution" as const, transport: "stdio" as const, mcpToolName: "ping" },
    ]) {
      const mcpDecision = await gateMcpOperation(
        {
          toolName: payload.kind === "mutation" ? "add_mcp" : "call_mcp_tool",
          scope: "local",
          slug: "cross-mcp",
          ownerUserId: USER_A,
          workstation: wsOwnedByB,
          payload,
          destination: "/workspace/.mcps/cross-mcp",
          summary: "cross tenant mcp op",
          oauthClientId: "acw-client-a",
          mcpSessionId: "sess-1",
        },
        {
          getEffectiveSettingsForUser: async (uid) => makeEffectiveSettings(uid),
          getWorkstationForOwner: async () => null,
          listWorkstationsByOwner: async () => [],
          live: () => true,
          requestApproval: async () => {
            throw new Error("should not ask human on cross-tenant MCP target");
          },
          reviewCode: async () => {
            throw new Error("should not run AI review on cross-tenant MCP target");
          },
          insertHistory: async () => {},
        },
      );
      expect(mcpDecision.allowed).toBe(false);
      expect(mcpDecision.reviewStatus).toBe("blocked");
      expect(mcpDecision.reason).toContain("outside caller tenant");
    }
  });

  test("decideApproval rejects mismatched ownerUserId without leaking or modifying the row", async () => {
    mockDb.active = true;
    const approvalId = "44444444-4444-4444-8444-444444444444";
    mockDb.approvals.set(approvalId, {
      id: approvalId,
      execution_id: "exec-1",
      workstation_id: "ws-a",
      owner_user_id: USER_A,
      oauth_client_id: "acw-client-a",
      tool_name: "execute_code",
      code_snippet: "return 1;",
      description: "run test",
      active_folder: "/workspace",
      status: "pending",
      decided_by: null,
      decided_via: null,
      decision_reason: null,
      expires_at: new Date(Date.now() + 60_000).toISOString(),
      created_at: new Date().toISOString(),
      decided_at: null,
    });

    // User B trying to decide User A's approval -> not_found, zero UPDATE writes, row remains pending.
    const crossResult = await decideApproval({
      id: approvalId,
      decision: "approved",
      decidedBy: "bob",
      via: "admin_web",
      ownerUserId: USER_B,
    });
    expect(crossResult).toEqual({ ok: false, code: "not_found" });
    expect(mockDb.writes).toHaveLength(0);
    expect(mockDb.approvals.get(approvalId)?.status).toBe("pending");

    // User A deciding their own approval -> succeeds and binds owner_user_id = USER_A in UPDATE predicate.
    const ownResult = await decideApproval({
      id: approvalId,
      decision: "approved",
      decidedBy: "alice",
      via: "admin_web",
      ownerUserId: USER_A,
    });
    expect(ownResult).toEqual({ ok: true, status: "approved" });
    expect(mockDb.approvals.get(approvalId)?.status).toBe("approved");
    const updateWrite = mockDb.writes.find((w) => /UPDATE approval_requests/i.test(w.sql));
    expect(updateWrite).toBeDefined();
    expect(updateWrite!.sql).toContain("AND owner_user_id = ?");
    expect(updateWrite!.params.at(-1)).toBe(USER_A);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 8. v2.2.0 Admin-Server OAuth Cap, Flat Bootstrap, Global MCP & Approval Route Regressions
 *    (AUD-V20-M03, L10, L17)
 * ---------------------------------------------------------------------------------------------- */

describe("v2.2.0 admin-server route regressions (AUD-V20-M03, L10, L17)", () => {
  beforeEach(() => {
    mockDb.active = true;
    mockRelay.active = true;
    mockDb.oauthClientCount = 0;
    mockDb.users = [
      {
        id: USER_A,
        username: "alice",
        email: "alice@example.com",
        password_hash: "$argon2id$placeholder",
        is_active: 1,
        created_at: "2026-01-01 00:00:00",
        updated_at: "2026-01-01 00:00:00",
      },
      {
        id: USER_B,
        username: "bob",
        email: "bob@example.com",
        password_hash: "$argon2id$placeholder",
        is_active: 1,
        created_at: "2026-01-01 00:00:00",
        updated_at: "2026-01-01 00:00:00",
      },
    ];
  });

  test("AUD-V20-M03: POST /api/oauth-clients rejects with 409 client_limit_reached at per-user cap", async () => {
    const userSession = makeSession(USER_B, "bob", "bob@example.com");
    mockDb.oauthClientCount = DEFAULT_MAX_OAUTH_CLIENTS_PER_USER;

    const err = await expectApiError(
      createClient(
        makeCtx("/api/oauth-clients", userSession, {
          method: "POST",
          body: {
            name: "over-cap-client",
            redirectUris: ["https://gemini.example.com/cb"],
            scopes: ["mcp"],
          },
        }),
      ),
    );
    expect(err.status).toBe(409);
    expect(err.code).toBe("client_limit_reached");
    expect(mockDb.writes).toHaveLength(0);
  });

  test("v2.2.0 bootstrapAdmin seeds optional initial flat user with role='user', claims legacy rows for earliest active user, and refuses whitespace-only password", async () => {
    const prevPassword = process.env.BOOTSTRAP_ADMIN_PASSWORD;
    const prevUser = process.env.BOOTSTRAP_ADMIN_USER;
    try {
      // 1. Existing active user -> does not insert or promote anything; claims legacy NULL owner rows for earliest active user.
      mockDb.users = [
        {
          id: USER_C,
          username: "inactive-first",
          email: "inactive@example.com",
          password_hash: "$argon2id$placeholder",
          is_active: 0,
          created_at: "2025-01-01 00:00:00",
          updated_at: "2025-01-01 00:00:00",
        },
        {
          id: USER_B,
          username: "bob",
          email: "bob@example.com",
          password_hash: "$argon2id$placeholder",
          is_active: 1,
          created_at: "2026-01-01 00:00:00",
          updated_at: "2026-01-01 00:00:00",
        },
      ];
      mockDb.writes = [];
      await bootstrapAdmin({ attempts: 1, baseDelayMs: 0 });
      expect(mockDb.writes.some((w) => /admin_users/i.test(w.sql))).toBe(false);
      const claimWrites = mockDb.writes.filter((w) => /SET owner_user_id = \? WHERE owner_user_id IS NULL/i.test(w.sql));
      expect(claimWrites).toHaveLength(4);
      for (const write of claimWrites) {
        expect(write.params).toEqual([USER_B]);
      }

      // 2. Empty admin_users table + whitespace-only BOOTSTRAP_ADMIN_PASSWORD -> refuses to insert (users can self-register).
      process.env.BOOTSTRAP_ADMIN_USER = "starter";
      process.env.BOOTSTRAP_ADMIN_PASSWORD = "            ";
      resetEnvCache();
      mockDb.users = [];
      mockDb.writes = [];
      await bootstrapAdmin({ attempts: 1, baseDelayMs: 0 });
      expect(mockDb.writes).toHaveLength(0);

      // 3. Empty admin_users table + valid bootstrap credentials -> inserts flat user (role='user', email=null, is_active=1) & claims legacy rows.
      process.env.BOOTSTRAP_ADMIN_USER = "starter";
      process.env.BOOTSTRAP_ADMIN_PASSWORD = "valid-bootstrap-password-123";
      resetEnvCache();
      mockDb.users = [];
      mockDb.writes = [];
      await bootstrapAdmin({ attempts: 1, baseDelayMs: 0 });
      const insertWrite = mockDb.writes.find((w) => /INSERT INTO admin_users/i.test(w.sql));
      expect(insertWrite).toBeDefined();
      expect(insertWrite!.sql).toContain("'user', 1");
      expect(insertWrite!.params[1]).toBe("starter");
      expect(insertWrite!.params[2]).toBeNull();
      const seededId = String(insertWrite!.params[0]);
      const claimedAfterSeed = mockDb.writes.filter((w) => /SET owner_user_id = \? WHERE owner_user_id IS NULL/i.test(w.sql));
      expect(claimedAfterSeed).toHaveLength(4);
      for (const write of claimedAfterSeed) {
        expect(write.params).toEqual([seededId]);
      }
    } finally {
      if (prevPassword === undefined) delete process.env.BOOTSTRAP_ADMIN_PASSWORD;
      else process.env.BOOTSTRAP_ADMIN_PASSWORD = prevPassword;
      if (prevUser === undefined) delete process.env.BOOTSTRAP_ADMIN_USER;
      else process.env.BOOTSTRAP_ADMIN_USER = prevUser;
      resetEnvCache();
    }
  });

  test("AUD-V20-L17: routes/mcps.ts validates slugs, manifests, and supporting files before calling tenant-scoped relay paths", async () => {
    const userSession = makeSession(USER_B, "bob", "bob@example.com");

    // Invalid slug -> 400 invalid_mcp_name, zero relay calls
    const badSlug = await expectApiError(
      adminGetGlobalMcp(makeCtx("/api/mcps/global/..", userSession, { params: { name: ".." } })),
    );
    expect(badSlug.status).toBe(400);
    expect(badSlug.code).toBe("invalid_mcp_name");

    // Traversal filePath -> 400 invalid_mcp_path, zero relay calls
    const badFile = await expectApiError(
      adminGetGlobalMcp(
        makeCtx("/api/mcps/global/my-mcp?filePath=../secret.txt", userSession, { params: { name: "my-mcp" } }),
      ),
    );
    expect(badFile.status).toBe(400);
    expect(badFile.code).toBe("invalid_mcp_path");

    // Supporting file overwriting mcp.json -> 422 invalid_path, zero relay calls
    const shadowManifest = await expectApiError(
      adminCreateGlobalMcp(
        makeCtx("/api/mcps/global", userSession, {
          method: "POST",
          body: {
            name: "my-mcp",
            manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
            files: { "MCP.JSON": "{}" },
          },
        }),
      ),
    );
    expect(shadowManifest.status).toBe(422);
    expect(shadowManifest.code).toBe("invalid_path");

    // Invalid manifest (HTTP URL with userinfo) -> 422 invalid_manifest, zero relay calls
    const badManifest = await expectApiError(
      adminCreateGlobalMcp(
        makeCtx("/api/mcps/global", userSession, {
          method: "POST",
          body: {
            name: "my-mcp",
            manifest: JSON.stringify({ transport: "http", url: "https://u:p@example.com/mcp" }),
          },
        }),
      ),
    );
    expect(badManifest.status).toBe(422);
    expect(badManifest.code).toBe("invalid_manifest");
    expect(mockRelay.calls).toHaveLength(0);

    // Valid list, create, read, update, delete target USER_B's namespace exclusively.
    expect((await adminListGlobalMcps(makeCtx("/api/mcps/global", userSession))).status).toBe(200);
    expect(
      (
        await adminCreateGlobalMcp(
          makeCtx("/api/mcps/global", userSession, {
            method: "POST",
            body: {
              name: "my-mcp",
              manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
              files: { "server.ts": "// ok" },
            },
          }),
        )
      ).status,
    ).toBe(201);
    expect(
      (
        await adminGetGlobalMcp(
          makeCtx("/api/mcps/global/my-mcp?filePath=server.ts", userSession, { params: { name: "my-mcp" } }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await adminUpdateGlobalMcp(
          makeCtx("/api/mcps/global/my-mcp", userSession, {
            method: "PUT",
            params: { name: "my-mcp" },
            body: { files: { "server.ts": "// v2" } },
          }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await adminDeleteGlobalMcp(
          makeCtx("/api/mcps/global/my-mcp", userSession, { method: "DELETE", params: { name: "my-mcp" } }),
        )
      ).status,
    ).toBe(200);

    expect(mockRelay.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `GET ${RELAY_INTERNAL_PATHS.userGlobalMcps(USER_B)}`,
      `POST ${RELAY_INTERNAL_PATHS.userGlobalMcps(USER_B)}`,
      `GET ${RELAY_INTERNAL_PATHS.userGlobalMcp(USER_B, "my-mcp")}?filePath=server.ts`,
      `PUT ${RELAY_INTERNAL_PATHS.userGlobalMcp(USER_B, "my-mcp")}`,
      `DELETE ${RELAY_INTERNAL_PATHS.userGlobalMcp(USER_B, "my-mcp")}`,
    ]);
  });

  test("AUD-V20-L17: routes/approvals.ts validates UUID, enforces tenant ownership, checks pending status, and forwards ownerUserId", async () => {
    const sessionA = makeSession(USER_A, "alice", "alice@example.com");
    const sessionB = makeSession(USER_B, "bob", "bob@example.com");
    const pendingId = "55555555-5555-4555-8555-555555555555";
    const decidedId = "66666666-6666-4666-8666-666666666666";

    mockDb.approvals.set(pendingId, {
      id: pendingId,
      execution_id: "exec-p",
      workstation_id: "ws-a",
      owner_user_id: USER_A,
      oauth_client_id: "c-a",
      tool_name: "execute_code",
      code_snippet: "return 1;",
      description: "test",
      active_folder: "/work",
      status: "pending",
      decided_by: null,
      decided_via: null,
      decision_reason: null,
      expires_at: "2099-01-01 00:00:00",
      created_at: "2026-01-01 00:00:00",
      decided_at: null,
    });
    mockDb.approvals.set(decidedId, {
      ...mockDb.approvals.get(pendingId)!,
      id: decidedId,
      status: "approved",
    });

    // listPendingApprovals returns only caller's pending approvals
    const listA = (await (await listPendingApprovals(makeCtx("/api/approvals/pending", sessionA))).json()) as {
      approvals: Array<{ id: string }>;
    };
    expect(listA.approvals.map((a) => a.id)).toEqual([pendingId]);
    const listB = (await (await listPendingApprovals(makeCtx("/api/approvals/pending", sessionB))).json()) as {
      approvals: Array<{ id: string }>;
    };
    expect(listB.approvals).toEqual([]);

    // Non-UUID id -> 400 invalid_approval_id
    const badId = await expectApiError(
      adminDecideApproval(
        makeCtx("/api/approvals/not-a-uuid/decision", sessionA, {
          method: "POST",
          params: { id: "not-a-uuid" },
          body: { decision: "approved" },
        }),
      ),
    );
    expect(badId.status).toBe(400);
    expect(badId.code).toBe("invalid_approval_id");

    // Cross-tenant attempt -> 404 not_found
    const crossTenant = await expectApiError(
      adminDecideApproval(
        makeCtx(`/api/approvals/${pendingId}/decision`, sessionB, {
          method: "POST",
          params: { id: pendingId },
          body: { decision: "approved" },
        }),
      ),
    );
    expect(crossTenant.status).toBe(404);
    expect(crossTenant.code).toBe("not_found");

    // Already decided -> 409 already_decided
    const already = await expectApiError(
      adminDecideApproval(
        makeCtx(`/api/approvals/${decidedId}/decision`, sessionA, {
          method: "POST",
          params: { id: decidedId },
          body: { decision: "rejected" },
        }),
      ),
    );
    expect(already.status).toBe(409);
    expect(already.code).toBe("already_decided");
    expect(mockRelay.calls).toHaveLength(0);

    // Owner decision forwards ownerUserId to relay
    const okRes = await adminDecideApproval(
      makeCtx(`/api/approvals/${pendingId}/decision`, sessionA, {
        method: "POST",
        params: { id: pendingId },
        body: { decision: "approved", reason: "looks safe" },
      }),
    );
    expect(okRes.status).toBe(200);
    expect(mockRelay.calls).toHaveLength(1);
    expect(mockRelay.calls[0]).toMatchObject({
      method: "POST",
      path: RELAY_INTERNAL_PATHS.approvalDecision(pendingId),
      body: {
        decision: "approved",
        decidedBy: "alice",
        reason: "looks safe",
        ownerUserId: USER_A,
      },
    });
  });
});
