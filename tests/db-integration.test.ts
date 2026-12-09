import { afterAll, beforeAll, describe, expect, it, test } from "bun:test";
import { createHash } from "node:crypto";
import type { CommandHistoryEntry } from "../packages/shared/src/types.ts";
import { closePool, execute, query, queryOne, toMysqlDate } from "../packages/shared/src/db/client.ts";
import { runMigrations } from "../packages/shared/src/db/migrate.ts";
import { migrations } from "../packages/shared/src/db/migrations.ts";
import {
  addWorkstationLocalMcpsDir,
  addWorkstationLocalSkillsDir,
  getWorkstation,
  getWorkstationByIdForOwner,
} from "../packages/mcp-relay/src/db/workstations.repo.ts";
import { getTokenByHash, insertToken, rotateRefreshToken } from "../packages/mcp-relay/src/db/oauth.repo.ts";
import { decideApprovalRow, getApproval, insertApproval } from "../packages/mcp-relay/src/db/approvals.repo.ts";
import { insertHistory } from "../packages/mcp-relay/src/db/history.repo.ts";
import { getHistoryEntry, listHistory } from "../packages/admin-server/src/routes/history.ts";
import { ApiError, type Ctx } from "../packages/admin-server/src/http.ts";

const TEST_DB_URL = process.env.TEST_DATABASE_URL?.trim() ?? "";

function sha256(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

function makeSession(userId: string, username: string, email: string | null = null): NonNullable<Ctx["session"]> {
  return {
    sessionId: `db-it-sess-${userId}`,
    userId,
    username,
    email,
    isActive: true,
    csrfToken: "db-it-csrf-token",
    expiresAt: "2099-01-01T00:00:00.000Z",
  };
}

function makeCtx(
  urlPath: string,
  session: NonNullable<Ctx["session"]>,
  params: Record<string, string> = {},
): Ctx {
  const url = new URL(`http://127.0.0.1:8121${urlPath}`);
  return {
    req: new Request(url),
    url,
    params,
    session,
    ip: "127.0.0.1",
  };
}

if (TEST_DB_URL === "") {
  describe("MySQL integration (opt-in via TEST_DATABASE_URL)", () => {
    test.skip("set TEST_DATABASE_URL to run real MySQL 8 integration tests", () => {});
  });
} else {
  describe("MySQL integration (TEST_DATABASE_URL)", () => {
    const prevDatabaseUrl = process.env.DATABASE_URL;
    const createdUserIds: string[] = [];
    const createdWorkstationIds: string[] = [];
    const createdClientIds: string[] = [];
    const createdHistoryIds: string[] = [];
    const createdApprovalIds: string[] = [];

    let ownerAId = "";
    let ownerBId = "";
    let sessionA!: NonNullable<Ctx["session"]>;
    let sessionB!: NonNullable<Ctx["session"]>;

    async function seedUser(prefix: string): Promise<{ id: string; username: string; email: string }> {
      const id = crypto.randomUUID();
      const username = `${prefix}_${id.slice(0, 8)}`;
      const email = `${username}@example.test`;
      const now = toMysqlDate(new Date());
      createdUserIds.push(id);
      await execute(
        `INSERT INTO admin_users (id, username, email, password_hash, role, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'user', 1, ?, ?)`,
        [id, username, email, "$argon2id$v=19$m=65536,t=2,p=1$dbintegration$placeholderhash", now, now],
      );
      return { id, username, email };
    }

    async function seedWorkstation(name: string, ownerUserId: string): Promise<string> {
      const id = crypto.randomUUID();
      createdWorkstationIds.push(id);
      await execute(
        `INSERT INTO workstations
          (id, owner_user_id, name, hostname, os_platform, arch, agent_version, agent_token_hash, status,
           active_folder, allowed_directories, local_skills_dirs, local_mcps_dirs, blocked_commands,
           blocked_commands_enabled, shell_preference, permission_mode, is_default)
         VALUES (?, ?, ?, 'test-host', 'linux', 'x64', '2.1.0', ?, 'offline',
                 '/work', ?, NULL, NULL, ?, 1, ?, 'request_review', 0)`,
        [
          id,
          ownerUserId,
          name,
          "test-hash-" + id,
          JSON.stringify(["/work"]),
          JSON.stringify([]),
          JSON.stringify({ shell: "bash" }),
        ],
      );
      return id;
    }

    beforeAll(async () => {
      await closePool();
      process.env.DATABASE_URL = TEST_DB_URL;
      await runMigrations(() => {});
      const userA = await seedUser("db_it_user_a");
      const userB = await seedUser("db_it_user_b");
      ownerAId = userA.id;
      ownerBId = userB.id;
      sessionA = makeSession(ownerAId, userA.username, userA.email);
      sessionB = makeSession(ownerBId, userB.username, userB.email);
    });

    afterAll(async () => {
      try {
        for (const id of createdHistoryIds) {
          await execute("DELETE FROM command_history WHERE id = ?", [id]).catch(() => {});
        }
        for (const id of createdApprovalIds) {
          await execute("DELETE FROM approval_requests WHERE id = ?", [id]).catch(() => {});
        }
        for (const clientId of createdClientIds) {
          await execute("DELETE FROM oauth_tokens WHERE client_id = ?", [clientId]).catch(() => {});
          await execute("DELETE FROM oauth_clients WHERE client_id = ?", [clientId]).catch(() => {});
        }
        for (const id of createdWorkstationIds) {
          await execute("DELETE FROM workstations WHERE id = ?", [id]).catch(() => {});
        }
        for (const userId of createdUserIds) {
          await execute("DELETE FROM user_settings WHERE user_id = ?", [userId]).catch(() => {});
          await execute("DELETE FROM admin_users WHERE id = ?", [userId]).catch(() => {});
        }
      } finally {
        await closePool();
        if (prevDatabaseUrl === undefined) delete process.env.DATABASE_URL;
        else process.env.DATABASE_URL = prevDatabaseUrl;
      }
    });

    it("runMigrations() is idempotent and applies all 001..043 migrations, indexes, email, user_settings.ai_review_json, and foreign keys", async () => {
      const second = await runMigrations(() => {});
      expect(second).toEqual([]);

      const appliedRows = await query<{ id: string }>("SELECT id FROM schema_migrations ORDER BY id ASC");
      const appliedIds = new Set(appliedRows.map((row) => row.id));
      expect(appliedRows.length).toBeGreaterThanOrEqual(migrations.length);
      for (const migration of migrations) {
        expect(appliedIds.has(migration.id)).toBe(true);
      }
      for (const expectedId of [
        "035_idx_oauth_tokens_user",
        "036_idx_oauth_auth_codes_user",
        "037_oauth_tokens_family_id",
        "038_fk_approval_requests_owner",
        "039_fk_command_history_owner",
        "040_admin_users_email",
        "041_normalize_user_roles",
        "042_admin_users_role_default",
        "043_user_settings_ai_review",
      ]) {
        expect(appliedIds.has(expectedId)).toBe(true);
      }

      const indexRows = await query<{ index_name: string }>(
        `SELECT DISTINCT INDEX_NAME AS index_name
           FROM information_schema.STATISTICS
          WHERE TABLE_SCHEMA = DATABASE()`,
      );
      const indexes = new Set(indexRows.map((row) => row.index_name));
      for (const expectedIndex of [
        "uq_admin_users_email",
        "idx_oauth_tokens_expires",
        "idx_oauth_tokens_client_revoked",
        "idx_oauth_tokens_user",
        "idx_oauth_tokens_client_family",
        "idx_oauth_auth_codes_expires",
        "idx_oauth_auth_codes_user",
        "idx_approval_requests_ws",
        "idx_approval_requests_owner_status",
        "idx_command_history_permission_mode",
        "idx_command_history_oauth_client",
        "idx_command_history_owner_created",
        "idx_workstations_default",
        "idx_workstations_owner_default",
        "idx_oauth_clients_owner",
      ]) {
        expect(indexes.has(expectedIndex)).toBe(true);
      }

      const fkRows = await query<{ constraint_name: string }>(
        `SELECT CONSTRAINT_NAME AS constraint_name
           FROM information_schema.TABLE_CONSTRAINTS
          WHERE TABLE_SCHEMA = DATABASE() AND CONSTRAINT_TYPE = 'FOREIGN KEY'`,
      );
      const foreignKeys = new Set(fkRows.map((row) => row.constraint_name));
      for (const expectedFk of [
        "fk_admin_sessions_user",
        "fk_approval_requests_workstation",
        "fk_workstations_owner",
        "fk_oauth_clients_owner",
        "fk_approval_requests_owner",
        "fk_command_history_owner",
        "fk_user_settings_user",
      ]) {
        expect(foreignKeys.has(expectedFk)).toBe(true);
      }

      // Per-user settings row (including ai_review_json) round-trips cleanly against user_settings with FK to admin_users.
      const now = toMysqlDate(new Date());
      await execute(
        `INSERT INTO user_settings (user_id, ai_review_json, ai_review_policy_json, approval_timeout_ms, max_output_bytes, updated_at)
         VALUES (?, ?, ?, 45000, 65536, ?)
         ON DUPLICATE KEY UPDATE ai_review_json = VALUES(ai_review_json), approval_timeout_ms = VALUES(approval_timeout_ms), updated_at = VALUES(updated_at)`,
        [
          ownerAId,
          JSON.stringify({ baseUrl: "https://custom.example.test", model: "jev-1.14.0", timeoutMs: 25_000 }),
          JSON.stringify({ maxAutoApproveRisk: "low" }),
          now,
        ],
      );
      const userSetting = await queryOne<{ ai_review_json: unknown; approval_timeout_ms: number }>(
        "SELECT ai_review_json, approval_timeout_ms FROM user_settings WHERE user_id = ?",
        [ownerAId],
      );
      expect(Number(userSetting?.approval_timeout_ms)).toBe(45_000);
      expect(userSetting?.ai_review_json).toBeDefined();
    });

    it("addWorkstationLocalSkillsDir & addWorkstationLocalMcpsDir store plain JSON strings and enforce owner scope (AUD-V15-C03)", async () => {
      const wsId = await seedWorkstation("db-it-skills-dir", ownerAId);

      await addWorkstationLocalSkillsDir(wsId, "/work/skills", ownerAId);
      await addWorkstationLocalMcpsDir(wsId, "/work/mcps", ownerAId);
      // Cross-owner registration attempt must be ignored.
      await addWorkstationLocalSkillsDir(wsId, "/work/hijack-skills", ownerBId);
      await addWorkstationLocalMcpsDir(wsId, "/work/hijack-mcps", ownerBId);

      const raw = await queryOne<{ first_str: string | null; len: number }>(
        `SELECT JSON_UNQUOTE(JSON_EXTRACT(local_skills_dirs, '$[0]')) AS first_str,
                JSON_LENGTH(local_skills_dirs) AS len
           FROM workstations
          WHERE id = ?`,
        [wsId],
      );
      expect(raw?.first_str).toBe("/work/skills");
      expect(raw?.first_str?.startsWith('"')).toBe(false);
      expect(Number(raw?.len)).toBe(1);

      // Idempotent on repeat call
      await addWorkstationLocalSkillsDir(wsId, "/work/skills", ownerAId);
      const afterRepeat = await getWorkstationByIdForOwner(wsId, ownerAId);
      expect(afterRepeat?.localSkillsDirs).toEqual(["/work/skills"]);
      expect(afterRepeat?.localMcpsDirs).toEqual(["/work/mcps"]);
      expect(await getWorkstationByIdForOwner(wsId, ownerBId)).toBeNull();

      // Appends a second distinct directory cleanly
      await addWorkstationLocalSkillsDir(wsId, "/work/team_skills", ownerAId);
      const afterSecond = await getWorkstation(wsId);
      expect(afterSecond?.localSkillsDirs).toEqual(["/work/skills", "/work/team_skills"]);
    });

    it("rotateRefreshToken rotates atomically with family_id and revokes the entire token family on reuse", async () => {
      const clientRowId = crypto.randomUUID();
      const clientId = `db-it-client-${crypto.randomUUID()}`;
      createdClientIds.push(clientId);

      await execute(
        `INSERT INTO oauth_clients
          (id, owner_user_id, client_id, client_secret_hash, name, description, redirect_uris, grant_types, scopes, is_active)
         VALUES (?, ?, ?, ?, 'DB Integration Client', NULL, ?, ?, ?, 1)`,
        [
          clientRowId,
          ownerAId,
          clientId,
          "test-secret-hash",
          JSON.stringify(["https://gemini.google.com/callback"]),
          JSON.stringify(["authorization_code", "refresh_token"]),
          JSON.stringify(["mcp"]),
        ],
      );

      const now = new Date();
      const future = new Date(now.getTime() + 3600_000);
      const familyId = crypto.randomUUID();
      const rootRefreshId = crypto.randomUUID();
      const rootRefreshPlain = `rt-root-${crypto.randomUUID()}`;
      const rootRefreshHash = sha256(rootRefreshPlain);
      const initAccessId = crypto.randomUUID();
      const initAccessHash = sha256(`at-init-${crypto.randomUUID()}`);

      await insertToken({
        id: rootRefreshId,
        tokenHash: rootRefreshHash,
        tokenType: "refresh",
        clientId,
        userId: ownerAId,
        scope: "mcp",
        resource: "https://relay.test/mcp",
        expiresAt: future,
        parentTokenId: null,
        familyId,
      });
      await insertToken({
        id: initAccessId,
        tokenHash: initAccessHash,
        tokenType: "access",
        clientId,
        userId: ownerAId,
        scope: "mcp",
        resource: "https://relay.test/mcp",
        expiresAt: future,
        parentTokenId: rootRefreshId,
        familyId,
      });

      const nextAccessPlain = `at-next-${crypto.randomUUID()}`;
      const nextRefreshPlain = `rt-next-${crypto.randomUUID()}`;
      const nextAccessHash = sha256(nextAccessPlain);
      const nextRefreshHash = sha256(nextRefreshPlain);

      const rotated = await rotateRefreshToken({
        refreshTokenHash: rootRefreshHash,
        clientId,
        now,
        ttlSeconds: { access: 3600, refresh: 86_400 },
        issue: () => ({
          accessToken: nextAccessPlain,
          accessTokenHash: nextAccessHash,
          refreshToken: nextRefreshPlain,
          refreshTokenHash: nextRefreshHash,
        }),
      });
      expect(rotated.ok).toBe(true);
      if (rotated.ok) {
        expect(rotated.accessToken).toBe(nextAccessPlain);
        expect(rotated.refreshToken).toBe(nextRefreshPlain);
      }

      expect((await getTokenByHash(rootRefreshHash))?.revokedAt).not.toBeNull();
      expect((await getTokenByHash(nextRefreshHash))?.revokedAt).toBeNull();
      expect((await getTokenByHash(nextAccessHash))?.revokedAt).toBeNull();

      // Replaying the consumed root refresh token must detect reuse and revoke the whole family.
      const replayed = await rotateRefreshToken({
        refreshTokenHash: rootRefreshHash,
        clientId,
        now: new Date(now.getTime() + 1000),
        ttlSeconds: { access: 3600, refresh: 86_400 },
        issue: () => {
          throw new Error("issue() must not be called on token reuse");
        },
      });
      expect(replayed).toEqual({ ok: false, reason: "reused" });

      expect((await getTokenByHash(initAccessHash))?.revokedAt).not.toBeNull();
      expect((await getTokenByHash(nextRefreshHash))?.revokedAt).not.toBeNull();
      expect((await getTokenByHash(nextAccessHash))?.revokedAt).not.toBeNull();
    });

    it("decideApprovalRow enforces owner_user_id and guarantees an atomic single-winner race", async () => {
      const wsId = await seedWorkstation("db-it-approval-race", ownerAId);
      const approvalId = crypto.randomUUID();
      createdApprovalIds.push(approvalId);
      const now = new Date();

      await insertApproval({
        id: approvalId,
        executionId: crypto.randomUUID(),
        workstationId: wsId,
        ownerUserId: ownerAId,
        oauthClientId: null,
        toolName: "execute_code",
        codeSnippet: "console.log('race');",
        description: "concurrent approval decision race test",
        activeFolder: "/work",
        expiresAt: new Date(now.getTime() + 120_000),
      });

      // Another tenant cannot decide User A's approval even while it is pending.
      const crossTenantAttempt = await decideApprovalRow(
        approvalId,
        "approved",
        sessionB.username,
        "admin_web",
        "cross-tenant",
        now,
        ownerBId,
      );
      expect(crossTenantAttempt).toBe(false);

      const [adminWon, localWon] = await Promise.all([
        decideApprovalRow(approvalId, "approved", sessionA.username, "admin_web", "approved in console", now, ownerAId),
        decideApprovalRow(approvalId, "rejected", "local-user", "local_pc", "rejected on PC", now, ownerAId),
      ]);
      expect([adminWon, localWon].filter(Boolean)).toHaveLength(1);

      const thirdAttempt = await decideApprovalRow(approvalId, "approved", "late", "admin_web", null, now, ownerAId);
      expect(thirdAttempt).toBe(false);

      const row = await getApproval(approvalId);
      expect(row).not.toBeNull();
      expect(row?.ownerUserId).toBe(ownerAId);
      expect(row?.status).toBe(adminWon ? "approved" : "rejected");
      expect(row?.decidedVia).toBe(adminWon ? "admin_web" : "local_pc");
    });

    it("listHistory & getHistoryEntry enforce per-user isolation, filter, and paginate cleanly", async () => {
      const wsId = await seedWorkstation("db-it-history", ownerAId);
      const uniqueToken = `needle_${crypto.randomUUID().slice(0, 8)}`;
      const largeStdout = "stdout-line\n".repeat(500);
      const resultJson = JSON.stringify({ ok: true, marker: uniqueToken });

      const idAuto = crypto.randomUUID();
      const idApproved = crypto.randomUUID();
      const idRejected = crypto.randomUUID();
      createdHistoryIds.push(idAuto, idApproved, idRejected);

      await insertHistory({
        id: idAuto,
        workstationId: wsId,
        ownerUserId: ownerAId,
        oauthClientId: null,
        mcpSessionId: "sess-1",
        toolName: "execute_code",
        codeSnippet: "return 1;",
        toolCallsJson: JSON.stringify([{ tool: "readFile", argsJson: "{}", durationMs: 3, ok: true }]),
        activeFolder: "/work",
        permissionMode: "auto",
        reviewStatus: "auto_approved",
        aiReviewVerdict: "approve",
        aiReviewReason: "safe read",
        humanDecisionBy: null,
        humanDecisionVia: null,
        exitStatus: "ok",
        stdoutText: largeStdout,
        resultJson,
        stderrText: null,
        durationMs: 12,
      });

      // Space timestamps by 1s so ORDER BY created_at DESC is deterministic.
      await execute("UPDATE command_history SET created_at = ? WHERE id = ?", [
        toMysqlDate(new Date(Date.now() - 20_000)),
        idAuto,
      ]);

      await insertHistory({
        id: idApproved,
        workstationId: wsId,
        ownerUserId: ownerAId,
        oauthClientId: null,
        mcpSessionId: "sess-1",
        toolName: "execute_code",
        codeSnippet: `// ${uniqueToken}\nreturn 2;`,
        toolCallsJson: null,
        activeFolder: "/work",
        permissionMode: "request_review",
        reviewStatus: "approved",
        aiReviewVerdict: null,
        aiReviewReason: null,
        humanDecisionBy: sessionA.username,
        humanDecisionVia: "admin_web",
        exitStatus: "ok",
        stdoutText: "ok",
        resultJson: "2",
        stderrText: null,
        durationMs: 8,
      });
      await execute("UPDATE command_history SET created_at = ? WHERE id = ?", [
        toMysqlDate(new Date(Date.now() - 10_000)),
        idApproved,
      ]);

      await insertHistory({
        id: idRejected,
        workstationId: wsId,
        ownerUserId: ownerAId,
        oauthClientId: null,
        mcpSessionId: "sess-1",
        toolName: "add_skill",
        codeSnippet: "skill-payload",
        toolCallsJson: null,
        activeFolder: "/work",
        permissionMode: "request_review",
        reviewStatus: "rejected",
        aiReviewVerdict: null,
        aiReviewReason: null,
        humanDecisionBy: sessionA.username,
        humanDecisionVia: "admin_web",
        exitStatus: null,
        stdoutText: null,
        resultJson: null,
        stderrText: null,
        durationMs: null,
      });

      const page1Res = await listHistory(makeCtx(`/api/history?workstationId=${wsId}&page=1&pageSize=2`, sessionA));
      expect(page1Res.status).toBe(200);
      const page1 = (await page1Res.json()) as {
        entries: CommandHistoryEntry[];
        total: number;
        page: number;
        pageSize: number;
      };
      expect(page1.total).toBe(3);
      expect(page1.entries).toHaveLength(2);
      expect(page1.page).toBe(1);
      expect(page1.pageSize).toBe(2);

      const filteredRes = await listHistory(
        makeCtx(`/api/history?workstationId=${wsId}&status=auto_approved&permissionMode=auto`, sessionA),
      );
      expect(filteredRes.status).toBe(200);
      const filtered = (await filteredRes.json()) as { entries: CommandHistoryEntry[]; total: number };
      expect(filtered.total).toBe(1);
      expect(filtered.entries[0]?.id).toBe(idAuto);

      const searchRes = await listHistory(makeCtx(`/api/history?workstationId=${wsId}&q=${uniqueToken}`, sessionA));
      expect(searchRes.status).toBe(200);
      const searched = (await searchRes.json()) as { entries: CommandHistoryEntry[]; total: number };
      expect(searched.total).toBe(1);
      expect(searched.entries[0]?.id).toBe(idApproved);

      const detailRes = await getHistoryEntry(makeCtx(`/api/history/${idAuto}`, sessionA, { id: idAuto }));
      expect(detailRes.status).toBe(200);
      const detail = (await detailRes.json()) as { entry: CommandHistoryEntry };
      expect(detail.entry.id).toBe(idAuto);
      expect(detail.entry.stdoutText).toBe(largeStdout);
      expect(detail.entry.resultJson).toBe(resultJson);
      expect(detail.entry.toolCalls).toHaveLength(1);

      // Tenant isolation: User B sees zero rows for User A's workstation and gets 404 on direct detail lookup.
      const otherListRes = await listHistory(makeCtx(`/api/history?workstationId=${wsId}`, sessionB));
      expect(otherListRes.status).toBe(200);
      const otherList = (await otherListRes.json()) as { entries: CommandHistoryEntry[]; total: number };
      expect(otherList.total).toBe(0);
      expect(otherList.entries).toHaveLength(0);

      let crossErr: unknown = null;
      try {
        await getHistoryEntry(makeCtx(`/api/history/${idAuto}`, sessionB, { id: idAuto }));
      } catch (err) {
        crossErr = err;
      }
      expect(crossErr).toBeInstanceOf(ApiError);
      expect((crossErr as ApiError).status).toBe(404);
    });
  });
}
