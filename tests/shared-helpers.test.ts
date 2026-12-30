import { describe, expect, it } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { PoolConnection, ResultSetHeader, RowDataPacket } from "../packages/shared/src/index.ts";
import {
  DEFAULT_DB_CONNECT_TIMEOUT_MS,
  DEFAULT_DB_POOL_SIZE,
  DEFAULT_DB_QUEUE_LIMIT,
  parseDbSslOptions,
  parseJsonColumn,
  parsePoolSize,
  poolOptions,
  toIso,
  toMysqlDate,
} from "../packages/shared/src/db/client.ts";
import { MAX_MYSQL_LOCK_NAME_LENGTH, migrationLockName } from "../packages/shared/src/db/migrate.ts";
import { migrations } from "../packages/shared/src/db/migrations.ts";
import {
  DEFAULT_SANDBOX_TIMEOUT_MS,
  MAX_SANDBOX_TIMEOUT_MS,
  MIN_SANDBOX_TIMEOUT_MS,
  RELAY_PROTOCOL_VERSION,
} from "../packages/shared/src/protocol.ts";
import {
  AI_REVIEW_POLICY_LIMITS,
  DEFAULT_AI_REVIEW_POLICY,
  envInt,
  normalizeAiReviewPolicy,
} from "../packages/shared/src/config.ts";
import { RELAY_INTERNAL_PATHS } from "../packages/shared/src/internal-api.ts";
import { executeCodeToolDescription, SANDBOX_TOOL_NAMES } from "../packages/shared/src/sandbox-tools.ts";
import { isSkillManifestPath, MAX_GLOBAL_SKILLS, MAX_GLOBAL_SKILLS_TOTAL_BYTES } from "../packages/shared/src/skills.ts";

const EXPECTED_TOOL_NAMES = [
  "readFile",
  "writeFile",
  "editFile",
  "multiEdit",
  "deleteFile",
  "moveFile",
  "mkdir",
  "listDir",
  "stat",
  "glob",
  "grep",
  "bash",
  "procStart",
  "procList",
  "procStatus",
  "procOutput",
  "procInput",
  "procStop",
  "procKill",
] as const;

const EXPECTED_TABLES = [
  "admin_users",
  "admin_sessions",
  "oauth_clients",
  "oauth_auth_codes",
  "oauth_tokens",
  "workstations",
  "approval_requests",
  "command_history",
  "system_settings",
  "user_settings",
] as const;

describe("parseJsonColumn", () => {
  it("returns the fallback for null and undefined", () => {
    expect(parseJsonColumn(null, [])).toEqual([]);
    expect(parseJsonColumn(undefined, { a: 1 })).toEqual({ a: 1 });
  });

  it("parses JSON strings from a TEXT/JSON column", () => {
    expect(parseJsonColumn("[1,2]", [] as number[])).toEqual([1, 2]);
    expect(parseJsonColumn('{"shell":"pwsh"}', {})).toEqual({ shell: "pwsh" });
  });

  it("passes through values MySQL already decoded", () => {
    const parsed = { shell: "bash", args: ["-l"] };
    expect(parseJsonColumn(parsed, {})).toBe(parsed);
    expect(parseJsonColumn<string[]>(["a"], [])).toEqual(["a"]);
  });

  it("returns the fallback for invalid JSON", () => {
    expect(parseJsonColumn("not json", [])).toEqual([]);
    expect(parseJsonColumn("", [])).toEqual([]);
    expect(parseJsonColumn("{broken", { ok: false })).toEqual({ ok: false });
  });

  it("returns the fallback for literal JSON null so callers never receive unexpected null (AUD-V20-L07)", () => {
    expect(parseJsonColumn("null", [])).toEqual([]);
    expect(parseJsonColumn("null", { ok: true })).toEqual({ ok: true });
  });
});

describe("toIso", () => {
  it("converts MySQL DATETIME strings (dateStrings pool mode) to ISO 8601", () => {
    expect(toIso("2024-01-02 03:04:05")).toBe("2024-01-02T03:04:05.000Z");
    expect(toIso("2024-12-31 23:59:59")).toBe("2024-12-31T23:59:59.000Z");
  });

  it("passes ISO strings through unchanged", () => {
    expect(toIso("2024-01-02T03:04:05.000Z")).toBe("2024-01-02T03:04:05.000Z");
  });

  it("converts Date objects", () => {
    expect(toIso(new Date(Date.UTC(2024, 0, 2, 3, 4, 5)))).toBe("2024-01-02T03:04:05.000Z");
  });

  it("returns null for empty and missing values", () => {
    expect(toIso(null)).toBeNull();
    expect(toIso(undefined)).toBeNull();
    expect(toIso("")).toBeNull();
  });

  it("returns null for unparsable values instead of throwing", () => {
    expect(toIso("not a date")).toBeNull();
    expect(toIso("0000-00-00 00:00:00")).toBeNull();
  });
});

describe("toMysqlDate", () => {
  it("renders an ISO timestamp as a MySQL DATETIME literal", () => {
    expect(toMysqlDate(new Date("2024-01-02T03:04:05.678Z"))).toBe("2024-01-02 03:04:05");
    expect(toMysqlDate(new Date("2024-12-31T23:59:59.999Z"))).toBe("2024-12-31 23:59:59");
  });

  it("round-trips through toIso", () => {
    const iso = "2024-06-15T12:34:56.789Z";
    expect(toIso(toMysqlDate(new Date(iso)))).toBe("2024-06-15T12:34:56.000Z");
  });
});

describe("migrations", () => {
  it("has at least one migration with a non-empty, unique id", () => {
    expect(migrations.length).toBeGreaterThan(0);
    for (const migration of migrations) {
      expect(migration.id.length).toBeGreaterThan(0);
      expect(migration.id.trim()).toBe(migration.id);
    }
    const ids = migrations.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("is ordered by id so appends stay append-only", () => {
    const ids = migrations.map((m) => m.id);
    expect(ids).toEqual([...ids].sort());
  });

  it("every migration has non-empty SQL statements", () => {
    for (const migration of migrations) {
      expect(migration.statements.length).toBeGreaterThan(0);
      for (const statement of migration.statements) {
        expect(typeof statement).toBe("string");
        expect(statement.trim().length).toBeGreaterThan(0);
      }
    }
  });

  const sql = migrations.flatMap((m) => m.statements).join("\n");
  for (const table of EXPECTED_TABLES) {
    it("creates the " + table + " table", () => {
      expect(sql).toContain("CREATE TABLE IF NOT EXISTS " + table + " (");
    });
  }

  it("declares exactly the ten planned tables", () => {
    const created = [...sql.matchAll(/CREATE TABLE IF NOT EXISTS ([a-z_]+)/g)].map((m) => m[1]);
    expect(created.sort()).toEqual([...EXPECTED_TABLES].sort());
  });

  it("ships JSON columns for the config arrays the agent consumes", () => {
    for (const column of ["allowed_directories", "blocked_commands", "shell_preference"]) {
      expect(sql).toContain(column + " JSON NOT NULL");
    }
  });
});

describe("migrations: one statement per post-core entry", () => {
  it("never bundles two DDL statements into one entry", () => {
    // The runner records an id only after every statement of an entry succeeds, so a bundled entry
    // that fails halfway can never be retried (the retry hits ER_DUP_FIELDNAME forever). 001 is the
    // shipped core schema and keeps its CREATE TABLE batch.
    const [core, ...later] = migrations;
    expect(core.id).toBe("001_core_schema");
    for (const migration of later) {
      expect(migration.id).toMatch(/^\d{3}_/);
      expect(migration.statements.length).toBe(1);
    }
  });

  it("splits the approval description, result column, and blocked-commands toggle into separate entries", () => {
    const ids = migrations.map((m) => m.id);
    expect(ids).toContain("002_approval_requests_description");
    expect(ids).toContain("003_command_history_result_json");
    expect(ids).toContain("004_workstations_blocked_commands_enabled");
    expect(ids.join(" ")).not.toContain("description_and_result");
  });

  it("appends v1.6.0 index and FK migrations after 005 in dependency order (AUD-V15-M15)", () => {
    const ids = migrations.map((m) => m.id);
    const expectedNew = [
      "006_idx_oauth_tokens_expires",
      "007_idx_oauth_tokens_client_revoked",
      "008_idx_oauth_auth_codes_expires",
      "009_idx_approval_requests_ws",
      "010_idx_command_history_permission_mode",
      "011_idx_command_history_oauth_client",
      "012_idx_workstations_default",
      "013_prune_orphan_admin_sessions",
      "014_fk_admin_sessions_user",
      "015_prune_orphan_approval_requests",
      "016_fk_approval_requests_workstation",
    ];
    for (const id of expectedNew) {
      expect(ids).toContain(id);
    }
    // Index and orphan cleanups must precede their matching FK constraints.
    expect(ids.indexOf("013_prune_orphan_admin_sessions")).toBeLessThan(ids.indexOf("014_fk_admin_sessions_user"));
    expect(ids.indexOf("009_idx_approval_requests_ws")).toBeLessThan(ids.indexOf("016_fk_approval_requests_workstation"));
    expect(ids.indexOf("015_prune_orphan_approval_requests")).toBeLessThan(
      ids.indexOf("016_fk_approval_requests_workstation"),
    );

    const byId = new Map(migrations.map((m) => [m.id, m.statements[0]]));
    expect(byId.get("014_fk_admin_sessions_user")).toContain(
      "FOREIGN KEY (user_id) REFERENCES admin_users (id) ON DELETE CASCADE",
    );
    expect(byId.get("016_fk_approval_requests_workstation")).toContain(
      "FOREIGN KEY (workstation_id) REFERENCES workstations (id) ON DELETE CASCADE",
    );
  });

  it("appends v2.2.0 flat-user, email, and per-user AI review migrations 040..043 after 039", () => {
    const ids = migrations.map((m) => m.id);
    const v22Ids = [
      "040_admin_users_email",
      "041_normalize_user_roles",
      "042_admin_users_role_default",
      "043_user_settings_ai_review",
    ];
    for (const id of v22Ids) {
      expect(ids).toContain(id);
    }
    expect(ids.indexOf("039_fk_command_history_owner")).toBeLessThan(ids.indexOf("040_admin_users_email"));
    expect(ids.indexOf("040_admin_users_email")).toBeLessThan(ids.indexOf("041_normalize_user_roles"));
    expect(ids.indexOf("041_normalize_user_roles")).toBeLessThan(ids.indexOf("042_admin_users_role_default"));
    expect(ids.indexOf("042_admin_users_role_default")).toBeLessThan(ids.indexOf("043_user_settings_ai_review"));

    const byId = new Map(migrations.map((m) => [m.id, m.statements]));
    for (const id of v22Ids) {
      expect(byId.get(id)).toHaveLength(1);
    }
    expect(byId.get("040_admin_users_email")?.[0]).toContain("ADD COLUMN email VARCHAR(255) NULL");
    expect(byId.get("040_admin_users_email")?.[0]).toContain("uq_admin_users_email");
    expect(byId.get("041_normalize_user_roles")?.[0]).toContain("SET role = 'user'");
    expect(byId.get("042_admin_users_role_default")?.[0]).toContain("DEFAULT 'user'");
    expect(byId.get("043_user_settings_ai_review")?.[0]).toContain("ADD COLUMN ai_review_json JSON NULL");
  });
});

describe("migrationLockName (AUD-V15-M15)", () => {
  it("keeps short schema names readable and uses 'default' when schema is missing", () => {
    expect(MAX_MYSQL_LOCK_NAME_LENGTH).toBe(64);
    expect(migrationLockName("ai_chat_workstation")).toBe("acw_migrate:ai_chat_workstation");
    expect(migrationLockName(null)).toBe("acw_migrate:default");
    expect(migrationLockName(undefined)).toBe("acw_migrate:default");
    expect(migrationLockName("")).toBe("acw_migrate:default");
  });

  it("bounds long and multi-byte schema names to 64 characters deterministically without prefix collisions", () => {
    const longA = "a".repeat(60) + "_alpha";
    const longB = "a".repeat(60) + "_bravo";
    const lockA = migrationLockName(longA);
    const lockB = migrationLockName(longB);

    expect(lockA.length).toBeLessThanOrEqual(MAX_MYSQL_LOCK_NAME_LENGTH);
    expect(Buffer.byteLength(lockA, "utf8")).toBeLessThanOrEqual(MAX_MYSQL_LOCK_NAME_LENGTH);
    expect(lockB.length).toBeLessThanOrEqual(MAX_MYSQL_LOCK_NAME_LENGTH);
    expect(lockA).toBe(migrationLockName(longA));
    expect(lockA).not.toBe(lockB);

    const unicodeLock = migrationLockName("schema_日本語_".repeat(6));
    expect(unicodeLock.length).toBeLessThanOrEqual(MAX_MYSQL_LOCK_NAME_LENGTH);
    expect(Buffer.byteLength(unicodeLock, "utf8")).toBeLessThanOrEqual(MAX_MYSQL_LOCK_NAME_LENGTH);
  });
});

describe("database pool options (AUD-L09, AUD-V15-M15)", () => {
  it("falls back to the documented default for empty, zero and invalid sizes", () => {
    expect(DEFAULT_DB_POOL_SIZE).toBe(10);
    expect(DEFAULT_DB_QUEUE_LIMIT).toBe(100);
    expect(DEFAULT_DB_CONNECT_TIMEOUT_MS).toBe(10_000);
    for (const raw of [undefined, "", "   ", "0", "-5", "many"]) {
      expect(parsePoolSize(raw)).toBe(DEFAULT_DB_POOL_SIZE);
    }
  });

  it("honours a configured size, bounds queue/connect timeouts, keeps UTC options and omits ssl by default", () => {
    expect(parsePoolSize("25")).toBe(25);
    expect(parsePoolSize(" 7 ")).toBe(7);
    expect(parsePoolSize("12.9")).toBe(12);
    const opts = poolOptions("mysql://localhost/db", { DB_POOL_SIZE: "4" });
    expect(opts).toMatchObject({
      connectionLimit: 4,
      queueLimit: 100,
      connectTimeout: 10_000,
      timezone: "Z",
      dateStrings: true,
      waitForConnections: true,
    });
    expect("ssl" in opts).toBe(false);
    expect(poolOptions("mysql://localhost/db", {}).connectionLimit).toBe(DEFAULT_DB_POOL_SIZE);
  });

  it("supports optional TLS via DB_SSL / DB_SSL_CA and defaults rejectUnauthorized to true", () => {
    expect(parseDbSslOptions({})).toBeUndefined();
    expect(parseDbSslOptions({ DB_SSL: "false", DB_SSL_CA: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----" })).toBeUndefined();
    expect(parseDbSslOptions({ DB_SSL: "0" })).toBeUndefined();

    expect(parseDbSslOptions({ DB_SSL: "true" })).toEqual({ rejectUnauthorized: true });
    expect(parseDbSslOptions({ DB_SSL: "1" })).toEqual({ rejectUnauthorized: true });
    expect(parseDbSslOptions({ DB_SSL: "true", DB_SSL_REJECT_UNAUTHORIZED: "false" })).toEqual({
      rejectUnauthorized: false,
    });
    expect(parseDbSslOptions({ DB_SSL: "true", DB_SSL_REJECT_UNAUTHORIZED: "0" })).toEqual({
      rejectUnauthorized: false,
    });
    // Non-boolean garbage fails closed to rejectUnauthorized: true.
    expect(parseDbSslOptions({ DB_SSL: "true", DB_SSL_REJECT_UNAUTHORIZED: "maybe" })).toEqual({
      rejectUnauthorized: true,
    });

    const inlinePem = "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----";
    expect(parseDbSslOptions({ DB_SSL_CA: inlinePem })).toEqual({
      rejectUnauthorized: true,
      ca: inlinePem,
    });
    const escapedInlinePem = "-----BEGIN CERTIFICATE-----\\nMIIBTEST\\n-----END CERTIFICATE-----";
    expect(parseDbSslOptions({ DB_SSL_CA: escapedInlinePem })).toEqual({
      rejectUnauthorized: true,
      ca: inlinePem,
    });

    const dir = mkdtempSync(path.join(tmpdir(), "acw-db-ssl-test-"));
    try {
      const caPath = path.join(dir, "ca.pem");
      const emptyPath = path.join(dir, "empty.pem");
      writeFileSync(caPath, inlinePem, "utf8");
      writeFileSync(emptyPath, "   \n", "utf8");

      const opts = poolOptions("mysql://localhost/db", { DB_SSL_CA: caPath });
      expect(opts.ssl).toEqual({ rejectUnauthorized: true, ca: inlinePem });
      expect(() => parseDbSslOptions({ DB_SSL_CA: path.join(dir, "missing.pem") })).toThrow(/Failed to read DB_SSL_CA/);
      expect(() => parseDbSslOptions({ DB_SSL_CA: emptyPath })).toThrow(/is empty/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("re-exports mysql2/promise types from the shared barrel", () => {
    // Compile-time pin so packages/mcp-relay can import these from @ai-chat-workstation/shared instead of a phantom mysql2 import.
    const _typeCheck: [PoolConnection | null, ResultSetHeader | null, RowDataPacket | null] = [null, null, null];
    expect(_typeCheck).toHaveLength(3);
  });
});

describe("envInt (AUD-V15-L12)", () => {
  const TEST_KEY = "ACW_TEST_ENV_INT_VAL";

  function withEnv(value: string | undefined, fn: () => void): void {
    const prev = process.env[TEST_KEY];
    try {
      if (value === undefined) delete process.env[TEST_KEY];
      else process.env[TEST_KEY] = value;
      fn();
    } finally {
      if (prev === undefined) delete process.env[TEST_KEY];
      else process.env[TEST_KEY] = prev;
    }
  }

  it("parses valid positive integers and trims surrounding whitespace", () => {
    withEnv("8120", () => expect(envInt(TEST_KEY, 3000)).toBe(8120));
    withEnv("  42\t\n", () => expect(envInt(TEST_KEY, 10)).toBe(42));
    withEnv("1", () => expect(envInt(TEST_KEY, 10)).toBe(1));
  });

  it("falls back for missing, empty, whitespace-only, non-integer, unsafe, zero and negative values", () => {
    for (const raw of [
      undefined,
      "",
      "   ",
      "\t\n",
      "0",
      "-0",
      "-1",
      "-500",
      "12.5",
      "12.0",
      "1e3",
      "0x10",
      "+10",
      "10ms",
      "NaN",
      "Infinity",
      "-Infinity",
      "99999999999999999999999",
    ]) {
      withEnv(raw, () => expect(envInt(TEST_KEY, 64)).toBe(64));
    }
  });

  it("allows 0 when fallback is 0 or opts.min allows it, and enforces opts.max", () => {
    withEnv("0", () => expect(envInt(TEST_KEY, 0)).toBe(0));
    withEnv("-0", () => expect(Object.is(envInt(TEST_KEY, 0), 0)).toBe(true));
    withEnv("-1", () => expect(envInt(TEST_KEY, 0)).toBe(0));
    withEnv("0", () => expect(envInt(TEST_KEY, 10, { min: 0 })).toBe(0));
    withEnv("-5", () => expect(envInt(TEST_KEY, 0, { min: -10, max: 10 })).toBe(-5));
    withEnv("10", () => expect(envInt(TEST_KEY, 5, { min: 1, max: 10 })).toBe(10));
    withEnv("11", () => expect(envInt(TEST_KEY, 5, { min: 1, max: 10 })).toBe(5));
  });
});

describe("shared contract pins (AUD-C07, AUD-H04)", () => {
  it("documents the full process lifecycle, not the old one-line procList shape", () => {
    const description = executeCodeToolDescription();
    expect(description).toContain(
      "procList()\n  -> { procs: [{ procId, pid, command, cwd, status, exitCode, signal, startedAt, endedAt, uptimeMs }] }",
    );
    expect(description).toContain(
      "procOutput({ procId, tailLines? })\n  -> { procId, status, exitCode, stdout, stderr, stdoutTruncated, stderrTruncated, endedAt, uptimeMs }",
    );
    expect(description).toContain("procStop({ procId, graceMs? })\n  -> { procId, stopped, stillRunning, status, exitCode }");
    expect(description).toContain("procKill({ procId, signal? })\n  -> { procId, killed, status, signal }");
    expect(description).toContain("procStart({ command, cwd?, env?, description? })");
    // The soft stop must stay documented as a soft stop: an escalation here would make the
    // procStop/procKill split meaningless for whoever reads the sandbox docs.
    expect(description).toContain("Never escalates to a hard kill");
    expect(description).toContain("Background jobs belong to your connector, not to one run");
  });

  it("bumped the relay protocol for additive sandboxTimeoutMs on hello", () => {
    // 7 added resolvedShell on hello; 8 added proc.status / proc.stop / proc.kill / config.apply;
    // 9 added mcp.* RPC methods and localMcpsDirs; 10 added expectedContentHash / contentHash
    // integrity binding on MCP execution RPCs (AUD-V20-M01); 11 added per-workstation security
    // built-in toggles on AgentConfig; 12 adds optional sandboxTimeoutMs on hello.
    expect(RELAY_PROTOCOL_VERSION).toBe(12);
    expect(MIN_SANDBOX_TIMEOUT_MS).toBe(1_000);
    expect(DEFAULT_SANDBOX_TIMEOUT_MS).toBe(60_000);
    expect(MAX_SANDBOX_TIMEOUT_MS).toBe(1_800_000);
  });

  it("pins the global skill store quotas and the SKILL.md leaf rule", () => {
    expect(MAX_GLOBAL_SKILLS).toBe(200);
    expect(MAX_GLOBAL_SKILLS_TOTAL_BYTES).toBe(64 * 1024 * 1024);
    for (const relPath of ["SKILL.md", "skill.md", "SKILL.md/nested.md"]) {
      expect(isSkillManifestPath(relPath)).toBe(true);
    }
    for (const relPath of ["docs/SKILL.md", "SKILL.md.bak", "", "SKILL\u0000.md"]) {
      expect(isSkillManifestPath(relPath)).toBe(false);
    }
  });
});

describe("sandbox tool surface", () => {
  it("exposes exactly the 19 documented tool names", () => {
    expect([...SANDBOX_TOOL_NAMES]).toEqual([...EXPECTED_TOOL_NAMES]);
    expect(SANDBOX_TOOL_NAMES.length).toBe(19);
    expect(new Set(SANDBOX_TOOL_NAMES).size).toBe(19);
  });

  it("renders every tool into the execute_code description", () => {
    const description = executeCodeToolDescription();
    for (const name of SANDBOX_TOOL_NAMES) {
      expect(description).toContain("tools." + name + "(");
    }
  });

  it("keeps the sandbox isolation rules in the description", () => {
    const description = executeCodeToolDescription();
    expect(description).toContain("QuickJS");
    expect(description).toContain("blocked-command policy");
  });
});

describe("AI review policy contract (v1.5.0)", () => {
  it("defaults to a silent policy that rejects every hard concern", () => {
    expect(DEFAULT_AI_REVIEW_POLICY.allowedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.deniedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.escalateRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.maxAutoApproveRisk).toBe("medium");
    expect(DEFAULT_AI_REVIEW_POLICY.minApproveProbability).toBe(0.6);
    expect(DEFAULT_AI_REVIEW_POLICY.customInstructions).toBe("");
  });

  it("sends the seven hard concerns to reject and only ambiguous_intent to a human", () => {
    // The key order is part of the contract: the console matrix and the admin schema both iterate it.
    expect(Object.keys(DEFAULT_AI_REVIEW_POLICY.concernActions)).toEqual([
      "scope_escape",
      "destructive",
      "exfiltration",
      "persistence_privilege",
      "blocked_command",
      "prompt_injection",
      "resource_abuse",
      "ambiguous_intent",
    ]);
    for (const [concern, action] of Object.entries(DEFAULT_AI_REVIEW_POLICY.concernActions)) {
      expect(action).toBe(concern === "ambiguous_intent" ? "escalate" : "reject");
    }
  });

  it("publishes the limits the normaliser, the zod schema and the console all share", () => {
    expect(AI_REVIEW_POLICY_LIMITS).toEqual({
      maxRules: 50,
      maxRuleChars: 300,
      maxCustomInstructionsChars: 2_000,
      minProbability: 0.6,
      maxProbability: 0.99,
      defaultProbability: 0.6,
    });
    expect(DEFAULT_AI_REVIEW_POLICY.minApproveProbability).toBe(AI_REVIEW_POLICY_LIMITS.defaultProbability);
  });
});

describe("normalizeAiReviewPolicy (untrusted stored row)", () => {
  it("returns the defaults for every kind of non-policy input", () => {
    for (const raw of [undefined, null, "", "policy", 7, true, [], [1, 2], () => 1, Symbol("policy")]) {
      expect(normalizeAiReviewPolicy(raw)).toEqual(DEFAULT_AI_REVIEW_POLICY);
    }
  });

  it("hands back a fresh object and fresh arrays, never the shared defaults", () => {
    const first = normalizeAiReviewPolicy(undefined);
    const second = normalizeAiReviewPolicy({ allowedRules: ["x"] });
    expect(first).not.toBe(DEFAULT_AI_REVIEW_POLICY);
    expect(first.allowedRules).not.toBe(DEFAULT_AI_REVIEW_POLICY.allowedRules);
    expect(first.concernActions).not.toBe(DEFAULT_AI_REVIEW_POLICY.concernActions);
    expect(second.allowedRules).not.toBe(first.allowedRules);
    // One caller mutating a result must not rewrite the default for every later request.
    first.allowedRules.push("leak");
    first.concernActions.scope_escape = "escalate";
    first.customInstructions = "leak";
    expect(DEFAULT_AI_REVIEW_POLICY.allowedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.concernActions.scope_escape).toBe("reject");
    expect(DEFAULT_AI_REVIEW_POLICY.customInstructions).toBe("");
  });

  it("does not mutate the input it was handed", () => {
    const raw = { allowedRules: ["  a  "], maxAutoApproveRisk: "nope", concernActions: { scope_escape: "allow" } };
    const snapshot = JSON.stringify(raw);
    normalizeAiReviewPolicy(raw);
    expect(JSON.stringify(raw)).toBe(snapshot);
  });

  it("clamps minApproveProbability into 0.60..0.99 (including legacy 0.5) and rejects anything that is not a real number", () => {
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0.5 }).minApproveProbability).toBe(0.6);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0.4 }).minApproveProbability).toBe(0.6);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0 }).minApproveProbability).toBe(0.6);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0.6 }).minApproveProbability).toBe(0.6);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 5 }).minApproveProbability).toBe(0.99);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0.75 }).minApproveProbability).toBe(0.75);
    expect(normalizeAiReviewPolicy({ minApproveProbability: 0.99 }).minApproveProbability).toBe(0.99);
    // A numeric string is a different intention, so it degrades to the default instead of being coerced.
    for (const raw of ["0.7", Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, null, true, {}]) {
      expect(normalizeAiReviewPolicy({ minApproveProbability: raw }).minApproveProbability).toBe(0.6);
    }
  });

  it("keeps only low and medium risk levels and degrades legacy high/critical to medium (AUD-V15-L05)", () => {
    for (const risk of ["low", "medium"] as const) {
      expect(normalizeAiReviewPolicy({ maxAutoApproveRisk: risk }).maxAutoApproveRisk).toBe(risk);
    }
    // Neither "high" nor "critical" can ever be auto-approved under fail-closed rules.
    for (const raw of ["high", "critical", "HIGH", "", null, 3]) {
      expect(normalizeAiReviewPolicy({ maxAutoApproveRisk: raw }).maxAutoApproveRisk).toBe("medium");
    }
  });

  it("trims rules, drops empty and non-string entries, then cuts to the shared limits", () => {
    const normalized = normalizeAiReviewPolicy({
      allowedRules: ["  keep me  ", "", "   ", 7, null, "x".repeat(400)],
      deniedRules: "not-an-array",
    });
    expect(normalized.allowedRules).toHaveLength(2);
    expect(normalized.allowedRules[0]).toBe("keep me");
    expect(normalized.allowedRules[1]).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxRuleChars);
    expect(normalized.deniedRules).toEqual([]);
    expect(normalized.escalateRules).toEqual([]);
    const many = Array.from({ length: 120 }, (_, index) => "rule-" + index);
    const escalate = normalizeAiReviewPolicy({ escalateRules: many }).escalateRules;
    expect(escalate).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxRules);
    expect(escalate[0]).toBe("rule-0");
  });

  it("cuts custom instructions without trimming the operator's own whitespace", () => {
    const normalized = normalizeAiReviewPolicy({ customInstructions: "  \n" + "a".repeat(3_000) });
    expect(normalized.customInstructions).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars);
    expect(normalized.customInstructions.startsWith("  \n")).toBe(true);
    for (const raw of [null, 12, {}, ["a"]]) {
      expect(normalizeAiReviewPolicy({ customInstructions: raw }).customInstructions).toBe("");
    }
  });

  it("keeps exactly the eight concerns, degrades legacy allow to defaults, and drops unknown keys (AUD-V15-L05)", () => {
    const normalized = normalizeAiReviewPolicy({
      concernActions: {
        scope_escape: "allow",
        ambiguous_intent: "allow",
        exfiltration: "escalate",
        destructive: "explode",
        made_up: "reject",
      },
    });
    expect(Object.keys(normalized.concernActions)).toEqual(Object.keys(DEFAULT_AI_REVIEW_POLICY.concernActions));
    // Legacy "allow" degrades safely to each concern's default ("reject" for hard, "escalate" for ambiguous_intent).
    expect(normalized.concernActions.scope_escape).toBe("reject");
    expect(normalized.concernActions.ambiguous_intent).toBe("escalate");
    expect(normalized.concernActions.exfiltration).toBe("escalate");
    expect(normalized.concernActions.destructive).toBe("reject");
    expect(normalized.concernActions).not.toHaveProperty("made_up");
  });

  it("leaves a fully valid stored policy untouched", () => {
    const stored = {
      allowedRules: ["ls the repo"],
      deniedRules: ["rm -rf /"],
      escalateRules: ["git push"],
      maxAutoApproveRisk: "low" as const,
      minApproveProbability: 0.8,
      customInstructions: "Be strict about scope.",
      concernActions: { ...DEFAULT_AI_REVIEW_POLICY.concernActions, exfiltration: "escalate" as const },
    };
    expect(normalizeAiReviewPolicy(stored)).toEqual(stored);
  });
});

describe("internal path builders (v2.1.0)", () => {
  it("reaches every relay route through the shared constant", () => {
    expect(RELAY_INTERNAL_PATHS.workstationProcesses("ws-1")).toBe("/internal/workstations/ws-1/processes");
    expect(RELAY_INTERNAL_PATHS.workstationProcessStatus("ws-1", "p-1")).toBe("/internal/workstations/ws-1/processes/p-1");
    expect(RELAY_INTERNAL_PATHS.workstationProcessStop("ws-1", "p-1")).toBe(
      "/internal/workstations/ws-1/processes/p-1/stop",
    );
    expect(RELAY_INTERNAL_PATHS.workstationProcessKill("ws-1", "p-1")).toBe(
      "/internal/workstations/ws-1/processes/p-1/kill",
    );
    expect(RELAY_INTERNAL_PATHS.userGlobalSkills("u-1")).toBe("/internal/users/u-1/skills/global");
    expect(RELAY_INTERNAL_PATHS.userGlobalSkill("u-1", "pdf-tools")).toBe("/internal/users/u-1/skills/global/pdf-tools");
    expect(RELAY_INTERNAL_PATHS.userGlobalMcps("u-1")).toBe("/internal/users/u-1/mcps/global");
    expect(RELAY_INTERNAL_PATHS.userGlobalMcp("u-1", "local-db")).toBe("/internal/users/u-1/mcps/global/local-db");
    expect(RELAY_INTERNAL_PATHS.settingsInvalidate).toBe("/internal/settings/invalidate");
    expect(RELAY_INTERNAL_PATHS.aiReviewStatus).toBe("/internal/settings/ai-review-status");
  });
});

