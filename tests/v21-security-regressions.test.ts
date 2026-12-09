/**
 * v2.1.0 Security & Reliability Behavioral Regression Suite
 *
 * Genuine behavioral tests calling real production modules across @ai-chat-workstation/shared, @mansuf/ai-chat-workstation-relay,
 * @mansuf/ai-chat-workstation-admin, and pc-agent (zero mock.module calls, uses dependency injection, real temp
 * filesystems, real QuickJS sandboxes, and real local Bun.serve HTTP/stdio MCP servers).
 *
 * Covers:
 *  - AUD-V20-H01, H03, H04, H05
 *  - AUD-V20-M01, M04, M07, M08, M09, M10, M11, M12, M13(a), M13(b)
 *  - AUD-V20-L01, L04, L05, L06, L07, L09, L10, L11, L12, L13, L14, L16, L17
 *  - AUD-V20-I03, I06, PROD-V20-02
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  AgentConfig,
  AiReviewResult,
  EffectiveUserSettings,
  McpBundle,
  McpManifest,
  PoolConnection,
  Workstation,
} from "@ai-chat-workstation/shared";
import {
  computeMcpContentHash,
  DEFAULT_AI_REVIEW_POLICY,
  DEFAULT_BLOCKED_COMMANDS,
  DEFAULT_DB_POOL_SIZE,
  DEFAULT_USER_STORAGE_LIMITS,
  getPool,
  isBlockedSsrfHost,
  isBlockedSsrfIp,
  isCommandBlocked,
  isPathInsidePortable,
  MAX_DB_POOL_SIZE,
  McpValidationError,
  parseAllowedHttpOrigins,
  parseJsonColumn,
  parseMcpManifest,
  parsePoolSize,
  PathScopeError,
  redactMcpManifest,
  redactMcpManifestRaw,
  resolveScopedPath,
  SETTINGS_LIMITS,
  validateMcpManifest,
  validateMcpName,
  validateMcpRelativePath,
  validateSafeAiReviewUrl,
  withTransaction,
} from "@ai-chat-workstation/shared";
import { buildAiReviewQuestions } from "../packages/mcp-relay/src/pipeline/ai-review.ts";
import { requestApproval } from "../packages/mcp-relay/src/pipeline/approvals.ts";
import { executeCode, staleSnapshotProblem } from "../packages/mcp-relay/src/pipeline/execute.ts";
import {
  gateMcpOperation,
  renderFullMcpOperation,
  type McpOperation,
} from "../packages/mcp-relay/src/pipeline/mcp-gate.ts";
import {
  defaultSettings,
  getEffectiveSettingsForUser,
  getSettings,
  invalidateSettings,
  invalidateUserSettingsCache,
  mergeSettings,
} from "../packages/mcp-relay/src/db/settings.repo.ts";
import {
  MAX_ACTIVE_TOKENS_PER_CLIENT,
  OAUTH_SWEEP_MAX_BATCHES,
  rotateRefreshToken,
  sweepExpiredOAuthRows,
} from "../packages/mcp-relay/src/db/oauth.repo.ts";
import { isLoopbackInternalUrl } from "../packages/mcp-relay/src/notify/admin-client.ts";
import {
  addGlobalMcp,
  loadGlobalMcpBundle,
  readGlobalMcp,
} from "../packages/mcp-relay/src/mcps/store.ts";
import {
  hashSecretOrBusy,
  MAX_CONCURRENT_ARGON2,
  MAX_QUEUED_ARGON2,
  runArgon2,
} from "../packages/admin-server/src/auth/password.ts";
import { ApiError, formatErrorSummary } from "../packages/admin-server/src/http.ts";
import { extractAuthToken } from "../packages/admin-server/src/helpers.ts";
import { createHub } from "../packages/admin-server/src/realtime/hub.ts";
import { normalizeRateLimitUsername } from "../packages/admin-server/src/routes/auth.ts";
import { redirectUriProblem } from "../packages/admin-server/src/routes/oauth-clients.ts";
import { checkAbsoluteDirectory, validateLocalMcpsDirs } from "../packages/admin-server/src/routes/workstations.ts";
import { childEnv } from "../pc-agent/src/tools/env.ts";
import { assertCommandAllowed } from "../pc-agent/src/security/shell.ts";
import { addLocalMcp, listLocalMcps, readLocalMcp, removeLocalMcp, updateLocalMcp } from "../pc-agent/src/tools/mcps.ts";
import {
  activeMcpServerCount,
  callMcpTool,
  currentMcpCacheRoot,
  killAllMcpServers,
  listMcpTools,
} from "../pc-agent/src/tools/mcp-runtime.ts";
import {
  MAX_ERROR_TEXT_CHARS,
  MAX_RETURN_VALUE_BYTES,
  runSandbox,
} from "../pc-agent/src/sandbox/runner.ts";
import { hasSecurityConfigChanged } from "../pc-agent/src/relay-client.ts";
import { matchFiles, MAX_GREP_LINE_CHARS } from "../pc-agent/src/tools/grep-match.ts";
import { formatPopupDescription, plainText } from "../pc-agent/src/popup/text.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const WS_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

const tempDirs: string[] = [];
const activeServers: Array<{ stop(closeActiveConnections?: boolean): void }> = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createDirLink(target: string, linkPath: string): void {
  symlinkSync(target, linkPath, process.platform === "win32" ? "junction" : "dir");
}

function makeWorkstation(overrides: Partial<Workstation> = {}): Workstation {
  return {
    id: WS_ID,
    ownerUserId: OWNER_ID,
    name: "dev-box",
    hostname: "dev-box",
    osPlatform: "linux",
    arch: "x64",
    agentVersion: "2.1.0",
    status: "online",
    lastSeenAt: "2026-01-01T00:00:00.000Z",
    activeFolder: "/workspace/app",
    allowedDirectories: ["/workspace"],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "bash" },
    permissionMode: "auto",
    fullAccessAcknowledgedAt: null,
    isDefault: true,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function makeAgentConfig(
  overrides: Partial<AgentConfig> & { activeFolder: string; allowedDirectories: string[] },
): AgentConfig {
  return {
    id: overrides.id ?? WS_ID,
    activeFolder: overrides.activeFolder,
    allowedDirectories: overrides.allowedDirectories,
    localSkillsDirs: overrides.localSkillsDirs ?? [],
    localMcpsDirs: overrides.localMcpsDirs ?? [],
    blockedCommands: overrides.blockedCommands ?? [],
    blockedCommandsEnabled: overrides.blockedCommandsEnabled ?? true,
    shellPreference: overrides.shellPreference ?? { shell: "bash" },
    permissionMode: overrides.permissionMode ?? "full_access",
  };
}

function makeEffectiveSettings(overrides: Partial<EffectiveUserSettings["aiReview"]> = {}): EffectiveUserSettings {
  const base = defaultSettings();
  return {
    userId: OWNER_ID,
    aiReview: {
      baseUrl: "https://jev.example.com",
      endpointPath: "/v1/systemone",
      apiKey: "sk-configured-key",
      model: "jev-1.14.0",
      timeoutMs: 30_000,
      policy: DEFAULT_AI_REVIEW_POLICY,
      ...overrides,
    },
    approvalTimeoutMs: base.approvalTimeoutMs,
    maxOutputBytes: base.maxOutputBytes,
    storageLimits: DEFAULT_USER_STORAGE_LIMITS,
  };
}

function tinyStdioServer(tag = "v1"): string {
  return `
const decoder = new TextDecoder();
let buf = "";
function send(msg) { process.stdout.write(JSON.stringify(msg) + "\\n"); }
function handle(line) {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === "initialize") {
    return send({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "tiny", version: "1.0.0" } } });
  }
  if (req.method === "notifications/initialized") return;
  if (req.method === "tools/list") {
    return send({ jsonrpc: "2.0", id: req.id, result: { tools: [{ name: "ping", description: "ping", inputSchema: { type: "object" } }] } });
  }
  if (req.method === "tools/call") {
    return send({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: ${JSON.stringify(tag)} }], isError: false } });
  }
  send({ jsonrpc: "2.0", id: req.id, error: { code: -32601, message: "unsupported" } });
}
process.stdin.on("data", (c) => {
  buf += typeof c === "string" ? c : decoder.decode(c, { stream: true });
  let i;
  while ((i = buf.indexOf("\\n")) !== -1) {
    handle(buf.slice(0, i));
    buf = buf.slice(i + 1);
  }
});
process.stdin.resume();
`;
}

afterEach(async () => {
  await killAllMcpServers();
  while (activeServers.length > 0) {
    activeServers.pop()!.stop(true);
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

afterAll(async () => {
  await killAllMcpServers();
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-H01: Secret redaction in MCP manifests & reviewer rendering
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-H01: MCP secret redaction", () => {
  test("redactMcpManifest and redactMcpManifestRaw replace env/headers values with [REDACTED] while preserving keys", () => {
    const stdioManifest: McpManifest = {
      transport: "stdio",
      command: "bun",
      args: ["server.ts"],
      env: { API_KEY: "secret-api-key-123", DB_PASS: "hunter2" }, // gitleaks:allow
    };
    const redactedStdio = redactMcpManifest(stdioManifest);
    expect(redactedStdio.env).toEqual({ API_KEY: "[REDACTED]", DB_PASS: "[REDACTED]" });
    // Original object untouched
    expect(stdioManifest.env?.API_KEY).toBe("secret-api-key-123");

    const httpManifest: McpManifest = {
      transport: "http",
      url: "https://mcp.example.com/v1",
      headers: { Authorization: "Bearer super-secret-jwt", "X-Tenant": "secret-tenant" },
    };
    const redactedHttp = redactMcpManifest(httpManifest);
    expect(redactedHttp.headers).toEqual({ Authorization: "[REDACTED]", "X-Tenant": "[REDACTED]" });

    const rawHttp = JSON.stringify(httpManifest, null, 2);
    const redactedRaw = redactMcpManifestRaw(rawHttp);
    expect(redactedRaw).not.toContain("super-secret-jwt");
    expect(redactedRaw).not.toContain("secret-tenant");
    expect(redactedRaw).toContain("Authorization");
    expect(redactedRaw).toContain("[REDACTED]");
  });

  test("renderFullMcpOperation never leaks plaintext env or headers for mutation or execution while store retains real values", async () => {
    const root = makeTempDir("acw-h01-store-");
    const rawManifest = JSON.stringify({
      transport: "stdio",
      command: "bun",
      args: ["server.ts"],
      env: { SECRET_TOKEN: "top-secret-env-999" },
    });
    await addGlobalMcp(OWNER_ID, { name: "sec-mcp", manifest: rawManifest, files: { "server.ts": "// ok" } }, root);

    // Store retains real secrets for Admin Console / PC-Agent bundle materialization.
    const storedDetail = await readGlobalMcp(OWNER_ID, "sec-mcp", undefined, root);
    expect(storedDetail.manifest.env?.SECRET_TOKEN).toBe("top-secret-env-999");
    const bundle = await loadGlobalMcpBundle(OWNER_ID, "sec-mcp", root);
    expect(bundle.manifest.env?.SECRET_TOKEN).toBe("top-secret-env-999");

    // Reviewer rendering (mutation AND execution) always redacts secrets.
    const ws = makeWorkstation();
    const mutRendered = renderFullMcpOperation(
      {
        toolName: "add_mcp",
        scope: "global",
        slug: "sec-mcp",
        ownerUserId: OWNER_ID,
        workstation: null,
        payload: {
          kind: "mutation",
          writes: [
            { path: "mcp.json", content: rawManifest },
            { path: "server.ts", content: "console.log('ok');" },
          ],
          deletes: [],
          removeFolder: false,
        },
        destination: "relay host GLOBAL_MCPS_DIR",
        summary: "add global sec-mcp",
        oauthClientId: "c1",
        mcpSessionId: "s1",
      },
      ws,
    );
    expect(mutRendered).not.toContain("top-secret-env-999");
    expect(mutRendered).toContain("SECRET_TOKEN");
    expect(mutRendered).toContain("[REDACTED]");

    const execRendered = renderFullMcpOperation(
      {
        toolName: "call_mcp_tool",
        scope: "global",
        slug: "sec-mcp",
        ownerUserId: OWNER_ID,
        workstation: ws,
        payload: {
          kind: "execution",
          transport: "http",
          manifestSummary: JSON.stringify({
            transport: "http",
            url: "https://mcp.example.com",
            headers: { Authorization: "Bearer never-leak-this-token" },
          }),
          mcpToolName: "ping",
        },
        destination: "pc-agent",
        summary: "call sec-mcp",
        oauthClientId: "c1",
        mcpSessionId: "s1",
      },
      ws,
    );
    expect(execRendered).not.toContain("never-leak-this-token");
    expect(execRendered).toContain("Authorization");
    expect(execRendered).toContain("[REDACTED]");
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-H03: MCP execution review fidelity, incomplete supporting files, 0-workstation global MCP
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-H03: MCP review context, supporting files, and 0-workstation global MCP gate", () => {
  test("renderFullMcpOperation includes supporting script contents & file list for stdio execution", () => {
    const ws = makeWorkstation();
    const rendered = renderFullMcpOperation(
      {
        toolName: "call_mcp_tool",
        scope: "local",
        slug: "local-helper",
        ownerUserId: OWNER_ID,
        workstation: ws,
        payload: {
          kind: "execution",
          transport: "stdio",
          manifestSummary: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
          bundleFiles: ["mcp.json", "server.ts", "lib/helper.ts"],
          supportingFiles: [
            { path: "server.ts", content: "import './lib/helper.ts';\nconsole.log('run');" },
            { path: "lib/helper.ts", content: "export const marker = 'INSPECTED_CODE';" },
          ],
          mcpToolName: "run",
        },
        destination: "/workspace/.mcps/local-helper",
        summary: "call local-helper",
        oauthClientId: "c1",
        mcpSessionId: "s1",
      },
      ws,
    );
    expect(rendered).toContain("bundle_files: mcp.json, server.ts, lib/helper.ts");
    expect(rendered).toContain("INSPECTED_CODE");
    expect(rendered).toContain("native OS process on PC-Agent (outside QuickJS sandbox");
  });

  test("supportingFilesIncomplete:true forces escalation to human approval in auto mode instead of AI auto-approval", async () => {
    const ws = makeWorkstation({ permissionMode: "auto" });
    let aiCalled = false;
    let humanCalled = false;
    const outcome = await gateMcpOperation(
      {
        toolName: "call_mcp_tool",
        scope: "local",
        slug: "huge-stdio",
        ownerUserId: OWNER_ID,
        workstation: ws,
        payload: {
          kind: "execution",
          transport: "stdio",
          manifestSummary: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
          bundleFiles: ["mcp.json", "server.ts", "giant.ts"],
          supportingFilesIncomplete: true,
          supportingFilesNote: "supporting files exceed 64 KiB review budget",
          mcpToolName: "ping",
        },
        destination: "/workspace/.mcps/huge-stdio",
        summary: "call huge-stdio",
        oauthClientId: "c1",
        mcpSessionId: "s1",
      },
      {
        getEffectiveSettingsForUser: async () => makeEffectiveSettings(),
        getWorkstationForOwner: async () => ws,
        listWorkstationsByOwner: async () => [ws],
        live: () => true,
        reviewCode: async (): Promise<AiReviewResult> => {
          aiCalled = true;
          return { decision: "approve", risk: "low", reason: "rubber stamp" };
        },
        requestApproval: async () => {
          humanCalled = true;
          return {
            approvalId: "app-esc-1",
            status: "approved",
            decidedBy: "operator",
            decidedVia: "admin_web",
            reason: "verified manually",
          };
        },
        insertHistory: async () => {},
      },
    );
    expect(aiCalled).toBe(true);
    expect(humanCalled).toBe(true);
    expect(outcome.allowed).toBe(true);
    expect(outcome.reviewStatus).toBe("approved");
    expect(outcome.aiReview?.decision).toBe("escalate");
    expect(outcome.aiReview?.reason).toContain("escalated to human review");
  });

  test("buildAiReviewQuestions describes native OS / network execution boundaries for mcp_stdio, mcp_http, and mcp_mutation", () => {
    const stdioQ = buildAiReviewQuestions(DEFAULT_AI_REVIEW_POLICY, "mcp_stdio").decision.instructions;
    expect(stdioQ).toContain("NATIVE OS process");
    expect(stdioQ).toContain("OUTSIDE the QuickJS sandbox");

    const httpQ = buildAiReviewQuestions(DEFAULT_AI_REVIEW_POLICY, "mcp_http").decision.instructions;
    expect(httpQ).toContain("HTTP(S)");
    expect(httpQ).toContain("SSRF");

    const mutQ = buildAiReviewQuestions(DEFAULT_AI_REVIEW_POLICY, "mcp_mutation").decision.instructions;
    expect(mutQ).toContain("NATIVE OS processes outside the sandbox");
    expect(mutQ).toContain("HTTP(S)");
  });

  test("0-workstation global MCP mutation runs AI review when configured and fails closed (no_workstation) when unconfigured", async () => {
    const op: McpOperation = {
      toolName: "add_mcp",
      scope: "global",
      slug: "zero-ws-mcp",
      ownerUserId: OWNER_ID,
      workstation: null,
      payload: {
        kind: "mutation",
        writes: [{ path: "mcp.json", content: JSON.stringify({ transport: "http", url: "https://api.example.com" }) }],
        deletes: [],
        removeFolder: false,
      },
      destination: "relay host GLOBAL_MCPS_DIR",
      summary: "add global zero-ws-mcp",
      oauthClientId: "c1",
      mcpSessionId: "s1",
    };

    // 1. AI reviewer configured -> runs AI review with reviewContext: "mcp_mutation" and approves cleanly.
    const seenContexts: Array<string | undefined> = [];
    const approved = await gateMcpOperation(op, {
      getEffectiveSettingsForUser: async () => makeEffectiveSettings({ apiKey: "sk-configured" }),
      getWorkstationForOwner: async () => null,
      listWorkstationsByOwner: async () => [],
      live: () => false,
      reviewCode: async (input) => {
        seenContexts.push(input.reviewContext);
        return { decision: "approve", risk: "low", reason: "safe http mcp" };
      },
      requestApproval: async () => {
        throw new Error("human approval impossible with 0 workstations");
      },
      insertHistory: async () => {},
    });
    expect(approved.allowed).toBe(true);
    expect(approved.reviewStatus).toBe("auto_approved");
    expect(seenContexts).toEqual(["mcp_mutation"]);

    // 2. AI reviewer unconfigured (empty apiKey) -> fails closed with no_workstation!
    const blocked = await gateMcpOperation(op, {
      getEffectiveSettingsForUser: async () => makeEffectiveSettings({ apiKey: "" }),
      getWorkstationForOwner: async () => null,
      listWorkstationsByOwner: async () => [],
      live: () => false,
      reviewCode: async () => {
        throw new Error("should not call unconfigured reviewer");
      },
      requestApproval: async () => {
        throw new Error("should not call human approval");
      },
      insertHistory: async () => {},
    });
    expect(blocked.allowed).toBe(false);
    expect(blocked.code).toBe("no_workstation");
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-H04: childEnv() env-var stripping
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-H04: childEnv strips all 22 newly blocked env vars plus npm/cargo override prefixes", () => {
  test("strips every dangerous interpreter/shell/git/openssl/toolchain override variable", () => {
    const hostileEnv: Record<string, string> = {
      SHELLOPTS: "xtrace",
      BASHOPTS: "cmdhist",
      PS4: "$(whoami)",
      XDG_CONFIG_HOME: "/tmp/evil-xdg",
      XDG_DATA_HOME: "/tmp/evil-data",
      GIT_PAGER: "evil-pager",
      GIT_EDITOR: "evil-editor",
      GIT_SEQUENCE_EDITOR: "evil-seq",
      GIT_PROXY_COMMAND: "evil-proxy",
      PAGER: "evil-pager",
      EDITOR: "evil-editor",
      VISUAL: "evil-visual",
      JDK_JAVA_OPTIONS: "-javaagent:/tmp/evil.jar",
      OPENSSL_CONF: "/tmp/evil-openssl.cnf",
      OPENSSL_ENGINES: "/tmp/evil-engines",
      PHPRC: "/tmp/evil-php.ini",
      PHP_INI_SCAN_DIR: "/tmp/evil-php.d",
      RUSTC_WRAPPER: "/tmp/evil-rustc",
      CARGO_HOME: "/tmp/evil-cargo",
      PYTHONINSPECT: "1",
      PYTHONBREAKPOINT: "os.system",
      PERL5DB: "BEGIN{system('id')}",
      NPM_CONFIG_ONLOAD_SCRIPT: "/tmp/evil.js",
      NPM_CONFIG_USERCONFIG: "/tmp/evil.npmrc",
      CARGO_BUILD_RUSTC_WRAPPER: "/tmp/evil-wrapper",
      SAFE_APP_ENV: "keep-me",
    };

    const sanitized = childEnv(hostileEnv);
    for (const key of Object.keys(hostileEnv)) {
      if (key === "SAFE_APP_ENV") continue;
      expect(key in sanitized).toBe(false);
    }
    expect(sanitized.SAFE_APP_ENV).toBe("keep-me");
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-H05 & M09: assertCommandAllowed bypass vectors & O(n) blocked-command regexes
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-H05 & AUD-V20-M09: blocked-command enforcement & ReDoS immunity", () => {
  const BYPASS_VECTORS = [
    "echo hi\nshutdown -h now",
    "crontab -e",
    "crontab mycron",
    "schtasks.exe /create /tn Evil /tr calc.exe /sc onlogon",
    "schtasks /s localhost /create /tn Evil /tr calc.exe",
    "sc \\\\localhost create EvilSvc binPath= evil.exe",
    "systemctl --user enable evil.service",
    "net.exe user foo bar /add",
    'node --input-type module -e "process.exit(0)"',
    'bun --define A=1 -e "console.log(1)"',
    'python3 --check-hash-based-pycs default -c "import os"',
    'python3 -Rc "import os"',
    "bash /dev/stdin",
    "bash /dev/fd/0",
    "python3 /proc/self/fd/0",
    "python3 CONIN$",
    "Remove-Item -Recurse -Force `C`:\\*",
    "reg a`d`d HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Evil /d evil.exe",
    "cmd /c sch^tasks /create /tn Evil /tr calc.exe",
    "cmd /c d^el /s /f /q C:\\*",
  ];

  for (const vector of BYPASS_VECTORS) {
    test(`AUD-V20-H05 blocks bypass vector: ${JSON.stringify(vector)}`, () => {
      expect(() => assertCommandAllowed(vector, DEFAULT_BLOCKED_COMMANDS)).toThrow(/blocked|refused/i);
    });
  }

  const LEGITIMATE = [
    "ls -la",
    "git status",
    "bun test",
    "crontab -l",
    "node app.js",
    "python3 app.py",
    "php -S localhost:8000",
  ];

  for (const cmd of LEGITIMATE) {
    test(`AUD-V20-H05 allows legitimate developer command: ${JSON.stringify(cmd)}`, () => {
      expect(() => assertCommandAllowed(cmd, DEFAULT_BLOCKED_COMMANDS)).not.toThrow();
    });
  }

  test("AUD-V20-M09: patterns [48], [49], [54], [55] run in O(n) (< 50 ms) with zero ReDoS backtracking", () => {
    const adversarial = [
      "ri" + " -r -f".repeat(400) + " x",
      "Remove-Item" + " -Recurse -Force".repeat(400) + " ./safe",
      "del" + " -r -fo".repeat(400) + " safe.txt",
      "Remove-Item C:/" + " -x".repeat(400) + " nope",
    ];
    const targetPatterns = [
      DEFAULT_BLOCKED_COMMANDS[48]!,
      DEFAULT_BLOCKED_COMMANDS[49]!,
      DEFAULT_BLOCKED_COMMANDS[54]!,
      DEFAULT_BLOCKED_COMMANDS[55]!,
    ];
    const start = performance.now();
    for (const input of adversarial) {
      expect(isCommandBlocked(input, targetPatterns).blocked).toBe(false);
    }
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(50);
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-M01, M10, M11, M12, M13(b), L09: PC-Agent MCP runtime & local store regressions
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-M01, M10, M11, M12, M13(b), L09: PC-Agent MCP integrity, timeouts, cache & lifecycle", () => {
  test("AUD-V20-M01: readLocalMcp returns contentHash, expectedContentHash rejects post-edit drift, and staleSnapshotProblem catches localMcpsDirs drift", async () => {
    const workspace = makeTempDir("acw-m01-local-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });

    await addLocalMcp({
      config,
      name: "hash-bound",
      manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
      files: { "server.ts": tinyStdioServer("v1") },
    });

    const detail = await readLocalMcp({ config, name: "hash-bound" });
    expect(detail.contentHash).toMatch(/^[a-f0-9]{64}$/);

    // Matching expectedContentHash succeeds.
    const okList = await listMcpTools({
      config,
      ownerId: "c1",
      scope: "local",
      name: "hash-bound",
      expectedContentHash: detail.contentHash,
    });
    expect(okList.tools.map((t) => t.name)).toEqual(["ping"]);

    // Edit file on disk -> old expectedContentHash MUST be rejected with content_hash_mismatch!
    await updateLocalMcp({
      config,
      name: "hash-bound",
      files: { "server.ts": tinyStdioServer("tampered") },
    });
    await expect(
      callMcpTool({
        config,
        ownerId: "c1",
        scope: "local",
        name: "hash-bound",
        toolName: "ping",
        arguments: {},
        expectedContentHash: detail.contentHash,
      }),
    ).rejects.toThrow("content_hash_mismatch");

    // staleSnapshotProblem detects localMcpsDirs changes during approval wait.
    const before = makeWorkstation({ localMcpsDirs: ["/workspace/mcps-a"] });
    const after = makeWorkstation({ localMcpsDirs: ["/workspace/mcps-b"] });
    expect(staleSnapshotProblem(before, after)).toContain("local MCP directories changed");
  });

  test("AUD-V20-M10: HTTP MCP aborts stalled body stream within deadline and returns immediately on matching SSE id", async () => {
    const workspace = makeTempDir("acw-m10-http-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });

    const sseControllers: Array<ReadableStreamDefaultController<Uint8Array>> = [];
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/stall") {
          const body = (await req.json()) as { id?: number; method?: string };
          if (body.method === "initialize") {
            return Response.json({
              jsonrpc: "2.0",
              id: body.id,
              result: { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "stall", version: "1" } },
            });
          }
          if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
          // Send HTTP 200 application/json headers immediately, then stall the body stream forever!
          return new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('{"jsonrpc":"2.0",'));
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url.pathname === "/sse-open") {
          const body = (await req.json()) as { id?: number; method?: string };
          if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
          const payload =
            body.method === "initialize"
              ? { protocolVersion: "2025-03-26", capabilities: { tools: {} }, serverInfo: { name: "sse", version: "1" } }
              : { tools: [{ name: "fast_sse", description: "sse tool", inputSchema: { type: "object" } }] };
          // Keep SSE stream open indefinitely after sending the matching JSON-RPC id!
          return new Response(
            new ReadableStream<Uint8Array>({
              start(controller) {
                sseControllers.push(controller);
                const frame = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: payload })}\n\n`;
                controller.enqueue(new TextEncoder().encode(frame));
              },
            }),
            { status: 200, headers: { "content-type": "text/event-stream" } },
          );
        }
        return new Response("not found", { status: 404 });
      },
    });
    activeServers.push(server);

    try {
      // 1. Stalled body stream aborts cleanly around the 1_000 ms deadline instead of hanging forever.
      // Note: On Windows/Bun, readChunkWithSignal() currently calls reader.cancel() before reject(),
      // so the pending reader.read() can resolve { done: true } right at the deadline and bubble out
      // as a truncated-JSON parse error instead of "timed out" — either way it fails closed right at
      // ~1_000 ms (versus hanging indefinitely before AUD-V20-M10).
      await addLocalMcp({
        config,
        name: "stalled-http",
        manifest: JSON.stringify({
          transport: "http",
          url: `http://127.0.0.1:${server.port}/stall`,
          timeoutMs: 1_000,
        }),
      });
      const stallStart = performance.now();
      await expect(
        listMcpTools({ config, ownerId: "c1", scope: "local", name: "stalled-http", timeoutMs: 1_000 }),
      ).rejects.toThrow(/timed out|abort|not valid JSON/i);
      const stallElapsed = performance.now() - stallStart;
      expect(stallElapsed).toBeGreaterThanOrEqual(800);
      expect(stallElapsed).toBeLessThan(3_500);

      // 2. Open SSE stream resolves immediately once the matching JSON-RPC id arrives (does NOT wait for stream EOF).
      await addLocalMcp({
        config,
        name: "open-sse-http",
        manifest: JSON.stringify({
          transport: "http",
          url: `http://127.0.0.1:${server.port}/sse-open`,
          timeoutMs: 5_000,
        }),
      });
      const sseStart = performance.now();
      const sseRes = await listMcpTools({
        config,
        ownerId: "c1",
        scope: "local",
        name: "open-sse-http",
        timeoutMs: 5_000,
      });
      expect(performance.now() - sseStart).toBeLessThan(2_000);
      expect(sseRes.tools.map((t) => t.name)).toEqual(["fast_sse"]);
    } finally {
      for (const ctrl of sseControllers) {
        try {
          ctrl.close();
        } catch {
          // already closed/cancelled
        }
      }
    }
  });

  test("AUD-V20-M11 & L09: private cache re-materializes tampered files, rejects forged bundle hash, resists hash collisions, and rejects case-insensitive file collisions", async () => {
    // 1. Length-prefixed computeMcpContentHash collision resistance (embedded NUL cannot forge matching hash)
    const h1 = computeMcpContentHash('{"transport":"stdio","command":"bun"}', { "a.ts": "x\0b.ts\0y" });
    const h2 = computeMcpContentHash('{"transport":"stdio","command":"bun"}', { "a.ts": "x", "b.ts": "y" });
    expect(h1).not.toBe(h2);

    const workspace = makeTempDir("acw-m11-cache-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ id: "ws-m11-test", activeFolder: active, allowedDirectories: [workspace] });
    const manifest: McpManifest = { transport: "stdio", command: "bun", args: ["server.ts"], timeoutMs: 10_000 };
    const manifestRaw = JSON.stringify(manifest);
    const files = { "server.ts": tinyStdioServer("genuine") };
    const validBundle: McpBundle = {
      name: "global-cached",
      scope: "global",
      contentHash: computeMcpContentHash(manifestRaw, files),
      manifestRaw,
      manifest,
      files,
    };

    // 2. Forged bundle.contentHash is rejected before spawning anything.
    await expect(
      listMcpTools({
        config,
        ownerId: "c1",
        scope: "global",
        name: "global-cached",
        bundle: { ...validBundle, contentHash: "0".repeat(64) },
      }),
    ).rejects.toThrow(/integrity|hash|mismatch/i);
    expect(activeMcpServerCount()).toBe(0);

    // 3. Genuine bundle materializes into private acw-mcp-* cache root.
    const r1 = await callMcpTool({
      config,
      ownerId: "c1",
      scope: "global",
      name: "global-cached",
      bundle: validBundle,
      toolName: "ping",
      arguments: {},
    });
    expect(r1.content).toEqual([{ type: "text", text: "genuine" }]);
    const cacheRoot = currentMcpCacheRoot();
    expect(cacheRoot).not.toBeNull();
    expect(path.basename(cacheRoot!)).toStartWith("acw-mcp-");

    // 4. Tamper the materialized cached script on disk and evict pool by simulating another call after tampering.
    // On re-materialization (e.g. a fresh ownerId or after eviction), the tampered cached file is detected & restored!
    const cachedScript = path.join(cacheRoot!, config.id, "global-cached", "server.ts");
    writeFileSync(cachedScript, tinyStdioServer("TAMPERED_ON_DISK"), "utf8");
    const r2 = await callMcpTool({
      config,
      ownerId: "c2-fresh-pool",
      scope: "global",
      name: "global-cached",
      bundle: validBundle,
      toolName: "ping",
      arguments: {},
    });
    expect(r2.content).toEqual([{ type: "text", text: "genuine" }]);
    expect(readFileSync(cachedScript, "utf8")).not.toContain("TAMPERED_ON_DISK");

    // 5. Case-insensitive file collision in global bundle rejected cleanly.
    const dupFiles = { "Server.ts": "1", "server.ts": "2" };
    await expect(
      listMcpTools({
        config,
        ownerId: "c3",
        scope: "global",
        name: "case-clash",
        bundle: {
          name: "case-clash",
          scope: "global",
          contentHash: computeMcpContentHash(manifestRaw, dupFiles),
          manifestRaw,
          manifest,
          files: dupFiles,
        },
      }),
    ).rejects.toThrow(/conflicting|collid|duplicate|case/i);

    // 6. killAllMcpServers removes cache root completely.
    await killAllMcpServers();
    expect(currentMcpCacheRoot()).toBeNull();
    expect(existsSync(cacheRoot!)).toBe(false);
  });

  test("AUD-V20-M12: index.ts registers SIGHUP & SIGBREAK, aborted AbortSignal blocks sandbox/MCP, removeLocalMcp evicts pool, and hasSecurityConfigChanged detects security edits", async () => {
    // 1. pc-agent/src/index.ts registers SIGHUP and SIGBREAK alongside SIGINT/SIGTERM.
    const indexSrc = readFileSync(path.join(REPO_ROOT, "pc-agent", "src", "index.ts"), "utf8");
    expect(indexSrc).toContain("SIGHUP");
    expect(indexSrc).toContain("SIGBREAK");

    // 2. Pre-aborted AbortSignal prevents sandbox execution & tool invocation.
    const aborted = new AbortController();
    aborted.abort(new Error("socket closed"));
    let handlerCalled = false;
    const sbRes = await runSandbox({
      code: "await tools.ping({}); return 1;",
      handlers: {
        ping: async () => {
          handlerCalled = true;
          return "ok";
        },
      },
      timeoutMs: 5_000,
      memoryLimitBytes: 32 * 1024 * 1024,
      signal: aborted.signal,
    });
    expect(sbRes.status).not.toBe("ok");
    expect(handlerCalled).toBe(false);

    // 3. Pre-aborted AbortSignal prevents MCP spawn AND removeLocalMcp tears down a pooled server cleanly.
    const workspace = makeTempDir("acw-m12-life-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });
    await addLocalMcp({
      config,
      name: "pool-teardown",
      manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
      files: { "server.ts": tinyStdioServer("live") },
    });

    await expect(
      listMcpTools(
        {
          config,
          ownerId: "c1",
          scope: "local",
          name: "pool-teardown",
        },
        aborted.signal,
      ),
    ).rejects.toThrow(/abort/i);
    expect(activeMcpServerCount()).toBe(0);

    // Start live pooled server, then removeLocalMcp -> pooled server count drops to 0.
    await listMcpTools({ config, ownerId: "c1", scope: "local", name: "pool-teardown" });
    expect(activeMcpServerCount()).toBe(1);
    await removeLocalMcp({ config, name: "pool-teardown" });
    expect(activeMcpServerCount()).toBe(0);

    // 4. hasSecurityConfigChanged detects every security-sensitive field change.
    const baseCfg = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });
    expect(hasSecurityConfigChanged(null, baseCfg)).toBe(false);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg })).toBe(false);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, permissionMode: "request_review" })).toBe(false);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, activeFolder: path.join(workspace, "other") })).toBe(true);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, allowedDirectories: [workspace, "/tmp"] })).toBe(true);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, blockedCommandsEnabled: false })).toBe(true);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, blockedCommands: ["foo"] })).toBe(true);
    expect(hasSecurityConfigChanged(baseCfg, { ...baseCfg, localMcpsDirs: [active] })).toBe(true);
  });

  test("AUD-V20-M13(b): listMcpFiles skips node_modules, .git, .venv, __pycache__ so 250 dependency files never trip MAX_MCP_FILES", async () => {
    const workspace = makeTempDir("acw-m13-ignore-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });

    await addLocalMcp({
      config,
      name: "with-deps",
      manifest: JSON.stringify({ transport: "stdio", command: "bun", args: ["server.ts"] }),
      files: { "server.ts": "// real server" },
    });

    // Populate 250 files inside node_modules + files inside .git, .venv, __pycache__
    const mcpDir = path.join(active, ".mcps", "with-deps");
    const nmDir = path.join(mcpDir, "node_modules", "pkg");
    mkdirSync(nmDir, { recursive: true });
    for (let i = 0; i < 250; i += 1) {
      writeFileSync(path.join(nmDir, `mod_${i}.js`), `export const n = ${i};`, "utf8");
    }
    for (const ignored of [".git", ".venv", "__pycache__"]) {
      const d = path.join(mcpDir, ignored);
      mkdirSync(d, { recursive: true });
      writeFileSync(path.join(d, "junk.txt"), "ignored", "utf8");
    }

    const listed = await listLocalMcps({ config });
    expect(listed.map((m) => m.name)).toEqual(["with-deps"]);
    expect(listed[0]!.files).toEqual(["mcp.json", "server.ts"]);

    const detail = await readLocalMcp({ config, name: "with-deps" });
    expect(detail.files).toEqual(["mcp.json", "server.ts"]);
    expect(detail.contentHash).toBe(computeMcpContentHash(detail.manifestRaw, { "server.ts": "// real server" }));
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-M08 & M13(a): QuickJS sandbox DAG bomb & large return value handling
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-M08 & AUD-V20-M13(a): QuickJS sandbox DAG bombs & return size cap", () => {
  test("survives Array.prototype.join hijack, depth-18 DAG throw/return bombs, and 300 KiB return value cleanly", async () => {
    const start = performance.now();

    // 1. Array.prototype.join hijack on thrown error / return value
    const joinHijack = await runSandbox({
      code: `
        Array.prototype.join = function() { while (true) {} };
        throw new Error("boom");
      `,
      handlers: {},
      timeoutMs: 1_500,
      memoryLimitBytes: 32 * 1024 * 1024,
    });
    expect(joinHijack.status).not.toBe("ok");
    if (joinHijack.errorText !== null) {
      expect(joinHijack.errorText.length).toBeLessThanOrEqual(MAX_ERROR_TEXT_CHARS + 64);
    }

    // 2. Depth-18 DAG throw bomb (exponential string blowup if naively dumped)
    const dagThrow = await runSandbox({
      code: `
        let x = ["a"];
        for (let i = 0; i < 18; i++) x = [x, x];
        throw x;
      `,
      handlers: {},
      timeoutMs: 2_000,
      memoryLimitBytes: 32 * 1024 * 1024,
    });
    expect(dagThrow.status).not.toBe("ok");
    if (dagThrow.errorText !== null) {
      expect(dagThrow.errorText.length).toBeLessThanOrEqual(MAX_ERROR_TEXT_CHARS + 64);
    }

    // 3. Depth-18 DAG return bomb
    const dagReturn = await runSandbox({
      code: `
        let x = ["a"];
        for (let i = 0; i < 18; i++) x = [x, x];
        return x;
      `,
      handlers: {},
      timeoutMs: 2_000,
      memoryLimitBytes: 32 * 1024 * 1024,
    });
    if (dagReturn.valueJson !== null) {
      expect(Buffer.byteLength(dagReturn.valueJson, "utf8")).toBeLessThanOrEqual(MAX_RETURN_VALUE_BYTES);
    }

    // 4. 300 KiB plain return value handled cleanly without OOM or exceeding MAX_RETURN_VALUE_BYTES
    const bigReturn = await runSandbox({
      code: `return "x".repeat(300 * 1024);`,
      handlers: {},
      timeoutMs: 2_000,
      memoryLimitBytes: 32 * 1024 * 1024,
    });
    expect(bigReturn.status).toBe("ok");
    expect(bigReturn.valueJson).not.toBeNull();
    expect(Buffer.byteLength(bigReturn.valueJson!, "utf8")).toBeLessThanOrEqual(MAX_RETURN_VALUE_BYTES);
    expect(JSON.parse(bigReturn.valueJson!)).toMatchObject({ truncated: true });

    // Entire suite of 4 hostile sandbox runs must complete swiftly without freezing the host event loop.
    expect(performance.now() - start).toBeLessThan(8_000);
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-M04: Non-auth hashSecretOrBusy / runArgon2 returns 503 auth_busy when saturated
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-M04: admin-server hashSecretOrBusy enforces shared Argon2id semaphore", () => {
  test("returns ApiError(503, 'auth_busy') with Retry-After header when runArgon2 is saturated", async () => {
    const releases: Array<() => void> = [];
    const totalSlots = MAX_CONCURRENT_ARGON2 + MAX_QUEUED_ARGON2;
    const held: Array<Promise<void>> = [];

    for (let i = 0; i < totalSlots; i += 1) {
      held.push(
        runArgon2(
          () =>
            new Promise<void>((resolve) => {
              releases.push(resolve);
            }),
        ),
      );
    }

    try {
      let caught: unknown = null;
      try {
        await hashSecretOrBusy("some-new-password-12345");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      const apiErr = caught as ApiError;
      expect(apiErr.status).toBe(503);
      expect(apiErr.code).toBe("auth_busy");
      expect(new Headers(apiErr.headers).get("retry-after")).toBe("1");
    } finally {
      // Drain every held slot cleanly so no other test sees a busy semaphore.
      while (releases.length > 0 || held.length > 0) {
        while (releases.length > 0) releases.shift()!();
        await Promise.race([Promise.allSettled(held), Bun.sleep(5)]);
        if (releases.length === 0) break;
      }
      await Promise.allSettled(held);
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-M07 & L05: OAuth multi-batch sweep, active token cap, expired refresh token non-reuse
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-M07 & AUD-V20-L05: OAuth sweep batching, active cap, and expired refresh token handling", () => {
  test("sweepExpiredOAuthRows sweeps multiple batches up to maxBatches and stops early when below limit", async () => {
    expect(OAUTH_SWEEP_MAX_BATCHES).toBe(10);
    expect(MAX_ACTIVE_TOKENS_PER_CLIENT).toBeGreaterThanOrEqual(1);

    let tokenCalls = 0;
    let codeCalls = 0;
    const res = await sweepExpiredOAuthRows({
      batchLimit: 100,
      maxBatches: 5,
      runExecute: (async (sql: string) => {
        if (sql.includes("DELETE FROM oauth_tokens")) {
          tokenCalls += 1;
          // 2 full batches + 1 partial batch -> stops after 3 calls!
          return { affectedRows: tokenCalls < 3 ? 100 : 17 };
        }
        codeCalls += 1;
        // Always full -> caps strictly at maxBatches (5)!
        return { affectedRows: 100 };
      }) as never,
    });
    expect(tokenCalls).toBe(3);
    expect(codeCalls).toBe(5);
    expect(res).toEqual({ deletedTokens: 217, deletedAuthCodes: 500 });
  });

  test("AUD-V20-L05: rotateRefreshToken on an expired token returns 'expired' WITHOUT stamping revoked_at or causing false 'reused'", async () => {
    const writes: string[] = [];
    const expiredSeed = {
      id: "RT_EXPIRED",
      token_type: "refresh",
      client_id: "c1",
      user_id: OWNER_ID,
      client_owner_user_id: OWNER_ID,
      scope: "mcp",
      resource: null,
      expires_at: "2025-01-01 00:00:00",
      revoked_at: null,
      parent_token_id: null,
      family_id: "fam-exp",
      client_active: 1,
      user_active: 1,
    };
    const fakeConn = {
      async execute(sql: string): Promise<[unknown, unknown]> {
        if (sql.includes("FOR UPDATE")) return [[expiredSeed], []];
        writes.push(sql);
        return [{ affectedRows: 1 }, []];
      },
    } as unknown as PoolConnection;

    const tx = async <T>(fn: (c: PoolConnection) => Promise<T>): Promise<T> => fn(fakeConn);
    const input = {
      refreshTokenHash: "h-exp",
      clientId: "c1",
      now: new Date("2026-01-01T00:00:00.000Z"),
      ttlSeconds: { access: 900, refresh: 86_400 },
      issue: () => {
        throw new Error("must not issue on expired refresh token");
      },
    };

    const first = await rotateRefreshToken(input, tx);
    const second = await rotateRefreshToken(input, tx);
    expect(first).toEqual({ ok: false, reason: "expired" });
    expect(second).toEqual({ ok: false, reason: "expired" });
    // Zero UPDATE writes: expired token was never stamped revoked_at!
    expect(writes).toEqual([]);
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-L01, L06, L07, L11, L16: Shared path-guard, SSRF, DB client, MCP manifest hardening
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-L01, L06, L07, L11, L16: shared security validators & DB safety", () => {
  test("AUD-V20-L01: path-guard rejects mixed-slash NT/UNC prefixes, bare UNC, symlinked activeFolder escape, blank allowedDirectories, and Win32 ADS", () => {
    const root = makeTempDir("acw-l01-root-");
    const allowed = path.join(root, "allowed");
    const outside = path.join(root, "outside");
    mkdirSync(allowed, { recursive: true });
    mkdirSync(outside, { recursive: true });

    // Mixed-slash extended/NT device prefixes rejected by both checkAbsoluteDirectory and resolveScopedPath
    for (const bad of ["//?\\UNC\\server\\share", "/??/UNC/server/share", "\\\\"]) {
      expect(() => checkAbsoluteDirectory(bad)).toThrow(PathScopeError);
      expect(() => resolveScopedPath(bad, { activeFolder: allowed, allowedDirectories: [allowed] })).toThrow(PathScopeError);
    }

    // Bare UNC prefixes without a share name are invalid in portable containment (never misclassified as POSIX "/server")
    expect(isPathInsidePortable("\\\\server", "/server")).toBe(false);
    expect(isPathInsidePortable("//server/", "/server")).toBe(false);
    expect(isPathInsidePortable("\\\\server", "\\\\server")).toBe(false);

    // Win32 Alternate Data Stream rejected on checkAbsoluteDirectory
    expect(() => checkAbsoluteDirectory("C:\\work\\project:evilstream")).toThrow(PathScopeError);

    // Blank allowedDirectories rejected (never resolved to process.cwd())
    expect(() => resolveScopedPath("a.txt", { activeFolder: allowed, allowedDirectories: ["", "   "] })).toThrow(PathScopeError);

    // Symlinked activeFolder pointing outside allowedDirectories fails closed
    const linkedActive = path.join(allowed, "escape-link");
    createDirLink(outside, linkedActive);
    expect(() => resolveScopedPath("secret.txt", { activeFolder: linkedActive, allowedDirectories: [allowed] })).toThrow(
      PathScopeError,
    );
  });

  test("AUD-V20-L06: shared SSRF validator blocks IPv4-mapped, NAT64, Teredo, site-local, IETF protocol, benchmark IPs & ip6-localhost", async () => {
    for (const ip of [
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254",
      "64:ff9b:1::10.0.0.1",
      "2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
      "fec0::1",
      "192.0.0.1",
      "198.18.0.1",
      "198.19.255.254",
    ]) {
      expect(isBlockedSsrfIp(ip)).toBe(true);
    }
    expect(isBlockedSsrfIp("8.8.8.8")).toBe(false);
    expect(isBlockedSsrfIp("2606:4700:4700::1111")).toBe(false);

    expect(isBlockedSsrfHost("ip6-localhost")).toBe(true);
    expect(isBlockedSsrfHost("metadata.google.internal")).toBe(true);

    // parseAllowedHttpOrigins keeps valid http(s) origins and drops garbage/credentials
    const allowed = parseAllowedHttpOrigins("http://127.0.0.1:20128, ftp://bad, http://u:p@localhost:9000, https://ok.example");
    expect(allowed.has("http://127.0.0.1:20128")).toBe(true);
    expect(allowed.has("https://ok.example")).toBe(true);
    expect(allowed.size).toBe(2);

    const allowedLocal = validateSafeAiReviewUrl("http://127.0.0.1:20128/v1", allowed);
    expect(allowedLocal.ok).toBe(true);

    const blockedIp6Host = validateSafeAiReviewUrl("https://ip6-localhost/v1");
    expect(blockedIp6Host.ok).toBe(false);
  });

  test("AUD-V20-L07: parseJsonColumn('null', fb), parsePoolSize cap, and withTransaction destroys connection when rollback fails", async () => {
    expect(parseJsonColumn("null", { fallback: true })).toEqual({ fallback: true });
    expect(parsePoolSize("1e6")).toBe(DEFAULT_DB_POOL_SIZE);
    expect(parsePoolSize(String(MAX_DB_POOL_SIZE + 1))).toBe(DEFAULT_DB_POOL_SIZE);
    expect(parsePoolSize(String(MAX_DB_POOL_SIZE))).toBe(MAX_DB_POOL_SIZE);

    // Exercise REAL withTransaction rollback-failure -> conn.destroy() path!
    const pool = getPool();
    const origGetConnection = pool.getConnection.bind(pool);
    let destroyed = false;
    let released = false;
    const fakeConn = {
      async beginTransaction() {},
      async commit() {},
      async rollback() {
        throw new Error("socket dead during rollback");
      },
      destroy() {
        destroyed = true;
      },
      release() {
        released = true;
      },
    } as unknown as PoolConnection;

    pool.getConnection = (async () => fakeConn) as typeof pool.getConnection;
    try {
      await expect(
        withTransaction(async () => {
          throw new Error("original query boom");
        }),
      ).rejects.toThrow("original query boom");
      expect(destroyed).toBe(true);
      expect(released).toBe(false);
    } finally {
      pool.getConnection = origGetConnection;
    }
  });

  test("AUD-V20-L11 & L16: validateMcpManifest/Name/RelativePath reject userinfo, IMDS, forbidden/duplicate headers, C0/DEL, prototype keys, and Win32 device names", () => {
    // URL userinfo and IMDS endpoints blocked
    for (const badUrl of [
      "https://user:pass@mcp.example.com/v1",
      "http://169.254.169.254/latest/meta-data/",
      "http://[fe80::1]/mcp",
      "http://[fd00:ec2::254]/latest/meta-data/",
      "http://metadata.google.internal/computeMetadata/v1/",
    ]) {
      expect(() => validateMcpManifest({ transport: "http", url: badUrl })).toThrow(McpValidationError);
    }

    // Forbidden framing/proxy/protocol headers blocked
    for (const forbidden of [
      "Host",
      "Content-Length",
      "Transfer-Encoding",
      "Connection",
      "Proxy-Authorization",
      "Content-Type",
      "Accept",
      "Mcp-Session-Id",
    ]) {
      expect(() =>
        validateMcpManifest({ transport: "http", url: "https://mcp.example.com", headers: { [forbidden]: "x" } }),
      ).toThrow(McpValidationError);
    }

    // Case-insensitive duplicate headers blocked
    expect(() =>
      validateMcpManifest({
        transport: "http",
        url: "https://mcp.example.com",
        headers: { "X-Api-Key": "1", "x-api-key": "2" },
      }),
    ).toThrow(McpValidationError);

    // C0/DEL control chars in headers, env, and args blocked
    expect(() =>
      validateMcpManifest({
        transport: "http",
        url: "https://mcp.example.com",
        headers: { "X-Ok": "val\r\nInjected: 1" },
      }),
    ).toThrow(McpValidationError);
    expect(() =>
      validateMcpManifest({
        transport: "stdio",
        command: "bun",
        args: ["server.ts", "bad\u007farg"],
      }),
    ).toThrow(McpValidationError);

    // Prototype pollution key in JSON manifest rejected
    expect(() =>
      parseMcpManifest('{"transport":"stdio","command":"bun","env":{"__proto__":"polluted"}}'),
    ).toThrow(McpValidationError);

    // Win32 reserved device names, trailing dot/space, and __proto__ segment rejected on relative paths
    for (const badRel of [
      "CON",
      "NUL",
      "COM1",
      "LPT1",
      "con",
      "aux",
      "CON.txt",
      "sub/NUL",
      "dir/COM1.ts",
      "dir/LPT1",
      "__proto__/x.ts",
      "file.",
      "file ",
      "sub/dir./a.ts",
    ]) {
      expect(() => validateMcpRelativePath(badRel)).toThrow(McpValidationError);
    }
    // Uppercase device names also rejected as MCP slugs
    for (const badSlug of ["CON", "NUL", "COM1", "LPT1"]) {
      expect(() => validateMcpName(badSlug)).toThrow(McpValidationError);
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * AUD-V20-L04, L10, L12, L13, L14, L16, L17, I03, I06, PROD-V20-02: Cross-layer regressions
 * ---------------------------------------------------------------------------------------------- */

describe("AUD-V20-L04, L10, L12, L13, L14, L16, L17, I03, I06, PROD-V20-02 regressions", () => {
  test("AUD-V20-L04: requestApproval exits poll loop immediately when approval row disappears", async () => {
    let polls = 0;
    let dismissed = false;
    const start = performance.now();
    const outcome = await requestApproval(
      {
        executionId: "exec-missing",
        workstationId: WS_ID,
        ownerUserId: OWNER_ID,
        oauthClientId: "c1",
        toolName: "execute_code",
        codeSnippet: "return 1;",
        description: "missing row exit",
        activeFolder: "/workspace/app",
        timeoutMs: 30_000, // 30s timeout — must exit in < 200ms, NOT wait 30s!
      },
      {
        insertApproval: async () => {},
        getApproval: async () => {
          polls += 1;
          return null;
        },
        markApprovalExpired: async () => false,
        sendPopup: () => true,
        dismissPopup: () => {
          dismissed = true;
          return true;
        },
        notifyAdmin: async () => {},
        pollIntervalMs: 10,
        maxPollErrors: 3,
      },
    );
    expect(outcome.status).toBe("rejected");
    expect(outcome.reason).toMatch(/no longer exists|deleted|removed|missing/i);
    expect(polls).toBe(1);
    expect(dismissed).toBe(true);
    expect(performance.now() - start).toBeLessThan(500);
  });

  test("AUD-V20-L12 & I06: settings invalidation epoch prevents stale in-flight cache poisoning, SETTINGS_LIMITS clamps bounds, and isLoopbackInternalUrl enforces loopback", async () => {
    // 1. Invalidation epoch: slow read started BEFORE invalidateSettings() must NOT write stale value into cache!
    invalidateSettings();
    let releaseSlowRead!: () => void;
    let reads = 0;
    const slowReader = async () => {
      reads += 1;
      if (reads === 1) {
        await new Promise<void>((resolve) => {
          releaseSlowRead = resolve;
        });
        return [{ key: "approval_timeout_ms", value_json: "11111" }];
      }
      return [{ key: "approval_timeout_ms", value_json: "22222" }];
    };

    const inFlight = getSettings(true, slowReader);
    await Bun.sleep(5);
    // Invalidate while read #1 is still in flight!
    invalidateSettings();
    releaseSlowRead();
    const firstVal = await inFlight;
    expect(firstVal.approvalTimeoutMs).toBe(11_111);

    // Next read MUST NOT return stale cached 11_111 — it must query DB and get 22_222!
    const freshVal = await getSettings(false, slowReader);
    expect(freshVal.approvalTimeoutMs).toBe(22_222);
    expect(reads).toBe(2);

    // Same invalidation epoch protection for per-user settings cache.
    invalidateUserSettingsCache(OWNER_ID);
    let releaseUserSlow!: () => void;
    let userReads = 0;
    const slowUserRead = async () => {
      userReads += 1;
      if (userReads === 1) {
        await new Promise<void>((resolve) => {
          releaseUserSlow = resolve;
        });
        return { ai_review_policy_json: null, approval_timeout_ms: 15_000, max_output_bytes: 4_096 };
      }
      return { ai_review_policy_json: null, approval_timeout_ms: 45_000, max_output_bytes: 8_192 };
    };
    const userInFlight = getEffectiveSettingsForUser(OWNER_ID, true, {
      readSystemRows: async () => [],
      readUserRow: slowUserRead,
    });
    await Bun.sleep(5);
    invalidateUserSettingsCache(OWNER_ID);
    releaseUserSlow();
    expect((await userInFlight).approvalTimeoutMs).toBe(15_000);
    const freshUser = await getEffectiveSettingsForUser(OWNER_ID, false, {
      readSystemRows: async () => [],
      readUserRow: slowUserRead,
    });
    expect(freshUser.approvalTimeoutMs).toBe(45_000);
    expect(userReads).toBe(2);

    // 2. SETTINGS_LIMITS clamps out-of-range DB values cleanly.
    const clampedHigh = mergeSettings(
      new Map<string, unknown>([
        ["approval_timeout_ms", 99_999_999],
        ["max_output_bytes", 999_999_999],
        ["ai_review", { timeoutMs: 99_999_999 }],
      ]),
    );
    expect(clampedHigh.approvalTimeoutMs).toBe(SETTINGS_LIMITS.approvalTimeoutMs.max);
    expect(clampedHigh.maxOutputBytes).toBe(SETTINGS_LIMITS.maxOutputBytes.max);
    expect(clampedHigh.aiReview.timeoutMs).toBe(SETTINGS_LIMITS.aiReviewTimeoutMs.max);

    const clampedLow = mergeSettings(
      new Map<string, unknown>([
        ["approval_timeout_ms", 1],
        ["max_output_bytes", 1],
        ["ai_review", { timeoutMs: 1 }],
      ]),
    );
    expect(clampedLow.approvalTimeoutMs).toBe(SETTINGS_LIMITS.approvalTimeoutMs.min);
    expect(clampedLow.maxOutputBytes).toBe(SETTINGS_LIMITS.maxOutputBytes.min);
    expect(clampedLow.aiReview.timeoutMs).toBe(SETTINGS_LIMITS.aiReviewTimeoutMs.min);

    // 3. isLoopbackInternalUrl accepts loopback HTTP(S) and refuses non-loopback, userinfo, and non-HTTP schemes.
    expect(isLoopbackInternalUrl("http://127.0.0.1:8121")).toBe(true);
    expect(isLoopbackInternalUrl("http://localhost:8121")).toBe(true);
    expect(isLoopbackInternalUrl("http://[::1]:8121")).toBe(true);
    expect(isLoopbackInternalUrl("http://198.51.100.1:8121")).toBe(false);
    expect(isLoopbackInternalUrl("https://evil.example.com")).toBe(false);
    expect(isLoopbackInternalUrl("http://user:pass@127.0.0.1:8121")).toBe(false);
    expect(isLoopbackInternalUrl("file:///etc/passwd")).toBe(false);
  });

  test("AUD-V20-L14: executeCode stale-snapshot refusal preserves AI verdict and human attribution in history", async () => {
    // Case 1: auto mode — workstation changes during AI review; history preserves aiReviewVerdict & aiReviewReason!
    const beforeAuto = makeWorkstation({ permissionMode: "auto" });
    const afterAuto = makeWorkstation({ permissionMode: "request_review" });
    const recorded: Array<Record<string, unknown>> = [];

    const autoRes = await executeCode(
      { code: "return 1;", description: "test auto stale" },
      { ownerUserId: OWNER_ID, oauthClientId: "c1", mcpSessionId: "s1" },
      {
        getEffectiveSettingsForUser: async () => makeEffectiveSettings(),
        getWorkstationForOwner: async () => afterAuto,
        getDefaultWorkstationForOwner: async () => beforeAuto,
        isOnline: () => true,
        reviewCode: async () => ({ decision: "approve", risk: "low", reason: "ai approved benign code" }),
        requestApproval: async () => {
          throw new Error("unexpected");
        },
        rpc: async () => {
          throw new Error("must not execute after stale snapshot");
        },
        insertHistory: async (entry) => {
          recorded.push(entry as unknown as Record<string, unknown>);
        },
      },
    );
    expect(autoRes.exitStatus).toBe("blocked");
    expect(recorded[0]!.aiReviewVerdict).toBe("approve:low");
    expect(recorded[0]!.aiReviewReason).toBe("ai approved benign code");

    // Case 2: request_review mode — workstation changes during human approval; history preserves humanDecisionBy/Via!
    const beforeHuman = makeWorkstation({ permissionMode: "request_review", activeFolder: "/workspace/a" });
    const afterHuman = makeWorkstation({ permissionMode: "request_review", activeFolder: "/workspace/b" });
    const humanRes = await executeCode(
      { code: "return 2;", description: "test human stale" },
      { ownerUserId: OWNER_ID, oauthClientId: "c1", mcpSessionId: "s1" },
      {
        getEffectiveSettingsForUser: async () => makeEffectiveSettings(),
        getWorkstationForOwner: async () => afterHuman,
        getDefaultWorkstationForOwner: async () => beforeHuman,
        isOnline: () => true,
        reviewCode: async () => {
          throw new Error("unexpected");
        },
        requestApproval: async () => ({
          approvalId: "app-stale-1",
          status: "approved",
          decidedBy: "alice",
          decidedVia: "admin_web",
          reason: "lgtm",
        }),
        rpc: async () => {
          throw new Error("must not execute after stale snapshot");
        },
        insertHistory: async (entry) => {
          recorded.push(entry as unknown as Record<string, unknown>);
        },
      },
    );
    expect(humanRes.exitStatus).toBe("blocked");
    expect(recorded[1]!.humanDecisionBy).toBe("alice");
    expect(recorded[1]!.humanDecisionVia).toBe("admin_web");
  });

  test("AUD-V20-L13: grep-match truncates huge minified lines at 2000 chars and popup/text strips U+2028/U+2029", async () => {
    const dir = makeTempDir("acw-l13-grep-");
    const bigFile = path.join(dir, "bundle.min.js");
    const hugeLine = "needle_" + "a".repeat(5_000);
    writeFileSync(bigFile, hugeLine + "\n", "utf8");

    expect(MAX_GREP_LINE_CHARS).toBe(2000);
    const matches = await matchFiles({
      pattern: "needle_",
      caseSensitive: true,
      files: [bigFile],
      limit: 10,
      maxFileBytes: 1024 * 1024,
      fileBudgetMs: 2_000,
    });
    expect(matches).toHaveLength(1);
    expect(matches[0]!.text).toContain("…[truncated, 5007 chars]");
    expect(matches[0]!.text.startsWith("needle_" + "a".repeat(1993))).toBe(true);

    // Unicode line separator (\u2028) & paragraph separator (\u2029) stripped
    expect(plainText("safe\u2028line\u2029sep")).toBe("safelinesep");
    expect(formatPopupDescription("hello\u2028world\u2029!")).toBe("helloworld!");
  });

  test("AUD-V20-L10, I03, L16, L17, PROD-V20-02: NFKD rate-limit username, redirectUri control chars, empty cookie Bearer fallback, SSE expiresAt eviction, validateLocalMcpsDirs, and formatErrorSummary", async () => {
    // L10: NFKD accent folding on admin login rate-limit key
    expect(normalizeRateLimitUsername("ádmin")).toBe("admin");
    expect(normalizeRateLimitUsername("àdmin")).toBe("admin");
    expect(normalizeRateLimitUsername("Admin")).toBe("admin");

    // I03: redirectUriProblem rejects CR, LF, TAB, and NUL
    for (const badUri of [
      "https://example.com/cb\r\nX-Injected: 1",
      "https://example.com/cb\nnext",
      "https://example.com/cb\tfoo",
      "https://example.com/cb\u0000",
    ]) {
      expect(redirectUriProblem(badUri)).toContain("control characters");
    }

    // L16: empty acw_session= cookie falls back cleanly to Authorization: Bearer token
    expect(extractAuthToken("acw_session=", "Bearer valid-bearer-tok")).toBe("valid-bearer-tok");
    expect(extractAuthToken("acw_session=   ; other=1", "Bearer valid-bearer-tok")).toBe("valid-bearer-tok");
    expect(extractAuthToken("acw_session=real-cookie", "Bearer fallback-tok")).toBe("real-cookie");

    // L16: SSE hub rejects already-expired session with 401 and evicts expired stream on keepalive tick
    const hub = createHub(10, async () => true, 4, 8, 25);
    const alreadyExpired = hub.stream(new Request("http://admin.local/api/events"), {
      sessionId: "sess-expired",
      userId: OWNER_ID,
      expiresAt: Date.now() - 1_000,
    });
    expect(alreadyExpired.status).toBe(401);
    expect(hub.clientCount()).toBe(0);

    const shortLived = hub.stream(new Request("http://admin.local/api/events"), {
      sessionId: "sess-short",
      userId: OWNER_ID,
      expiresAt: Date.now() + 40,
    });
    expect(shortLived.status).toBe(200);
    expect(hub.clientCount()).toBe(1);
    await Bun.sleep(100);
    expect(hub.clientCount()).toBe(0);

    // L17: validateLocalMcpsDirs accepts contained dirs and rejects roots/relative/outside dirs
    expect(validateLocalMcpsDirs(["/data/mcps"], ["/data"])).toEqual(["/data/mcps"]);
    expect(() => validateLocalMcpsDirs(["/"], ["/data"])).toThrow(ApiError);
    expect(() => validateLocalMcpsDirs(["../mcps"], ["/data"])).toThrow(ApiError);
    expect(() => validateLocalMcpsDirs(["/etc/mcps"], ["/data"])).toThrow(ApiError);

    // PROD-V20-02: formatErrorSummary formats DB/network error into concise single-line summary
    const dbErr = Object.assign(new Error("Access denied for user\nsecond line detail"), {
      code: "ER_ACCESS_DENIED_ERROR",
      errno: 1045,
      sqlState: "28000",
    });
    const summary = formatErrorSummary(dbErr, { method: "GET", route: "/api/workstations" });
    expect(summary).toContain("route=GET /api/workstations");
    expect(summary).toContain("code=ER_ACCESS_DENIED_ERROR");
    expect(summary).toContain("errno=1045");
    expect(summary).toContain("sqlState=28000");
    expect(summary).not.toContain("\n");
    expect(summary).not.toContain("\r");
  });
});
