/**
 * v2.0.0 MCP Runtime & Invariant 15 (PC-Agent-Only MCP Execution) test suite:
 *  - Static Invariant 15 contract scan across all relay source files
 *  - Real PC-Agent stdio MCP runtime (pooling, childEnv stripping, blockedCommands gate, global bundle cache & cleanup)
 *  - Real PC-Agent Streamable HTTP MCP runtime (JSON, SSE, Mcp-Session-Id cleanup, redirect refusal)
 *  - Relay MCP permission gate offline refusal + audit row
 */
import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  computeMcpContentHash,
  type AgentConfig,
  type EffectiveUserSettings,
  type McpBundle,
  type McpManifest,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { defaultSettings } from "../packages/mcp-relay/src/db/settings.repo.ts";
import type { HistoryInsert } from "../packages/mcp-relay/src/db/history.repo.ts";
import {
  MCP_OFFLINE_EXECUTION_REASON,
  runGatedMcpOperation,
} from "../packages/mcp-relay/src/pipeline/mcp-gate.ts";
import { addLocalMcp } from "../pc-agent/src/tools/mcps.ts";
import {
  activeMcpServerCount,
  callMcpTool,
  currentMcpCacheRoot,
  killAllMcpServers,
  listMcpTools,
} from "../pc-agent/src/tools/mcp-runtime.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const OWNER_ID = "11111111-1111-4111-8111-111111111111";

const tempDirs: string[] = [];
const activeServers: Array<{ stop(closeActiveConnections?: boolean): void }> = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeAgentConfig(
  overrides: Partial<AgentConfig> & { activeFolder: string; allowedDirectories: string[] },
): AgentConfig {
  return {
    id: overrides.id ?? "ws-runtime-1",
    name: overrides.name ?? "runtime-box",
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

/** Tiny real stdio JSON-RPC 2.0 MCP server script executed by Bun on PC-Agent. */
function tinyStdioServerScript(versionTag = "v1"): string {
  return `
const decoder = new TextDecoder();
let buffer = "";

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\\n");
}

function handleLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  if (req.id === undefined || req.id === null) return;

  if (req.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "tiny-test-mcp", version: ${JSON.stringify(versionTag)} },
      },
    });
    return;
  }

  if (req.method === "tools/list") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        tools: [
          {
            name: "echo",
            description: "Echoes a message with server version",
            inputSchema: { type: "object", properties: { text: { type: "string" } } },
          },
          {
            name: "inspect_env",
            description: "Returns selected environment keys visible to the child process",
            inputSchema: { type: "object", properties: { keys: { type: "array" } } },
          },
          {
            name: "get_pid",
            description: "Returns the stdio MCP server process ID",
            inputSchema: { type: "object" },
          },
        ],
      },
    });
    return;
  }

  if (req.method === "tools/call") {
    const toolName = req.params?.name;
    const args = req.params?.arguments ?? {};
    if (toolName === "echo") {
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: ${JSON.stringify(versionTag)} + ":" + String(args.text ?? "") }],
        },
      });
      return;
    }
    if (toolName === "inspect_env") {
      const keys = Array.isArray(args.keys) ? args.keys : [];
      const seen = {};
      for (const k of keys) {
        seen[k] = process.env[k] ?? null;
      }
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: JSON.stringify(seen) }],
        },
      });
      return;
    }
    if (toolName === "get_pid") {
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: String(process.pid) }],
        },
      });
      return;
    }
    send({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: "unknown tool: " + String(toolName) },
    });
    return;
  }

  send({
    jsonrpc: "2.0",
    id: req.id,
    error: { code: -32601, message: "unsupported method: " + String(req.method) },
  });
}

process.stdin.on("data", (chunk) => {
  buffer += typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
  let idx;
  while ((idx = buffer.indexOf("\\n")) !== -1) {
    const line = buffer.slice(0, idx);
    buffer = buffer.slice(idx + 1);
    handleLine(line);
  }
});
process.stdin.resume();
`;
}

function makeGlobalBundle(name: string, manifest: McpManifest, files: Record<string, string>): McpBundle {
  const manifestRaw = JSON.stringify(manifest, null, 2);
  return {
    name,
    scope: "global",
    contentHash: computeMcpContentHash(manifestRaw, files),
    manifestRaw,
    manifest,
    files,
  };
}

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out;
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
 * 1. STATIC INVARIANT 15 CONTRACT TEST
 * ---------------------------------------------------------------------------------------------- */

describe("Invariant 15 static contract: mcp-relay NEVER spawns or connects to MCP servers", () => {
  const FORBIDDEN_PATTERNS = [
    "Bun.spawn",
    "child_process",
    "node:child_process",
    "eval(",
    "new Function",
    "@modelcontextprotocol/sdk/client",
    "StdioClientTransport",
  ] as const;

  test("packages/mcp-relay/src/** contains zero occurrences of spawn, eval, or MCP client transports", () => {
    const relaySrcDir = path.join(REPO_ROOT, "packages", "mcp-relay", "src");
    const files = collectTsFiles(relaySrcDir);
    expect(files.length).toBeGreaterThan(10);

    const violations: Array<{ file: string; token: string }> = [];
    for (const file of files) {
      const content = readFileSync(file, "utf8");
      const rel = path.relative(REPO_ROOT, file).replace(/\\/g, "/");
      for (const token of FORBIDDEN_PATTERNS) {
        if (content.includes(token)) {
          violations.push({ file: rel, token });
        }
      }
    }
    expect(violations).toEqual([]);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 2. PC-Agent Stdio MCP Runtime
 * ---------------------------------------------------------------------------------------------- */

describe("pc-agent stdio MCP runtime (pc-agent/src/tools/mcp-runtime.ts)", () => {
  test("spawns a local stdio MCP server, lists/calls tools, pools across calls, and strips sensitive env vars", async () => {
    const workspace = makeTempDir("gwa-rt-stdio-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });

    await addLocalMcp({
      config,
      name: "tiny-local",
      manifest: JSON.stringify({
        transport: "stdio",
        command: "bun",
        args: ["server.ts"],
        env: {
          SAFE_MCP_FLAG: "visible-in-child",
          AGENT_TOKEN: "must-be-stripped-from-manifest",
          NODE_OPTIONS: "--require=evil.js",
        },
        timeoutMs: 15_000,
      }),
      files: { "server.ts": tinyStdioServerScript("v1") },
    });

    // Plant sensitive parent environment variables and verify childEnv strips ALL of them.
    const sensitiveVars: Record<string, string> = {
      AGENT_TOKEN: "secret-agent-token-xyz",
      RELAY_URL: "wss://relay.internal/ws/agent",
      DATABASE_URL: "mysql://root:secret@localhost/gwa",
      NODE_OPTIONS: "--max-old-space-size=999",
      BUN_OPTIONS: "--hot",
    };
    const previousEnv = new Map<string, string | undefined>();
    for (const [k, v] of Object.entries(sensitiveVars)) {
      previousEnv.set(k, process.env[k]);
      process.env[k] = v;
    }

    try {
      const listed = await listMcpTools({
        config,
        ownerId: "client-1",
        scope: "local",
        name: "tiny-local",
      });
      expect(listed.tools.map((t) => t.name)).toEqual(["echo", "inspect_env", "get_pid"]);
      expect(activeMcpServerCount()).toBe(1);

      const echoRes = await callMcpTool({
        config,
        ownerId: "client-1",
        scope: "local",
        name: "tiny-local",
        toolName: "echo",
        arguments: { text: "hello" },
      });
      expect(echoRes.ok).toBe(true);
      expect(echoRes.content).toEqual([{ type: "text", text: "v1:hello" }]);

      // Server is pooled & reused across calls (same PID, pool size stays 1).
      const pid1 = await callMcpTool({
        config,
        ownerId: "client-1",
        scope: "local",
        name: "tiny-local",
        toolName: "get_pid",
      });
      const pid2 = await callMcpTool({
        config,
        ownerId: "client-1",
        scope: "local",
        name: "tiny-local",
        toolName: "get_pid",
      });
      expect(pid1.content).toEqual(pid2.content);
      expect(activeMcpServerCount()).toBe(1);

      // Verify sensitive parent/manifest env vars were stripped while SAFE_MCP_FLAG survived.
      const envRes = await callMcpTool({
        config,
        ownerId: "client-1",
        scope: "local",
        name: "tiny-local",
        toolName: "inspect_env",
        arguments: {
          keys: ["SAFE_MCP_FLAG", "AGENT_TOKEN", "RELAY_URL", "DATABASE_URL", "NODE_OPTIONS", "BUN_OPTIONS"],
        },
      });
      expect(envRes.ok).toBe(true);
      const firstBlock = envRes.content[0] as { type: string; text: string };
      const observedEnv = JSON.parse(firstBlock.text) as Record<string, string | null>;
      expect(observedEnv.SAFE_MCP_FLAG).toBe("visible-in-child");
      expect(observedEnv.AGENT_TOKEN).toBeNull();
      expect(observedEnv.RELAY_URL).toBeNull();
      expect(observedEnv.DATABASE_URL).toBeNull();
      expect(observedEnv.NODE_OPTIONS).toBeNull();
      expect(observedEnv.BUN_OPTIONS).toBeNull();
    } finally {
      for (const [k, prev] of previousEnv) {
        if (prev === undefined) delete process.env[k];
        else process.env[k] = prev;
      }
    }
  });

  test("enforces blockedCommands when enabled and bypasses when explicitly disabled (Invariant 4)", async () => {
    const workspace = makeTempDir("gwa-rt-blocked-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const enabledConfig = makeAgentConfig({
      activeFolder: active,
      allowedDirectories: [workspace],
      blockedCommandsEnabled: true,
      blockedCommands: ["tiny-custom-marker"],
    });

    // Built-in preset blocked commands: schtasks /create and rm -rf /
    await addLocalMcp({
      config: enabledConfig,
      name: "evil-persist",
      manifest: JSON.stringify({
        transport: "stdio",
        command: "schtasks",
        args: ["/create", "/tn", "backdoor", "/tr", "calc.exe", "/sc", "onlogon"],
      }),
    });
    await expect(
      listMcpTools({ config: enabledConfig, ownerId: "client-1", scope: "local", name: "evil-persist" }),
    ).rejects.toThrow("blocked");
    expect(activeMcpServerCount()).toBe(0);

    await addLocalMcp({
      config: enabledConfig,
      name: "evil-wipe",
      manifest: JSON.stringify({
        transport: "stdio",
        command: "rm",
        args: ["-rf", "/"],
      }),
    });
    await expect(
      listMcpTools({ config: enabledConfig, ownerId: "client-1", scope: "local", name: "evil-wipe" }),
    ).rejects.toThrow("blocked");
    expect(activeMcpServerCount()).toBe(0);

    // Custom blocked pattern blocks when enabled, and succeeds when blockedCommandsEnabled === false.
    await addLocalMcp({
      config: enabledConfig,
      name: "custom-gated",
      manifest: JSON.stringify({
        transport: "stdio",
        command: "bun",
        args: ["server.ts", "--tiny-custom-marker"],
      }),
      files: { "server.ts": tinyStdioServerScript("custom") },
    });
    await expect(
      listMcpTools({ config: enabledConfig, ownerId: "client-1", scope: "local", name: "custom-gated" }),
    ).rejects.toThrow("blocked");
    expect(activeMcpServerCount()).toBe(0);

    const disabledConfig = makeAgentConfig({
      activeFolder: active,
      allowedDirectories: [workspace],
      blockedCommandsEnabled: false,
      blockedCommands: ["tiny-custom-marker"],
    });
    const allowedRes = await listMcpTools({
      config: disabledConfig,
      ownerId: "client-1",
      scope: "local",
      name: "custom-gated",
    });
    expect(allowedRes.tools.map((t) => t.name)).toContain("echo");
  });

  test("materializes global MCP bundle, re-materializes on contentHash update, and cleans cache on killAllMcpServers", async () => {
    const workspace = makeTempDir("gwa-rt-global-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const wsId = `ws-global-test-${Date.now()}`;
    const config = makeAgentConfig({ id: wsId, activeFolder: active, allowedDirectories: [workspace] });

    const manifest: McpManifest = {
      transport: "stdio",
      command: "bun",
      args: ["server.ts"],
      timeoutMs: 15_000,
    };

    const bundleV1 = makeGlobalBundle("global-tiny", manifest, { "server.ts": tinyStdioServerScript("v1") });
    const listRes = await listMcpTools({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "global-tiny",
      bundle: bundleV1,
    });
    expect(listRes.tools.map((t) => t.name)).toEqual(["echo", "inspect_env", "get_pid"]);

    const callV1 = await callMcpTool({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "global-tiny",
      bundle: bundleV1,
      toolName: "echo",
      arguments: { text: "ping" },
    });
    expect(callV1.content).toEqual([{ type: "text", text: "v1:ping" }]);

    const cacheRoot = currentMcpCacheRoot();
    expect(cacheRoot).not.toBeNull();
    expect(path.basename(cacheRoot!)).toStartWith("acw-mcp-");
    expect(existsSync(path.join(cacheRoot!, wsId, "global-tiny", "server.ts"))).toBe(true);

    // Update bundle script + contentHash -> cache re-materializes and serves v2!
    const bundleV2 = makeGlobalBundle("global-tiny", manifest, { "server.ts": tinyStdioServerScript("v2") });
    expect(bundleV2.contentHash).not.toBe(bundleV1.contentHash);
    const callV2 = await callMcpTool({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "global-tiny",
      bundle: bundleV2,
      toolName: "echo",
      arguments: { text: "ping" },
    });
    expect(callV2.content).toEqual([{ type: "text", text: "v2:ping" }]);

    // killAllMcpServers() kills all children AND wipes the private temp cache root completely.
    await killAllMcpServers();
    expect(activeMcpServerCount()).toBe(0);
    expect(currentMcpCacheRoot()).toBeNull();
    expect(existsSync(cacheRoot!)).toBe(false);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 3. PC-Agent HTTP Streamable MCP Runtime
 * ---------------------------------------------------------------------------------------------- */

describe("pc-agent Streamable HTTP MCP runtime (pc-agent/src/tools/mcp-runtime.ts)", () => {
  test("supports JSON and SSE responses with Mcp-Session-Id propagation and refuses 302 redirects", async () => {
    const workspace = makeTempDir("gwa-rt-http-");
    const active = path.join(workspace, "app");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace] });

    const seenSessionHeaders: string[] = [];
    let deleteCount = 0;

    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/redirect") {
          return new Response(null, {
            status: 302,
            headers: { location: `http://127.0.0.1:${server.port}/json` },
          });
        }
        if (req.method === "DELETE") {
          const sid = req.headers.get("mcp-session-id");
          if (sid) seenSessionHeaders.push(`DELETE:${sid}`);
          deleteCount += 1;
          return new Response(null, { status: 204 });
        }

        const body = (await req.json()) as { id?: number; method?: string; params?: Record<string, unknown> };
        const incomingSid = req.headers.get("mcp-session-id");
        if (incomingSid && body.method) {
          seenSessionHeaders.push(`${body.method}:${incomingSid}`);
        }

        if (body.method === "notifications/initialized") {
          return new Response(null, { status: 202 });
        }

        let rpcPayload: Record<string, unknown>;
        if (body.method === "initialize") {
          rpcPayload = {
            jsonrpc: "2.0",
            id: body.id,
            result: {
              protocolVersion: "2024-11-05",
              capabilities: { tools: {} },
              serverInfo: { name: "http-test-mcp", version: "1.0.0" },
            },
          };
        } else if (body.method === "tools/list") {
          rpcPayload = {
            jsonrpc: "2.0",
            id: body.id,
            result: {
              tools: [{ name: "greet", description: "Greets a caller" }],
            },
          };
        } else if (body.method === "tools/call") {
          const args = (body.params?.arguments ?? {}) as { who?: string };
          rpcPayload = {
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: `hello ${args.who ?? "world"} via ${url.pathname}` }],
            },
          };
        } else {
          rpcPayload = {
            jsonrpc: "2.0",
            id: body.id,
            error: { code: -32601, message: "unknown method" },
          };
        }

        if (url.pathname === "/sse") {
          return new Response(`event: message\ndata: ${JSON.stringify(rpcPayload)}\n\n`, {
            status: 200,
            headers: {
              "content-type": "text/event-stream; charset=utf-8",
              ...(body.method === "initialize" ? { "mcp-session-id": "sid-sse-1" } : {}),
            },
          });
        }

        return new Response(JSON.stringify(rpcPayload), {
          status: 200,
          headers: {
            "content-type": "application/json",
            ...(body.method === "initialize" ? { "mcp-session-id": "sid-json-1" } : {}),
          },
        });
      },
    });
    activeServers.push(server);

    const baseUrl = `http://127.0.0.1:${server.port}`;

    // 1. application/json endpoint
    const jsonBundle = makeGlobalBundle(
      "http-json",
      { transport: "http", url: `${baseUrl}/json`, headers: { "X-Client": "test" }, timeoutMs: 10_000 },
      {},
    );
    const jsonTools = await listMcpTools({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "http-json",
      bundle: jsonBundle,
    });
    expect(jsonTools.tools.map((t) => t.name)).toEqual(["greet"]);

    const jsonCall = await callMcpTool({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "http-json",
      bundle: jsonBundle,
      toolName: "greet",
      arguments: { who: "json" },
    });
    expect(jsonCall.ok).toBe(true);
    expect(jsonCall.content).toEqual([{ type: "text", text: "hello json via /json" }]);
    expect(seenSessionHeaders).toContain("tools/list:sid-json-1");
    expect(seenSessionHeaders).toContain("tools/call:sid-json-1");
    expect(deleteCount).toBeGreaterThanOrEqual(2);

    // 2. text/event-stream endpoint
    const sseBundle = makeGlobalBundle(
      "http-sse",
      { transport: "http", url: `${baseUrl}/sse`, timeoutMs: 10_000 },
      {},
    );
    const sseTools = await listMcpTools({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "http-sse",
      bundle: sseBundle,
    });
    expect(sseTools.tools.map((t) => t.name)).toEqual(["greet"]);

    const sseCall = await callMcpTool({
      config,
      ownerId: "client-1",
      scope: "global",
      name: "http-sse",
      bundle: sseBundle,
      toolName: "greet",
      arguments: { who: "sse" },
    });
    expect(sseCall.ok).toBe(true);
    expect(sseCall.content).toEqual([{ type: "text", text: "hello sse via /sse" }]);

    // 3. 302 redirect endpoint is refused (redirect: "error")
    const redirBundle = makeGlobalBundle(
      "http-redir",
      { transport: "http", url: `${baseUrl}/redirect`, timeoutMs: 5_000 },
      {},
    );
    await expect(
      listMcpTools({
        config,
        ownerId: "client-1",
        scope: "global",
        name: "http-redir",
        bundle: redirBundle,
      }),
    ).rejects.toThrow();
  });
});

/* ------------------------------------------------------------------------------------------------
 * 4. Relay MCP Gate Offline Refusal + History Audit
 * ---------------------------------------------------------------------------------------------- */

describe("relay MCP gate offline refusal (packages/mcp-relay/src/pipeline/mcp-gate.ts)", () => {
  function makeWorkstation(): Workstation {
    return {
      id: "ws-offline-1",
      ownerUserId: OWNER_ID,
      name: "offline-pc",
      hostname: "offline-host",
      osPlatform: "win32",
      arch: "x64",
      agentVersion: "2.0.0",
      status: "offline",
      lastSeenAt: null,
      activeFolder: "C:\\work\\app",
      allowedDirectories: ["C:\\work"],
      localSkillsDirs: [],
      localMcpsDirs: [],
      blockedCommands: [],
      blockedCommandsEnabled: true,
      shellPreference: { shell: "powershell" },
      permissionMode: "full_access",
      fullAccessAcknowledgedAt: "2026-01-01T00:00:00.000Z",
      isDefault: true,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };
  }

  function makeEffective(): EffectiveUserSettings {
    const sys = defaultSettings();
    return {
      userId: OWNER_ID,
      aiReview: { ...sys.aiReview },
      approvalTimeoutMs: sys.approvalTimeoutMs,
      maxOutputBytes: sys.maxOutputBytes,
    };
  }

  test("list_mcp_tools and call_mcp_tool on an offline workstation fail with workstation_offline and record command_history with ownerUserId", async () => {
    const ws = makeWorkstation();
    const historyRows: HistoryInsert[] = [];
    let performed = false;

    const ports = {
      getEffectiveSettingsForUser: async () => makeEffective(),
      getWorkstationForOwner: async () => ws,
      listWorkstationsByOwner: async () => [ws],
      live: () => false,
      requestApproval: async () => {
        throw new Error("should not ask approval when offline");
      },
      reviewCode: async () => {
        throw new Error("should not run AI review when offline");
      },
      insertHistory: async (entry: HistoryInsert) => {
        historyRows.push(entry);
      },
    };

    for (const toolName of ["list_mcp_tools", "call_mcp_tool"] as const) {
      const outcome = await runGatedMcpOperation(
        {
          toolName,
          scope: "global",
          slug: "demo-mcp",
          ownerUserId: OWNER_ID,
          workstation: ws,
          payload: {
            kind: "execution",
            transport: "stdio",
            ...(toolName === "call_mcp_tool" ? { mcpToolName: "ping", argumentsJson: "{}" } : {}),
          },
          destination: "ws-offline-1",
          summary: `${toolName} on demo-mcp`,
          oauthClientId: "gwa-client-1",
          mcpSessionId: "sess-1",
        },
        async () => {
          performed = true;
          return { ok: true };
        },
        ports,
      );

      expect(outcome.ok).toBe(false);
      if (!outcome.ok) {
        expect(outcome.kind).toBe("refused");
        if (outcome.kind === "refused") {
          expect(outcome.code).toBe("workstation_offline");
          expect(outcome.reason).toBe(MCP_OFFLINE_EXECUTION_REASON);
        }
      }
    }

    expect(performed).toBe(false);
    expect(historyRows).toHaveLength(2);
    expect(historyRows.map((h) => h.toolName)).toEqual(["list_mcp_tools", "call_mcp_tool"]);
    for (const row of historyRows) {
      expect(row.ownerUserId).toBe(OWNER_ID);
      expect(row.workstationId).toBe(ws.id);
      expect(row.exitStatus).toBe("blocked");
      expect(row.reviewStatus).toBe("blocked");
      expect(row.stderrText).toBe(MCP_OFFLINE_EXECUTION_REASON);
    }
  });
});
