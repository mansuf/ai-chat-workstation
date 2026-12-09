/**
 * Open-source hygiene, self-hosting peer allowlist, registration toggle, multi-client preset, and
 * PC Agent CLI safety tests.
 */
import { describe, expect, it } from "bun:test";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import {
  evaluateInternalPeer,
  isAllowedInternalPeer,
  isAllowedInternalTargetUrl,
  parseAllowedInternalPeers,
} from "../packages/shared/src/internal-api.ts";
import { DEFAULT_OAUTH_ERROR_REDIRECT_ORIGINS, parseTrustedErrorOrigins } from "../packages/mcp-relay/src/env.ts";
import { OAUTH_REDIRECT_URI_PRESETS } from "../packages/admin-web/src/helpers.ts";
import { CliArgError, parseCliArgs, parseDotEnv } from "../pc-agent/src/cli.ts";
import { resetEnvCache } from "../packages/admin-server/src/env.ts";
import { authConfig, register } from "../packages/admin-server/src/routes/auth.ts";
import type { Ctx } from "../packages/admin-server/src/http.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "..");

const SKIP_DIRS = new Set([".git", "node_modules", "dist", ".npm-stage", "coverage", "data"]);

function walkRepoFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = path.join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkRepoFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

describe("Open-source secret & personal-infrastructure hygiene", () => {
  it("contains none of the private/internal files from pre-OSS development", () => {
    for (const forbidden of [
      "credentials.md",
      "HANDOVER.md",
      "MansufMigrateServer",
      "security-audit",
      "AUDIT_AND_REVIEW_PROJECT.md",
      "IMPLEMENTATION_PLAN.md",
      "REVISION_PLAN.md",
      "deploy/scripts/deploy-laptop-b.sh",
      "deploy/scripts/harden-edge-firewall.sh",
      ".env",
      "pc-agent/.env",
    ]) {
      expect(existsSync(path.join(REPO_ROOT, forbidden))).toBe(false);
    }
  });

  it("contains zero personal hosts, private IPs, Gitea URLs, SSH keys, or live secrets across all source files", () => {
    // Patterns built cleanly so this test file itself never trips a grep for literal private strings.
    const personalDomain = "mansuf" + "\\.link";
    const forbiddenPatterns: ReadonlyArray<{ label: string; regex: RegExp }> = [
      { label: "private gitea host", regex: new RegExp("gitea\\." + personalDomain, "i") },
      { label: "private relay host", regex: new RegExp("workstation-mcp-relay\\." + personalDomain, "i") },
      { label: "private console/relay host", regex: new RegExp("acw(?:-relay)?\\." + personalDomain, "i") },
      { label: "personal domain host", regex: new RegExp("\\b[a-z0-9-]+\\." + personalDomain, "i") },
      { label: "private edge IPv4", regex: new RegExp("\\b18\\.136\\.82\\.245\\b") },
      { label: "private edge IPv6", regex: new RegExp("2406:da18:cb:3f00", "i") },
      { label: "private LAN IP", regex: new RegExp("\\b192\\.168\\.1\\.(51|52)\\b") },
      { label: "private WireGuard subnet", regex: new RegExp("\\b10\\.35\\.28\\.\\d+\\b") },
      { label: "homelab machine names", regex: new RegExp("\\bLaptop [BC]\\b", "i") },
      { label: "legacy brand name", regex: new RegExp("Gemini Workstation Agent", "i") },
      { label: "legacy workspace scope", regex: new RegExp("@gwa/", "i") },
      { label: "PEM private key header", regex: new RegExp("-----BEGIN [A-Z ]*PRIVATE KEY-----") },
    ];

    const selfPath = path.resolve(import.meta.path);
    const violations: string[] = [];

    for (const file of walkRepoFiles(REPO_ROOT)) {
      if (path.resolve(file) === selfPath) continue;
      if (/\.(png|jpg|jpeg|gif|ico|woff2?|ttf|wasm|exe)$/i.test(file)) continue;
      const content = readFileSync(file, "utf8");
      const rel = path.relative(REPO_ROOT, file);
      for (const { label, regex } of forbiddenPatterns) {
        if (regex.test(content)) {
          violations.push(`${rel}: matched ${label}`);
        }
      }
    }

    expect(violations).toEqual([]);
  });

  it("contains zero third-party AI vendor lock-in references in public docs, deploy templates, and code outside legacy placeholder guards", () => {
    const vendorRegex = new RegExp("sumo" + "pod", "i");
    // Only the silent legacy placeholder entry in secrets.ts and its explicit placeholder unit test are exempt.
    const allowedLegacyFiles = new Set([
      "packages/admin-server/src/secrets.ts",
      "packages/mcp-relay/src/secrets.ts",
      "tests/admin-server-helpers.test.ts",
    ]);
    const selfPath = path.resolve(import.meta.path);
    const violations: string[] = [];

    for (const file of walkRepoFiles(REPO_ROOT)) {
      if (path.resolve(file) === selfPath) continue;
      if (/\.(png|jpg|jpeg|gif|ico|woff2?|ttf|wasm|exe)$/i.test(file)) continue;
      const rel = path.relative(REPO_ROOT, file).replace(/\\/g, "/");
      if (allowedLegacyFiles.has(rel)) continue;
      const content = readFileSync(file, "utf8");
      if (vendorRegex.test(content)) {
        violations.push(`${rel}: contains vendor-specific AI reviewer reference`);
      }
    }

    expect(violations).toEqual([]);
  });
});

describe("INTERNAL_ALLOWED_PEERS opt-in CIDR & target URL guard", () => {
  it("stays strictly loopback-only when INTERNAL_ALLOWED_PEERS is empty", () => {
    const req = new Request("http://127.0.0.1:8120/internal/workstations");
    expect(evaluateInternalPeer(req, "127.0.0.1", "")).toBeNull();
    expect(evaluateInternalPeer(req, "::ffff:127.0.0.1", "")).toBeNull();
    expect(evaluateInternalPeer(req, "::1", "")).toBeNull();
    expect(evaluateInternalPeer(req, "172.18.0.5", "")).toContain("loopback only");
    expect(isAllowedInternalTargetUrl("http://127.0.0.1:8121", "")).toBe(true);
    expect(isAllowedInternalTargetUrl("http://acw-admin:8121", "")).toBe(false);
  });

  it("permits configured private IPv4/IPv6 peers and CIDRs while refusing overly broad masks and proxy headers", () => {
    const rules = parseAllowedInternalPeers("172.18.0.0/16, 10.42.0.9, fd00::/8, 0.0.0.0/0, ::/0, 10.0.0.0/4, bogus");
    expect(rules).toHaveLength(3);
    expect(isAllowedInternalPeer("172.18.2.44", rules)).toBe(true);
    expect(isAllowedInternalPeer("::ffff:172.18.2.44", rules)).toBe(true);
    expect(isAllowedInternalPeer("172.19.0.1", rules)).toBe(false);
    expect(isAllowedInternalPeer("10.42.0.9", rules)).toBe(true);
    expect(isAllowedInternalPeer("fd00::1234", rules)).toBe(true);
    expect(isAllowedInternalPeer("8.8.8.8", rules)).toBe(false);

    const directReq = new Request("http://172.18.0.2:8120/internal/workstations");
    expect(evaluateInternalPeer(directReq, "172.18.0.5", "172.18.0.0/16")).toBeNull();
    expect(evaluateInternalPeer(directReq, "172.19.0.5", "172.18.0.0/16")).toContain("peer not allowed");

    const proxiedReq = new Request("http://172.18.0.2:8120/internal/workstations", {
      headers: { "x-forwarded-for": "172.18.0.5" },
    });
    expect(evaluateInternalPeer(proxiedReq, "172.18.0.5", "172.18.0.0/16")).toContain("refusing x-forwarded-for");

    expect(isAllowedInternalTargetUrl("http://acw-admin:8121", "172.18.0.0/16")).toBe(true);
    expect(isAllowedInternalTargetUrl("http://user:pass@acw-admin:8121", "172.18.0.0/16")).toBe(false);
    expect(isAllowedInternalTargetUrl("http://172.18.0.9:8121", "172.18.0.0/16")).toBe(true);
    expect(isAllowedInternalTargetUrl("http://8.8.8.8:8121", "172.18.0.0/16")).toBe(false);
  });
});

describe("ALLOW_REGISTRATION toggle on admin-server", () => {
  it("exposes registrationEnabled via authConfig and blocks POST /api/auth/register when false", async () => {
    const prev = process.env.ALLOW_REGISTRATION;
    try {
      process.env.ALLOW_REGISTRATION = "false";
      resetEnvCache();

      const ctx: Ctx = {
        req: new Request("http://127.0.0.1:8121/api/auth/config"),
        url: new URL("http://127.0.0.1:8121/api/auth/config"),
        params: {},
        session: null,
        ip: "127.0.0.1",
      };
      const cfgRes = await authConfig(ctx);
      expect(cfgRes.status).toBe(200);
      expect(await cfgRes.json()).toEqual({ registrationEnabled: false });

      const regCtx: Ctx = {
        req: new Request("http://127.0.0.1:8121/api/auth/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ username: "alice", email: "alice@example.com", password: "a-very-strong-password" }),
        }),
        url: new URL("http://127.0.0.1:8121/api/auth/register"),
        params: {},
        session: null,
        ip: "127.0.0.1",
      };
      await expect(register(regCtx)).rejects.toMatchObject({
        status: 403,
        code: "registration_disabled",
      });
    } finally {
      if (prev === undefined) delete process.env.ALLOW_REGISTRATION;
      else process.env.ALLOW_REGISTRATION = prev;
      resetEnvCache();
    }
  });
});

describe("Multi-client OAuth presets and error redirect origins", () => {
  it("provides quick presets for Gemini Web, Claude Web, ChatGPT, and Localhost MCP", () => {
    const ids = OAUTH_REDIRECT_URI_PRESETS.map((p) => p.id);
    expect(ids).toEqual(["gemini", "claude", "chatgpt", "localhost"]);
  });

  it("includes Gemini, Claude, ChatGPT, and loopback origins in DEFAULT_OAUTH_ERROR_REDIRECT_ORIGINS", () => {
    const parsed = parseTrustedErrorOrigins(DEFAULT_OAUTH_ERROR_REDIRECT_ORIGINS);
    expect(parsed.has("https://gemini.google.com")).toBe(true);
    expect(parsed.has("https://oauth-redirect.googleusercontent.com")).toBe(true);
    expect(parsed.has("https://claude.ai")).toBe(true);
    expect(parsed.has("https://chatgpt.com")).toBe(true);
    expect(parsed.has("http://localhost")).toBe(true);
    expect(parsed.has("http://127.0.0.1")).toBe(true);
  });
});

describe("PC Agent CLI argument and .env parsing", () => {
  it("parses safe flags and refuses secret --token flags", () => {
    const parsed = parseCliArgs([
      "--env-file",
      "./agent.env",
      "--relay-url=wss://relay.example.com/ws/agent",
      "--workstation-id",
      "ws-123",
      "--sandbox-memory-mb",
      "128",
      "--sandbox-timeout-ms=45000",
    ]);
    expect(parsed.envFile).toBe("./agent.env");
    expect(parsed.overrides).toEqual({
      RELAY_URL: "wss://relay.example.com/ws/agent",
      WORKSTATION_ID: "ws-123",
      SANDBOX_MEMORY_MB: "128",
      SANDBOX_TIMEOUT_MS: "45000",
    });

    expect(() => parseCliArgs(["--token", "secret"])).toThrow(CliArgError);
    expect(() => parseCliArgs(["--agent-token=secret"])).toThrow(CliArgError);
    expect(() => parseCliArgs(["--unknown"])).toThrow(CliArgError);
  });

  it("parses .env key-value pairs cleanly", () => {
    const env = parseDotEnv([
      "# comment",
      "RELAY_URL='wss://relay.example.com/ws/agent'",
      'export WORKSTATION_ID="ws-abc"',
      "AGENT_TOKEN=tok-123",
      "EMPTY=",
    ].join("\n"));
    expect(env).toEqual({
      RELAY_URL: "wss://relay.example.com/ws/agent",
      WORKSTATION_ID: "ws-abc",
      AGENT_TOKEN: "tok-123",
    });
  });
});
