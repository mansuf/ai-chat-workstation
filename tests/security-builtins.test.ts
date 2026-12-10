import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  PathScopeError,
  resolveAllowedPath,
  resolveRealPath,
  resolveScopedPath,
  type Workstation,
} from "@ai-chat-workstation/shared";
import { validateLocalMcpsDirs, validateLocalSkillsDirs } from "../packages/admin-server/src/routes/workstations.ts";
import { scopeProblem, staleSnapshotProblem } from "../packages/mcp-relay/src/pipeline/execute.ts";
import { childEnv } from "../pc-agent/src/tools/env.ts";
import { browseDir, listDir, readFile } from "../pc-agent/src/tools/fs.ts";
import { globFiles, grepFiles } from "../pc-agent/src/tools/search.ts";

let rootDir = "";
let activeDir = "";
let outsideDir = "";

beforeEach(() => {
  rootDir = mkdtempSync(path.join(os.tmpdir(), "acw-sec-builtins-"));
  activeDir = path.join(rootDir, "active");
  outsideDir = path.join(rootDir, "outside");
  mkdirSync(activeDir, { recursive: true });
  mkdirSync(outsideDir, { recursive: true });
  writeFileSync(path.join(activeDir, "inside.txt"), "inside-content", "utf8");
  writeFileSync(path.join(outsideDir, "secret-outside.txt"), "outside-content", "utf8");
});

afterEach(() => {
  if (rootDir) rmSync(rootDir, { recursive: true, force: true });
});

function makeWorkstation(overrides: Partial<Workstation> = {}): Workstation {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    ownerUserId: "user-1",
    name: "ws-sec",
    hostname: "host",
    osPlatform: process.platform,
    arch: process.arch,
    agentVersion: "1.1.1",
    status: "online",
    lastSeenAt: "2026-12-10T00:00:00.000Z",
    activeFolder: activeDir,
    allowedDirectories: [activeDir],
    localSkillsDirs: [],
    localMcpsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    directoryScopeEnabled: true,
    symlinkGuardEnabled: true,
    secretFileFilterEnabled: true,
    childEnvSanitizationEnabled: true,
    shellPreference: { shell: "custom" },
    permissionMode: "request_review",
    fullAccessAcknowledgedAt: null,
    isDefault: true,
    createdAt: "2026-12-10T00:00:00.000Z",
    updatedAt: "2026-12-10T00:00:00.000Z",
    ...overrides,
  };
}

describe("toggleable security built-ins", () => {
  test("directoryScopeEnabled: blocks outside paths by default and allows them when disabled", async () => {
    const outsideFile = path.join(outsideDir, "secret-outside.txt");
    expect(() =>
      resolveScopedPath(outsideFile, {
        activeFolder: activeDir,
        allowedDirectories: [activeDir],
      }),
    ).toThrow(PathScopeError);

    expect(() =>
      resolveAllowedPath(outsideDir, [activeDir]),
    ).toThrow(PathScopeError);

    // Disabled: outside paths resolve cleanly, while NUL byte still fails closed.
    const resolved = resolveScopedPath(outsideFile, {
      activeFolder: activeDir,
      allowedDirectories: [activeDir],
      directoryScopeEnabled: false,
    });
    expect(resolved).toBe(resolveRealPath(outsideFile));

    const allowedResolved = resolveAllowedPath(outsideDir, [activeDir], {
      directoryScopeEnabled: false,
    });
    expect(allowedResolved).toBe(resolveRealPath(outsideDir));

    expect(() =>
      resolveScopedPath(outsideFile + "\0", {
        activeFolder: activeDir,
        allowedDirectories: [activeDir],
        directoryScopeEnabled: false,
      }),
    ).toThrow(PathScopeError);

    const fileResult = await readFile({
      scope: { activeFolder: activeDir, allowedDirectories: [activeDir], directoryScopeEnabled: false },
      path: outsideFile,
    });
    expect(fileResult.content).toBe("outside-content");

    // browseDir also navigates outside allowedDirectories when directoryScopeEnabled is false.
    expect(() =>
      browseDir({ activeFolder: activeDir, allowedDirectories: [activeDir], directoryScopeEnabled: true }, outsideDir),
    ).toThrow(PathScopeError);
    const listing = browseDir(
      { activeFolder: activeDir, allowedDirectories: [activeDir], directoryScopeEnabled: false },
      outsideDir,
    );
    expect(listing.path).toBe(resolveRealPath(outsideDir));
    expect(listing.parent).not.toBeNull();
  });

  test("symlinkGuardEnabled: blocks symlink escapes by default and allows them when disabled", () => {
    const linkFile = path.join(activeDir, "link-to-outside.txt");
    const linkDir = path.join(activeDir, "link-to-outside-dir");
    const targetFile = path.join(outsideDir, "secret-outside.txt");
    try {
      symlinkSync(targetFile, linkFile);
      symlinkSync(outsideDir, linkDir, process.platform === "win32" ? "junction" : "dir");
    } catch {
      // Skip if OS denies unprivileged symlink creation.
      return;
    }

    expect(() =>
      resolveScopedPath("link-to-outside.txt", {
        activeFolder: activeDir,
        allowedDirectories: [activeDir],
      }),
    ).toThrow(PathScopeError);

    // When symlinkGuardEnabled is false, lexical "../" still fails closed while symlink follows through.
    expect(() =>
      resolveScopedPath("../outside/secret-outside.txt", {
        activeFolder: activeDir,
        allowedDirectories: [activeDir],
        directoryScopeEnabled: true,
        symlinkGuardEnabled: false,
      }),
    ).toThrow(PathScopeError);

    const resolved = resolveScopedPath("link-to-outside.txt", {
      activeFolder: activeDir,
      allowedDirectories: [activeDir],
      directoryScopeEnabled: true,
      symlinkGuardEnabled: false,
    });
    expect(resolved).toBe(resolveRealPath(targetFile));

    // listDir skips symlinked dir when enabled, descends when disabled.
    const strictEntries = listDir({
      scope: { activeFolder: activeDir, allowedDirectories: [activeDir], symlinkGuardEnabled: true },
      maxDepth: 2,
    });
    expect(strictEntries.entries.some((e) => e.name === "secret-outside.txt")).toBe(false);

    const relaxedEntries = listDir({
      scope: { activeFolder: activeDir, allowedDirectories: [activeDir], symlinkGuardEnabled: false },
      maxDepth: 2,
    });
    expect(relaxedEntries.entries.some((e) => e.name === "secret-outside.txt")).toBe(true);
  });

  test("secretFileFilterEnabled: hides .env and .ssh in glob/grep by default and exposes them when disabled", async () => {
    writeFileSync(path.join(activeDir, ".env"), "SECRET_TOKEN=hello_world_123\n", "utf8");
    mkdirSync(path.join(activeDir, ".ssh"), { recursive: true });
    writeFileSync(path.join(activeDir, ".ssh", "config"), "Host example\n", "utf8");

    const scope = { activeFolder: activeDir, allowedDirectories: [activeDir] };

    const hiddenGlob = globFiles({ scope, pattern: "**/*", secretFileFilterEnabled: true });
    expect(hiddenGlob.matches).not.toContain(".env");
    expect(hiddenGlob.matches).not.toContain(".ssh/config");

    const visibleGlob = globFiles({ scope, pattern: "**/*", secretFileFilterEnabled: false });
    expect(visibleGlob.matches).toContain(".env");
    expect(visibleGlob.matches).toContain(".ssh/config");

    const hiddenGrep = await grepFiles({ scope, pattern: "hello_world_123", secretFileFilterEnabled: true });
    expect(hiddenGrep.matches).toHaveLength(0);

    const visibleGrep = await grepFiles({ scope, pattern: "hello_world_123", secretFileFilterEnabled: false });
    expect(visibleGrep.matches.length).toBeGreaterThan(0);
    expect(visibleGrep.matches[0].path.endsWith(".env")).toBe(true);
  });

  test("childEnvSanitizationEnabled: strips loader vars by default, allows them when disabled, always protects credentials", () => {
    const strict = childEnv(
      {
        NODE_OPTIONS: "--max-old-space-size=4096",
        GIT_SSH_COMMAND: "ssh -i key",
        AGENT_TOKEN: "leaked",
        DATABASE_URL: "mysql://evil",
        CUSTOM_VAR: "ok",
      },
      { sanitize: true },
    );
    expect(strict.NODE_OPTIONS).toBeUndefined();
    expect(strict.GIT_SSH_COMMAND).toBeUndefined();
    expect(strict.AGENT_TOKEN).toBeUndefined();
    expect(strict.DATABASE_URL).toBeUndefined();
    expect(strict.CUSTOM_VAR).toBe("ok");

    const relaxed = childEnv(
      {
        NODE_OPTIONS: "--max-old-space-size=4096",
        GIT_SSH_COMMAND: "ssh -i key",
        AGENT_TOKEN: "leaked",
        RELAY_URL: "wss://evil",
        DATABASE_URL: "mysql://evil",
        INTERNAL_API_SECRET: "secret",
        AI_REVIEW_API_KEY: "key",
        CUSTOM_VAR: "ok",
      },
      { sanitize: false },
    );
    expect(relaxed.NODE_OPTIONS).toBe("--max-old-space-size=4096");
    expect(relaxed.GIT_SSH_COMMAND).toBe("ssh -i key");
    expect(relaxed.CUSTOM_VAR).toBe("ok");
    // Agent/server credentials must NEVER pass through even when sanitization is disabled.
    expect(relaxed.AGENT_TOKEN).toBeUndefined();
    expect(relaxed.RELAY_URL).toBeUndefined();
    expect(relaxed.DATABASE_URL).toBeUndefined();
    expect(relaxed.INTERNAL_API_SECRET).toBeUndefined();
    expect(relaxed.AI_REVIEW_API_KEY).toBeUndefined();
  });

  test("relay scopeProblem and staleSnapshotProblem honour the 4 new security built-in toggles", () => {
    const outOfScope = makeWorkstation({
      activeFolder: outsideDir,
      allowedDirectories: [activeDir],
      directoryScopeEnabled: true,
    });
    expect(scopeProblem(outOfScope)).not.toBeNull();

    const relaxed = makeWorkstation({
      activeFolder: outsideDir,
      allowedDirectories: [],
      directoryScopeEnabled: false,
    });
    expect(scopeProblem(relaxed)).toBeNull();

    const before = makeWorkstation();
    expect(staleSnapshotProblem(before, makeWorkstation({ directoryScopeEnabled: false }))).toContain(
      "security built-ins changed",
    );
    expect(staleSnapshotProblem(before, makeWorkstation({ symlinkGuardEnabled: false }))).toContain(
      "security built-ins changed",
    );
    expect(staleSnapshotProblem(before, makeWorkstation({ secretFileFilterEnabled: false }))).toContain(
      "security built-ins changed",
    );
    expect(staleSnapshotProblem(before, makeWorkstation({ childEnvSanitizationEnabled: false }))).toContain(
      "security built-ins changed",
    );
  });

  test("admin validateLocalSkillsDirs / validateLocalMcpsDirs respect directoryScopeEnabled", () => {
    expect(() => validateLocalSkillsDirs([outsideDir], [activeDir], true)).toThrow();
    expect(() => validateLocalMcpsDirs([outsideDir], [activeDir], true)).toThrow();

    expect(validateLocalSkillsDirs([outsideDir], [activeDir], false)).toHaveLength(1);
    expect(validateLocalMcpsDirs([outsideDir], [activeDir], false)).toHaveLength(1);
  });

  test("WorkstationConfig.tsx renders all 4 categories and all 5 security built-in switches without em/en dashes", () => {
    const source = readFileSync(path.join(process.cwd(), "packages/admin-web/src/WorkstationConfig.tsx"), "utf8");
    for (const heading of [
      "General & Connection",
      "Workspace & Directories",
      "Runtime & Shell",
      "Security & Permissions",
    ]) {
      expect(source).toContain(heading);
    }
    for (const id of [
      'id="ws-directory-scope-enabled"',
      'id="ws-symlink-guard-enabled"',
      'id="ws-secret-filter-enabled"',
      'id="ws-child-env-sanitization-enabled"',
      'id="ws-blocked-enabled"',
    ]) {
      expect(source).toContain(id);
    }
    expect(source).not.toContain("\u2014");
    expect(source).not.toContain("\u2013");
  });
});
