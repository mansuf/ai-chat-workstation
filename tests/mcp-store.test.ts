/**
 * v2.0.0 MCP Store & Validation test suite:
 *  - Shared contract validators (`packages/shared/src/mcps.ts`)
 *  - Relay per-user global MCP store (`packages/mcp-relay/src/mcps/store.ts`)
 *  - PC-Agent local MCP store & 3-check delete gate (`pc-agent/src/tools/mcps.ts`)
 */
import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DEFAULT_LOCAL_MCPS_DIR_NAME,
  MAX_GLOBAL_MCPS,
  MAX_GLOBAL_MCPS_TOTAL_BYTES,
  MAX_MCP_DIRECTORIES,
  MAX_MCP_FILE_BYTES,
  MAX_MCP_FILES,
  MCP_TIMEOUT_LIMITS,
  McpValidationError,
  PathScopeError,
  isMcpManifestPath,
  parseMcpManifest,
  serializeMcpManifest,
  validateMcpDirectories,
  validateMcpDirectory,
  validateMcpName,
  validateMcpRelativePath,
  type AgentConfig,
  type McpManifest,
} from "@ai-chat-workstation/shared";
import {
  McpStoreError,
  addGlobalMcp,
  globalMcpQuotaProblem,
  globalMcpsUsage,
  listGlobalMcps,
  loadGlobalMcpBundle,
  readGlobalMcp,
  removeGlobalMcp,
  updateGlobalMcp,
} from "../packages/mcp-relay/src/mcps/store.ts";
import {
  addLocalMcp,
  listLocalMcps,
  readLocalMcp,
  removeLocalMcp,
  resolveLocalMcpFolder,
  updateLocalMcp,
  updateLocalMcpDetailed,
} from "../pc-agent/src/tools/mcps.ts";

const OWNER_ID = "11111111-1111-4111-8111-111111111111";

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

function createFileLink(target: string, linkPath: string): boolean {
  try {
    symlinkSync(target, linkPath, "file");
    return true;
  } catch {
    // Unprivileged Windows environments without Developer Mode may disallow file symlinks.
    return false;
  }
}

function makeAgentConfig(overrides: Partial<AgentConfig> & { activeFolder: string; allowedDirectories: string[] }): AgentConfig {
  return {
    id: "ws-local-1",
    name: "dev-box",
    activeFolder: overrides.activeFolder,
    allowedDirectories: overrides.allowedDirectories,
    localSkillsDirs: overrides.localSkillsDirs ?? [],
    localMcpsDirs: overrides.localMcpsDirs ?? [],
    blockedCommands: overrides.blockedCommands ?? [],
    blockedCommandsEnabled: overrides.blockedCommandsEnabled ?? true,
    shellPreference: overrides.shellPreference ?? { shell: "bash" },
    permissionMode: overrides.permissionMode ?? "request_review",
  };
}

function expectValidationError(fn: () => unknown, expectedCode: McpValidationError["code"]): void {
  try {
    fn();
    throw new Error(`expected McpValidationError(${expectedCode})`);
  } catch (err) {
    expect(err).toBeInstanceOf(McpValidationError);
    expect((err as McpValidationError).code).toBe(expectedCode);
  }
}

async function expectStoreError(fn: () => Promise<unknown>, expectedCode: McpStoreError["code"]): Promise<void> {
  try {
    await fn();
    throw new Error(`expected McpStoreError(${expectedCode})`);
  } catch (err) {
    expect(err).toBeInstanceOf(McpStoreError);
    expect((err as McpStoreError).code).toBe(expectedCode);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------------------------------------
 * 1. Shared Validators (`packages/shared/src/mcps.ts`)
 * ---------------------------------------------------------------------------------------------- */

describe("shared MCP validators (packages/shared/src/mcps.ts)", () => {
  test("validateMcpName accepts valid slugs and rejects uppercase, traversal, NUL and overlong names", () => {
    expect(validateMcpName("a")).toBe("a");
    expect(validateMcpName("  git-tools_v2  ")).toBe("git-tools_v2");
    expect(validateMcpName("0-start-num")).toBe("0-start-num");
    expect(validateMcpName("a".repeat(64))).toBe("a".repeat(64));

    for (const bad of [
      "",
      "   ",
      "UpperCase",
      "-leading-dash",
      "_leading_underscore",
      "has.dot",
      "../escape",
      "a/b",
      "a\\b",
      "bad\u0000name",
      "a".repeat(65),
      "has space",
    ]) {
      expectValidationError(() => validateMcpName(bad), "invalid_name");
    }
  });

  test("validateMcpRelativePath normalizes separators and rejects traversal, drive letters, ADS, NUL and leading slash", () => {
    expect(validateMcpRelativePath("server.ts")).toBe("server.ts");
    expect(validateMcpRelativePath("src\\helpers\\util.ts")).toBe("src/helpers/util.ts");
    expect(validateMcpRelativePath("a//b/c.json")).toBe("a/b/c.json");

    for (const bad of [
      "",
      "   ",
      "../secret.txt",
      "sub/../../secret.txt",
      "/etc/passwd",
      "\\windows\\system32",
      "C:\\foo\\bar.ts",
      "C:/foo/bar.ts",
      "file.txt:ads",
      "dir/file:stream",
      "bad\u0000file.ts",
      "bad\nfile.ts",
      ".",
      "./file.ts",
      "dir/./file.ts",
      "dir/",
    ]) {
      expectValidationError(() => validateMcpRelativePath(bad), "invalid_path");
    }
  });

  test("isMcpManifestPath catches mcp.json case-insensitively at root and nested under it", () => {
    expect(isMcpManifestPath("mcp.json")).toBe(true);
    expect(isMcpManifestPath("MCP.JSON")).toBe(true);
    expect(isMcpManifestPath("Mcp.Json")).toBe(true);
    expect(isMcpManifestPath("mcp.json/extra")).toBe(true);
    expect(isMcpManifestPath("MCP.JSON\\nested")).toBe(true);

    expect(isMcpManifestPath("sub/mcp.json")).toBe(false);
    expect(isMcpManifestPath("my-mcp.json")).toBe(false);
    expect(isMcpManifestPath("mcp.json\u0000")).toBe(false);
  });

  test("validateMcpDirectory and validateMcpDirectories enforce absolute non-root safe paths and cap", () => {
    expect(validateMcpDirectory("  /work/mcps  ")).toBe("/work/mcps");
    expect(validateMcpDirectory("C:\\work\\mcps")).toBe("C:\\work\\mcps");
    expect(validateMcpDirectory("\\\\fileserver\\share\\mcps")).toBe("\\\\fileserver\\share\\mcps");
    expect(validateMcpDirectories(["/a/mcps", "/b/mcps", "/a/mcps"])).toEqual(["/a/mcps", "/b/mcps"]);

    for (const bad of [
      "",
      "/",
      "///",
      "C:\\",
      "C:/",
      "relative/mcps",
      "C:relative",
      "/work/../etc",
      "/work/./mcps",
      "\\\\?\\C:\\mcps",
      "\\\\.\\pipe\\x",
      "/work/mcps:ads",
      "C:\\work\\mcps:ads",
      "/work/mcps\u0000",
    ]) {
      expectValidationError(() => validateMcpDirectory(bad), "invalid_directory");
    }

    const tooMany = Array.from({ length: MAX_MCP_DIRECTORIES + 1 }, (_, i) => `/work/mcp-${i}`);
    expectValidationError(() => validateMcpDirectories(tooMany), "too_many_directories");
  });

  test("parseMcpManifest and serializeMcpManifest enforce stdio/http contracts, CRLF, timeoutMs, and prototype keys", () => {
    const stdio: McpManifest = {
      transport: "stdio",
      name: "Git Helper",
      description: "Runs local git queries",
      version: "1.0.0",
      tags: ["git", "local"],
      timeoutMs: 15_000,
      command: "bun",
      args: ["server.ts", "--readonly"],
      cwd: ".",
      env: { LOG_LEVEL: "info" },
    };
    const serializedStdio = serializeMcpManifest(stdio);
    expect(parseMcpManifest(serializedStdio)).toEqual(stdio);

    const http: McpManifest = {
      transport: "http",
      description: "Remote Streamable HTTP MCP",
      url: "https://mcp.example.com/v1",
      headers: { Authorization: "Bearer token", "X-Custom": "value" },
      timeoutMs: 10_000,
    };
    expect(parseMcpManifest(serializeMcpManifest(http))).toEqual(http);

    // stdio missing command or carrying http-only fields
    expectValidationError(() => parseMcpManifest(JSON.stringify({ transport: "stdio" })), "invalid_manifest");
    expectValidationError(() => parseMcpManifest(JSON.stringify({ transport: "stdio", command: "   " })), "invalid_manifest");
    expectValidationError(
      () => parseMcpManifest(JSON.stringify({ transport: "stdio", command: "bun", url: "https://example.com" })),
      "invalid_manifest",
    );
    expectValidationError(
      () => parseMcpManifest(JSON.stringify({ transport: "stdio", command: "bun", headers: { "X-A": "1" } })),
      "invalid_manifest",
    );

    // http requiring http:/https: and rejecting disallowed schemes & stdio fields
    expectValidationError(() => parseMcpManifest(JSON.stringify({ transport: "http" })), "invalid_manifest");
    for (const badUrl of ["file:///etc/passwd", "javascript:alert(1)", "ftp://example.com/mcp", "not-a-url"]) {
      expectValidationError(
        () => parseMcpManifest(JSON.stringify({ transport: "http", url: badUrl })),
        "invalid_manifest",
      );
    }
    for (const extra of [
      { command: "bun" },
      { args: ["a"] },
      { cwd: "." },
      { env: { A: "1" } },
    ]) {
      expectValidationError(
        () => parseMcpManifest(JSON.stringify({ transport: "http", url: "https://mcp.example.com", ...extra })),
        "invalid_manifest",
      );
    }

    // CRLF header injection
    expectValidationError(
      () =>
        parseMcpManifest(
          JSON.stringify({
            transport: "http",
            url: "https://mcp.example.com",
            headers: { "X-Inject": "ok\r\nEvil: yes" },
          }),
        ),
      "invalid_manifest",
    );
    expectValidationError(
      () =>
        parseMcpManifest(
          JSON.stringify({
            transport: "http",
            url: "https://mcp.example.com",
            headers: { "X-Inject": "ok\nEvil: yes" },
          }),
        ),
      "invalid_manifest",
    );

    // Out-of-range / non-integer timeoutMs
    for (const badTimeout of [MCP_TIMEOUT_LIMITS.min - 1, MCP_TIMEOUT_LIMITS.max + 1, 5000.5, -1, 0]) {
      expectValidationError(
        () => parseMcpManifest(JSON.stringify({ transport: "stdio", command: "bun", timeoutMs: badTimeout })),
        "invalid_manifest",
      );
    }

    // Prototype pollution keys passed as raw JSON strings (JSON.parse creates own "__proto__" properties)
    for (const key of ["__proto__", "constructor", "prototype"]) {
      expectValidationError(
        () => parseMcpManifest(`{"transport":"stdio","command":"bun","env":{"${key}":"polluted"}}`),
        "invalid_manifest",
      );
      expectValidationError(
        () => parseMcpManifest(`{"transport":"http","url":"https://mcp.example.com","headers":{"${key}":"polluted"}}`),
        "invalid_manifest",
      );
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * 2. Relay Global MCP Store (`packages/mcp-relay/src/mcps/store.ts`)
 * ---------------------------------------------------------------------------------------------- */

describe("relay global MCP store (packages/mcp-relay/src/mcps/store.ts)", () => {
  const manifestJson = (desc: string, args: string[] = ["server.ts"]) =>
    JSON.stringify({ transport: "stdio", command: "bun", args, description: desc }, null, 2);

  test("full CRUD lifecycle, usage accounting, conflict and not_found handling", async () => {
    const root = makeTempDir("acw-mcp-store-crud-");

    expect(await listGlobalMcps(OWNER_ID, root)).toEqual([]);
    expect(await globalMcpsUsage(OWNER_ID, root)).toEqual({ folders: 0, bytes: 0 });

    const added = await addGlobalMcp(
      OWNER_ID,
      {
        name: "notes-mcp",
        manifest: manifestJson("Notes server"),
        files: { "server.ts": "console.log('v1');", "lib/util.ts": "export const x = 1;" },
      },
      root,
    );
    expect(added.name).toBe("notes-mcp");
    expect(added.scope).toBe("global");
    expect(added.transport).toBe("stdio");
    expect(added.path).toBe("notes-mcp");
    expect(added.files).toEqual(["lib/util.ts", "mcp.json", "server.ts"]);

    // Duplicate add -> conflict
    await expectStoreError(
      () => addGlobalMcp(OWNER_ID, { name: "notes-mcp", manifest: manifestJson("dup") }, root),
      "conflict",
    );

    // Read manifest and supporting file
    const detail = await readGlobalMcp(OWNER_ID, "notes-mcp", undefined, root);
    expect(detail.description).toBe("Notes server");
    expect(detail.manifestRaw).toContain("Notes server");

    const fileDetail = await readGlobalMcp(OWNER_ID, "notes-mcp", "lib/util.ts", root);
    expect(fileDetail.filePath).toBe("lib/util.ts");
    expect(fileDetail.fileContent).toBe("export const x = 1;");

    // Update manifest, update/add files, delete file
    const updated = await updateGlobalMcp(
      OWNER_ID,
      "notes-mcp",
      {
        manifest: manifestJson("Notes server v2"),
        files: { "server.ts": "console.log('v2');", "extra.txt": "hi" },
        deleteFiles: ["lib/util.ts"],
      },
      root,
    );
    expect(updated.mcp.description).toBe("Notes server v2");
    expect(updated.writtenFiles).toEqual(["mcp.json", "server.ts", "extra.txt"]);
    expect(updated.deletedFiles).toEqual(["lib/util.ts"]);
    expect(updated.mcp.files).toEqual(["extra.txt", "mcp.json", "server.ts"]);

    const usage = await globalMcpsUsage(OWNER_ID, root);
    expect(usage.folders).toBe(1);
    expect(usage.bytes).toBeGreaterThan(0);

    // Remove
    const removed = await removeGlobalMcp(OWNER_ID, "notes-mcp", root);
    expect(removed).toEqual({ name: "notes-mcp", path: "notes-mcp" });
    expect(await listGlobalMcps(OWNER_ID, root)).toEqual([]);
    await expectStoreError(() => readGlobalMcp(OWNER_ID, "notes-mcp", undefined, root), "not_found");
    await expectStoreError(() => removeGlobalMcp(OWNER_ID, "notes-mcp", root), "not_found");
  });

  test("enforces per-user folder & byte quotas and per-MCP file count/size caps", async () => {
    expect(globalMcpQuotaProblem({ folders: MAX_GLOBAL_MCPS - 1, bytes: 0 }, { folders: 1, bytes: 10 })).toBeNull();
    expect(globalMcpQuotaProblem({ folders: MAX_GLOBAL_MCPS, bytes: 0 }, { folders: 1, bytes: 10 })).toContain(
      "global MCPs quota reached",
    );
    expect(
      globalMcpQuotaProblem({ folders: 1, bytes: MAX_GLOBAL_MCPS_TOTAL_BYTES }, { folders: 0, bytes: 1 }),
    ).toContain("global MCPs storage quota reached");

    const root = makeTempDir("acw-mcp-store-quota-");
    // Too many files (> MAX_MCP_FILES) refused before creating folder
    const tooManyFiles: Record<string, string> = {};
    for (let i = 0; i < MAX_MCP_FILES; i += 1) tooManyFiles[`f${i}.txt`] = "x";
    await expectStoreError(
      () => addGlobalMcp(OWNER_ID, { name: "too-many", manifest: manifestJson("cap"), files: tooManyFiles }, root),
      "too_many_files",
    );
    expect(existsSync(path.join(root, OWNER_ID, "too-many"))).toBe(false);

    // File exceeding MAX_MCP_FILE_BYTES refused before creating folder
    await expectStoreError(
      () =>
        addGlobalMcp(
          OWNER_ID,
          { name: "too-big", manifest: manifestJson("big"), files: { "big.txt": "a".repeat(MAX_MCP_FILE_BYTES + 1) } },
          root,
        ),
      "file_too_large",
    );
    expect(existsSync(path.join(root, OWNER_ID, "too-big"))).toBe(false);
  });

  test("refuses overwriting or deleting mcp.json via files/deleteFiles in any casing", async () => {
    const root = makeTempDir("acw-mcp-store-manifest-");
    await addGlobalMcp(OWNER_ID, { name: "safe-mcp", manifest: manifestJson("original") }, root);

    for (const key of ["mcp.json", "MCP.JSON", "Mcp.Json", "mcp.json/nested"]) {
      await expectStoreError(
        () => addGlobalMcp(OWNER_ID, { name: "other-mcp", manifest: manifestJson("x"), files: { [key]: "{}" } }, root),
        "invalid_path",
      );
      await expectStoreError(
        () => updateGlobalMcp(OWNER_ID, "safe-mcp", { files: { [key]: "{}" } }, root),
        "invalid_path",
      );
      await expectStoreError(
        () => updateGlobalMcp(OWNER_ID, "safe-mcp", { deleteFiles: [key] }, root),
        "invalid_path",
      );
    }
  });

  test("refuses symlinks/junctions on read, write, update, remove, and loadGlobalMcpBundle", async () => {
    const root = makeTempDir("acw-mcp-store-links-");
    const outside = makeTempDir("acw-mcp-store-outside-");
    writeFileSync(path.join(outside, "mcp.json"), manifestJson("outside"), "utf8");
    writeFileSync(path.join(outside, "secret.txt"), "do-not-touch", "utf8");

    const userDir = path.join(root, OWNER_ID);
    mkdirSync(userDir, { recursive: true });
    createDirLink(outside, path.join(userDir, "linked-mcp"));

    // Linked MCP folder refused across every operation; outside directory stays intact.
    await expectStoreError(() => readGlobalMcp(OWNER_ID, "linked-mcp", undefined, root), "path_out_of_scope");
    await expectStoreError(
      () => updateGlobalMcp(OWNER_ID, "linked-mcp", { manifest: manifestJson("pwn") }, root),
      "path_out_of_scope",
    );
    await expectStoreError(() => removeGlobalMcp(OWNER_ID, "linked-mcp", root), "path_out_of_scope");
    await expectStoreError(() => loadGlobalMcpBundle(OWNER_ID, "linked-mcp", root), "path_out_of_scope");
    expect(readFileSync(path.join(outside, "secret.txt"), "utf8")).toBe("do-not-touch");

    // Planted directory junction inside a legitimate MCP folder refused by update and bundle loader.
    await addGlobalMcp(OWNER_ID, { name: "real-mcp", manifest: manifestJson("real") }, root);
    createDirLink(outside, path.join(userDir, "real-mcp", "escape"));
    await expectStoreError(
      () => updateGlobalMcp(OWNER_ID, "real-mcp", { files: { "escape/pwn.txt": "bad" } }, root),
      "path_out_of_scope",
    );
    await expectStoreError(() => loadGlobalMcpBundle(OWNER_ID, "real-mcp", root), "path_out_of_scope");
    expect(existsSync(path.join(outside, "pwn.txt"))).toBe(false);
  });

  test("loadGlobalMcpBundle produces deterministic SHA-256 contentHash that changes on edit", async () => {
    const root = makeTempDir("acw-mcp-store-bundle-");
    await addGlobalMcp(
      OWNER_ID,
      {
        name: "hash-mcp",
        manifest: manifestJson("v1"),
        files: { "a.ts": "export const a = 1;", "b.ts": "export const b = 2;" },
      },
      root,
    );

    const b1 = await loadGlobalMcpBundle(OWNER_ID, "hash-mcp", root);
    const b2 = await loadGlobalMcpBundle(OWNER_ID, "hash-mcp", root);
    expect(b1.name).toBe("hash-mcp");
    expect(b1.scope).toBe("global");
    expect(b1.contentHash).toMatch(/^[a-f0-9]{64}$/);
    expect(b1.contentHash).toBe(b2.contentHash);
    expect(b1.files).toEqual({ "a.ts": "export const a = 1;", "b.ts": "export const b = 2;" });

    await updateGlobalMcp(OWNER_ID, "hash-mcp", { files: { "a.ts": "export const a = 99;" } }, root);
    const b3 = await loadGlobalMcpBundle(OWNER_ID, "hash-mcp", root);
    expect(b3.contentHash).not.toBe(b1.contentHash);
  });

  test("enforces custom per-user folder & byte limits on addGlobalMcp/updateGlobalMcp and clamps to host caps", async () => {
    const root = makeTempDir("acw-mcp-store-custom-limits-");
    const prevFolders = process.env.GLOBAL_MCPS_MAX_FOLDERS;
    const prevBytes = process.env.GLOBAL_MCPS_MAX_TOTAL_BYTES;
    try {
      const folderCap = { maxFolders: 2, maxBytes: 10 * 1024 * 1024 };
      await addGlobalMcp(OWNER_ID, { name: "lim-one", manifest: manifestJson("one") }, root, folderCap);
      await addGlobalMcp(OWNER_ID, { name: "lim-two", manifest: manifestJson("two") }, root, folderCap);
      await expectStoreError(
        () => addGlobalMcp(OWNER_ID, { name: "lim-three", manifest: manifestJson("three") }, root, folderCap),
        "quota_exceeded",
      );
      expect(existsSync(path.join(root, OWNER_ID, "lim-three"))).toBe(false);

      // Update exceeding custom byte cap fails closed with quota_exceeded.
      const tightBytes = { maxFolders: 10, maxBytes: 300 };
      await expectStoreError(
        () => updateGlobalMcp(OWNER_ID, "lim-one", { files: { "big.ts": "x".repeat(500) } }, root, tightBytes),
        "quota_exceeded",
      );

      // Host ceiling clamps any higher per-user limit down to the host cap.
      process.env.GLOBAL_MCPS_MAX_FOLDERS = "2";
      await expectStoreError(
        () =>
          addGlobalMcp(
            OWNER_ID,
            { name: "clamped-three", manifest: manifestJson("three") },
            root,
            { maxFolders: 500, maxBytes: 64 * 1024 * 1024 },
          ),
        "quota_exceeded",
      );
    } finally {
      if (prevFolders === undefined) delete process.env.GLOBAL_MCPS_MAX_FOLDERS;
      else process.env.GLOBAL_MCPS_MAX_FOLDERS = prevFolders;
      if (prevBytes === undefined) delete process.env.GLOBAL_MCPS_MAX_TOTAL_BYTES;
      else process.env.GLOBAL_MCPS_MAX_TOTAL_BYTES = prevBytes;
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * 3. PC-Agent Local MCP Store (`pc-agent/src/tools/mcps.ts`)
 * ---------------------------------------------------------------------------------------------- */

describe("pc-agent local MCP store (pc-agent/src/tools/mcps.ts)", () => {
  const manifestJson = (desc: string) =>
    JSON.stringify({ transport: "stdio", command: "bun", args: ["index.ts"], description: desc }, null, 2);

  test("local MCP CRUD and default fallback to <activeFolder>/.mcps", async () => {
    const workspace = makeTempDir("gwa-local-mcp-ws-");
    const active = path.join(workspace, "project");
    mkdirSync(active, { recursive: true });
    const config = makeAgentConfig({ activeFolder: active, allowedDirectories: [workspace], localMcpsDirs: [] });

    const created = await addLocalMcp({
      config,
      name: "local-demo",
      manifest: manifestJson("Demo v1"),
      files: { "index.ts": "console.log(1);", "README.md": "# Demo" },
    });
    expect(created.scope).toBe("local");
    expect(created.name).toBe("local-demo");
    expect(created.path).toBe(path.join(active, DEFAULT_LOCAL_MCPS_DIR_NAME, "local-demo"));
    expect(created.files).toEqual(["mcp.json", "index.ts", "README.md"]);

    const listed = await listLocalMcps({ config });
    expect(listed.map((m) => m.name)).toEqual(["local-demo"]);

    const detail = await readLocalMcp({ config, name: "local-demo", filePath: "index.ts" });
    expect(detail.filePath).toBe("index.ts");
    expect(detail.fileContent).toBe("console.log(1);");

    const resolved1 = await resolveLocalMcpFolder(config, "local-demo");
    expect(resolved1.contentHash).toMatch(/^[a-f0-9]{64}$/);

    const updated = await updateLocalMcpDetailed({
      config,
      name: "local-demo",
      manifest: manifestJson("Demo v2"),
      files: { "index.ts": "console.log(2);" },
      deleteFiles: ["README.md"],
    });
    expect(updated.mcp.description).toBe("Demo v2");
    expect(updated.writtenFiles).toEqual(["mcp.json", "index.ts"]);
    expect(updated.deletedFiles).toEqual(["README.md"]);

    const resolved2 = await resolveLocalMcpFolder(config, "local-demo");
    expect(resolved2.contentHash).not.toBe(resolved1.contentHash);

    const updatedSimple = await updateLocalMcp({
      config,
      name: "local-demo",
      files: { "extra.txt": "ok" },
    });
    expect(updatedSimple.files).toContain("extra.txt");

    const removed = await removeLocalMcp({ config, name: "local-demo" });
    expect(removed.removed).toBe(true);
    expect(await listLocalMcps({ config })).toEqual([]);
  });

  test("enforces resolveAllowedPath containment and localMcpsDirs precedence order", async () => {
    const allowed = makeTempDir("gwa-local-mcp-allowed-");
    const outside = makeTempDir("gwa-local-mcp-outside-");
    const dir1 = path.join(allowed, "mcps-first");
    const dir2 = path.join(allowed, "mcps-second");
    const active = path.join(allowed, "active");
    mkdirSync(dir1, { recursive: true });
    mkdirSync(dir2, { recursive: true });
    mkdirSync(active, { recursive: true });

    const config = makeAgentConfig({
      activeFolder: active,
      allowedDirectories: [allowed],
      // Includes an outside dir to verify it is skipped during scan rather than escaping.
      localMcpsDirs: [outside, dir1, dir2],
    });

    // Explicit directory outside allowedDirectories throws PathScopeError("outside_scope").
    try {
      await addLocalMcp({ config, name: "escape-try", manifest: manifestJson("nope"), directory: outside });
      throw new Error("expected PathScopeError");
    } catch (err) {
      expect(err).toBeInstanceOf(PathScopeError);
      expect((err as PathScopeError).code).toBe("outside_scope");
    }

    // Add same slug in both dir1 and dir2 via explicit directory.
    await addLocalMcp({ config, name: "shared-slug", manifest: manifestJson("from-dir1"), directory: dir1 });
    await addLocalMcp({ config, name: "shared-slug", manifest: manifestJson("from-dir2"), directory: dir2 });
    await addLocalMcp({ config, name: "only-dir2", manifest: manifestJson("only-in-dir2"), directory: dir2 });

    // Earlier localMcpsDirs entry (dir1) wins in listLocalMcps and readLocalMcp.
    const listed = await listLocalMcps({ config });
    expect(listed.map((m) => m.name)).toEqual(["only-dir2", "shared-slug"]);
    expect(listed.find((m) => m.name === "shared-slug")?.description).toBe("from-dir1");
    expect((await readLocalMcp({ config, name: "shared-slug" })).description).toBe("from-dir1");

    // Ambiguous update/remove without explicit directory refuses rather than guessing.
    await expect(updateLocalMcp({ config, name: "shared-slug", manifest: manifestJson("ambig") })).rejects.toThrow(
      "more than one MCP directory",
    );
    await expect(removeLocalMcp({ config, name: "shared-slug" })).rejects.toThrow("more than one MCP directory");
    // Explicit directory resolves ambiguity cleanly.
    await removeLocalMcp({ config, name: "shared-slug", directory: dir2 });
    expect((await readLocalMcp({ config, name: "shared-slug" })).description).toBe("from-dir1");
  });

  test("3-check delete gate refuses symlink/junction folder pointing to root or outside without deleting target", async () => {
    const allowed = makeTempDir("gwa-local-mcp-gate-");
    const outside = makeTempDir("gwa-local-mcp-target-");
    const mcpRoot = path.join(allowed, "mcps");
    const active = path.join(allowed, "app");
    mkdirSync(mcpRoot, { recursive: true });
    mkdirSync(active, { recursive: true });

    const config = makeAgentConfig({
      activeFolder: active,
      allowedDirectories: [allowed],
      localMcpsDirs: [mcpRoot],
    });

    // Create a legitimate sibling MCP in mcpRoot plus a sentinel file in outside.
    await addLocalMcp({ config, name: "legit-mcp", manifest: manifestJson("legit") });
    writeFileSync(path.join(outside, "sentinel.txt"), "keep-me", "utf8");

    // 1. Junction inside mcpRoot pointing to mcpRoot itself!
    createDirLink(mcpRoot, path.join(mcpRoot, "self-link"));
    try {
      await removeLocalMcp({ config, name: "self-link" });
      throw new Error("expected PathScopeError");
    } catch (err) {
      expect(err).toBeInstanceOf(PathScopeError);
      expect((err as PathScopeError).code).toBe("symlink_escape");
    }
    // Root and legit sibling must still exist untouched.
    expect(existsSync(mcpRoot)).toBe(true);
    expect(existsSync(path.join(mcpRoot, "legit-mcp", "mcp.json"))).toBe(true);

    // 2. Junction inside mcpRoot pointing to an outside directory!
    createDirLink(outside, path.join(mcpRoot, "outside-link"));
    try {
      await removeLocalMcp({ config, name: "outside-link" });
      throw new Error("expected PathScopeError");
    } catch (err) {
      expect(err).toBeInstanceOf(PathScopeError);
      expect((err as PathScopeError).code).toBe("symlink_escape");
    }
    expect(readFileSync(path.join(outside, "sentinel.txt"), "utf8")).toBe("keep-me");

    // 3. Also verify file symlink inside a legitimate MCP folder cannot overwrite/read outside files.
    const linked = createFileLink(path.join(outside, "sentinel.txt"), path.join(mcpRoot, "legit-mcp", "steal.txt"));
    if (linked) {
      try {
        await readLocalMcp({ config, name: "legit-mcp", filePath: "steal.txt" });
        throw new Error("expected PathScopeError");
      } catch (err) {
        expect(err).toBeInstanceOf(PathScopeError);
        expect((err as PathScopeError).code).toBe("symlink_escape");
      }
    }
  });
});
