import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  rmdirSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { DEFAULT_BLOCKED_COMMANDS, isCommandBlocked, resolveRealPath, type AgentConfig } from "@ai-chat-workstation/shared";
import { buildSandboxTools } from "../pc-agent/src/sandbox/tools.ts";
import { runSandbox } from "../pc-agent/src/sandbox/runner.ts";
import { assertCommandAllowed, assertCommandShape, effectiveBlockedPatterns, resolveShell } from "../pc-agent/src/security/shell.ts";
import { MAX_EDIT_FILE_BYTES } from "../pc-agent/src/tools/edit.ts";
import { childEnv } from "../pc-agent/src/tools/env.ts";
import { MAX_BROWSE_ENTRIES, browseDir } from "../pc-agent/src/tools/fs.ts";
import {
  ALLOWED_KILL_SIGNALS,
  EXITED_TTL_MS,
  MAX_TRACKED_PROCESSES,
  assertAllowedKillSignal,
  getProcessStatus,
  getProcessStatusAdmin,
  killAllProcesses,
  killProcess,
  killProcessAdmin,
  listProcesses,
  listProcessesWithOwner,
  planAdmission,
  pruneRegistry,
  registrySize,
  stopProcess,
  stopProcessAdmin,
} from "../pc-agent/src/tools/proc.ts";
import { globFiles, grepFiles, resolveGrepWorkerUrl } from "../pc-agent/src/tools/search.ts";
import {
  helloResolvedShell,
  procAdminOwnerOf,
  procListAnswerOf,
  procListOwnerOf,
} from "../pc-agent/src/relay-client.ts";

let root: string;
let active: string;
let outside: string;

beforeAll(() => {
  root = mkdtempSync(path.join(tmpdir(), "acw-agent-"));
  active = path.join(root, "active");
  outside = path.join(root, "outside");
  mkdirSync(active, { recursive: true });
  mkdirSync(outside, { recursive: true });
  writeFileSync(path.join(outside, "secret.txt"), "outside-the-scope", "utf8");
});

afterAll(async () => {
  killAllProcesses();
  await Bun.sleep(250);
  rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

function config(overrides: Partial<AgentConfig> = {}): AgentConfig {
  return {
    id: "ws-test",
    activeFolder: active,
    allowedDirectories: [active],
    localSkillsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: process.platform === "win32" ? "cmd" : "bash" },
    permissionMode: "full_access",
    ...overrides,
  };
}

function toolset(overrides: Partial<AgentConfig> = {}) {
  return buildSandboxTools(config(overrides));
}

/** A tool set for one connector: two calls with the same id share one process table (AUD-C07). */
function ownedToolset(ownerId: string, overrides: Partial<AgentConfig> = {}) {
  return buildSandboxTools(config(overrides), ownerId);
}

async function rejectionMessage(work: () => Promise<unknown>): Promise<string> {
  try {
    await work();
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  throw new Error("expected the call to be rejected, but it resolved");
}

/** Directory symlink, falling back to a Windows junction (which needs no Developer Mode). */
function linkDirectory(target: string, linkPath: string): boolean {
  try {
    symlinkSync(target, linkPath, "dir");
    return true;
  } catch {
    if (process.platform !== "win32") return false;
  }
  const made = Bun.spawnSync({ cmd: ["cmd", "/c", "mklink", "/J", linkPath, target], stdout: "ignore", stderr: "ignore" });
  return made.exitCode === 0;
}

/**
 * Drops the link itself, never what it points at: a Windows junction is a directory reparse point, so
 * rmdir is the removal that cannot descend, while unlink is what a POSIX or real Windows symlink
 * needs. Teardown uses it so afterAll's recursive remove cannot walk through a link (AUD-NEW-L02).
 */
function unlinkDirectoryLink(linkPath: string): void {
  try {
    if (process.platform === "win32") {
      rmdirSync(linkPath);
      return;
    }
    unlinkSync(linkPath);
  } catch {
    try {
      unlinkSync(linkPath);
    } catch {
      // The whole temp root is removed in afterAll; a failed unlink must not fail the test.
    }
  }
}

async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 20_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return true;
    await Bun.sleep(100);
  }
  return false;
}

function procInfo(procId: string) {
  return listProcesses().find((entry) => entry.procId === procId);
}

describe("file system tools", () => {
  test("writeFile then readFile round-trips content", async () => {
    const tools = toolset();
    const written = await tools.handlers.writeFile({ path: "notes.txt", content: "alpha\nbeta\n" });
    expect(written.bytesWritten).toBeGreaterThan(0);
    expect(existsSync(path.join(active, "notes.txt"))).toBe(true);

    const read = await tools.handlers.readFile({ path: "notes.txt" });
    expect(read.content).toContain("alpha");
    expect(read.content).toContain("beta");
    expect(read.totalLines).toBe(3);
    expect(read.truncated).toBe(false);
  });

  test("writeFile accepts empty content and editFile accepts an empty replacement", async () => {
    const tools = toolset();
    const empty = await tools.handlers.writeFile({ path: "empty.txt", content: "" });
    expect(empty.bytesWritten).toBe(0);
    expect((await tools.handlers.readFile({ path: "empty.txt" })).content).toBe("");

    await tools.handlers.writeFile({ path: "clear-me.txt", content: "erase me" });
    const cleared = await tools.handlers.editFile({ path: "clear-me.txt", target: "erase me", replacement: "" });
    expect(cleared.replacements).toBe(1);
    expect((await tools.handlers.readFile({ path: "clear-me.txt" })).content).toBe("");
  });

  test("readFile honours line ranges", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "lines.txt", content: "one\ntwo\nthree\n" });
    const read = await tools.handlers.readFile({ path: "lines.txt", startLine: 2, endLine: 2 });
    expect(read.content).toBe("two");
    expect(read.truncated).toBe(true);
  });

  test("readFile past the last line returns an empty window, not the last line (AUD-L10)", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "short.txt", content: "one\ntwo\n" });
    const read = await tools.handlers.readFile({ path: "short.txt", startLine: 99 });
    expect(read.content).toBe("");
    expect(read.truncated).toBe(true);
  });

  test("writeFile appends and refuses to clobber when overwrite is false", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "append.txt", content: "first\n" });
    await tools.handlers.writeFile({ path: "append.txt", content: "second\n", append: true });
    const read = await tools.handlers.readFile({ path: "append.txt" });
    expect(read.content).toBe("first\nsecond\n");

    const message = await rejectionMessage(() => tools.handlers.writeFile({ path: "append.txt", content: "clobber", overwrite: false }));
    expect(message).toContain("overwrite is false");
  });

  test("editFile replaces one literal occurrence", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "edit.txt", content: "const value = 1;\nconsole.log(value);\n" });
    const edited = await tools.handlers.editFile({ path: "edit.txt", target: "value = 1", replacement: "value = 42" });
    expect(edited.replacements).toBe(1);
    expect((await tools.handlers.readFile({ path: "edit.txt" })).content).toContain("value = 42");
  });

  test("editFile refuses an absent target and ambiguous duplicates", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "dup.txt", content: "target target" });
    expect(await rejectionMessage(() => tools.handlers.editFile({ path: "dup.txt", target: "missing", replacement: "x" }))).toContain("not found");
    expect(await rejectionMessage(() => tools.handlers.editFile({ path: "dup.txt", target: "target", replacement: "x" }))).toContain("matches 2 times");
    expect((await tools.handlers.editFile({ path: "dup.txt", target: "target", replacement: "x", replaceAll: true })).replacements).toBe(2);
  });

  test("multiEdit applies every edit atomically", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "multi.txt", content: "alpha\nbeta\ngamma\n" });
    const result = await tools.handlers.multiEdit({
      path: "multi.txt",
      edits: [
        { target: "alpha", replacement: "ALPHA" },
        { target: "gamma", replacement: "GAMMA" },
      ],
    });
    expect(result.replacements).toBe(2);
    const content = (await tools.handlers.readFile({ path: "multi.txt" })).content;
    expect(content).toContain("ALPHA");
    expect(content).toContain("GAMMA");

    const before = content;
    const message = await rejectionMessage(() =>
      tools.handlers.multiEdit({
        path: "multi.txt",
        edits: [
          { target: "beta", replacement: "BETA" },
          { target: "does-not-exist", replacement: "x" },
        ],
      }),
    );
    expect(message).toContain("no changes were written");
    expect((await tools.handlers.readFile({ path: "multi.txt" })).content).toBe(before);
  });

  test("multiEdit refuses a target that matches twice instead of editing only the first (AUD-L10)", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "multi-dup.txt", content: "same\nsame\n" });
    const message = await rejectionMessage(() =>
      tools.handlers.multiEdit({ path: "multi-dup.txt", edits: [{ target: "same", replacement: "x" }] }),
    );
    expect(message).toContain("matches 2 times");
    expect(message).toContain("no changes were written");
    expect(readFileSync(path.join(active, "multi-dup.txt"), "utf8")).toBe("same\nsame\n");
  });

  test("glob returns paths relative to the scoped cwd", async () => {
    const tools = toolset();
    await tools.handlers.mkdir({ path: "search/nested" });
    await tools.handlers.writeFile({ path: "search/nested/a.ts", content: "export const a = 1;\n" });
    await tools.handlers.writeFile({ path: "search/b.ts", content: "export const b = 2;\n" });
    await tools.handlers.writeFile({ path: "search/c.js", content: "module.exports = 3;\n" });

    const result = await tools.handlers.glob({ pattern: "**/*.ts", cwd: "search" });
    expect(result.matches.sort()).toEqual(["b.ts", "nested/a.ts"]);
  });

  test("grep finds matching lines and rejects an invalid pattern", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "grep/sample.ts", content: "const needle = 1;\nconst straw = 2;\n" });
    const result = await tools.handlers.grep({ pattern: "needle" });
    const hit = result.matches.find((match) => match.text.includes("needle"));
    expect(hit).toBeDefined();
    expect(hit?.line).toBe(1);
    expect(hit?.path.endsWith("sample.ts")).toBe(true);

    expect(await rejectionMessage(() => tools.handlers.grep({ pattern: "[" }))).toContain("Invalid regular expression");
  });

  test("dotfiles that are configuration stay visible, credential files do not (AUD-M18a)", async () => {
    const tools = toolset();
    await tools.handlers.mkdir({ path: "dots/.github" });
    await tools.handlers.writeFile({ path: "dots/.gitignore", content: "node_modules\n" });
    await tools.handlers.writeFile({ path: "dots/.env.example", content: "TOKEN=example\n" });
    await tools.handlers.writeFile({ path: "dots/.env", content: "TOKEN=secret-canary\n" });
    await tools.handlers.writeFile({ path: "dots/.github/ci.yml", content: "name: ci\n" });

    const globbed = await tools.handlers.glob({ pattern: "dots/**/*" });
    expect(globbed.matches).toContain("dots/.gitignore");
    expect(globbed.matches).toContain("dots/.env.example");
    expect(globbed.matches).toContain("dots/.github/ci.yml");
    expect(globbed.matches).not.toContain("dots/.env");

    const grepped = await tools.handlers.grep({ pattern: "TOKEN", path: "dots" });
    expect(grepped.matches.some((match) => match.path.endsWith(".env.example"))).toBe(true);
    expect(grepped.matches.every((match) => !match.path.endsWith(".env"))).toBe(true);
  });

  test("grep does not hang on a catastrophic regex (AUD-M18a)", async () => {
    // 200 pathological lines: an unbounded host-thread loop blocks for minutes on this file.
    const lines = Array.from({ length: 200 }, () => "a".repeat(30) + "!").join("\n");
    writeFileSync(path.join(active, "redos.txt"), lines + "\n", "utf8");
    const tools = toolset();
    const startedAt = Date.now();
    const result = await tools.handlers.grep({ pattern: "(a+)+$", path: "redos.txt" });
    expect(result.matches).toEqual([]);
    expect(Date.now() - startedAt).toBeLessThan(15_000);
  }, 30_000);

  test("listDir walks one level and stat reports files", async () => {
    const tools = toolset();
    await tools.handlers.mkdir({ path: "tree/child" });
    await tools.handlers.writeFile({ path: "tree/file.txt", content: "x" });
    await tools.handlers.writeFile({ path: "tree/child/deep.txt", content: "xy" });

    const listing = await tools.handlers.listDir({ path: "tree" });
    const names = listing.entries.map((entry) => entry.name).sort();
    expect(names).toEqual(["child", "file.txt"]);
    expect(listing.entries.find((entry) => entry.name === "child")?.isDir).toBe(true);
    expect(listing.entries.find((entry) => entry.name === "file.txt")?.isDir).toBe(false);

    const deep = await tools.handlers.listDir({ path: "tree", maxDepth: 2 });
    expect(deep.entries.map((entry) => entry.name)).toContain("deep.txt");

    const stat = await tools.handlers.stat({ path: "tree/file.txt" });
    expect(stat.isFile).toBe(true);
    expect(stat.isDir).toBe(false);
    expect(stat.sizeBytes).toBe(1);
  });

  test("moveFile relocates a file and deleteFile removes it", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "movable.txt", content: "move me" });
    const moved = await tools.handlers.moveFile({ from: "movable.txt", to: "nested/moved.txt" });
    expect(moved.to.endsWith("moved.txt")).toBe(true);
    expect(existsSync(path.join(active, "movable.txt"))).toBe(false);
    expect((await tools.handlers.readFile({ path: "nested/moved.txt" })).content).toBe("move me");

    const deleted = await tools.handlers.deleteFile({ path: "nested/moved.txt" });
    expect(deleted.deleted).toBe(true);
    expect(existsSync(path.join(active, "nested/moved.txt"))).toBe(false);
  });

  test("moveFile refuses to move the active folder root (AUD-L10)", () => {
    const tools = toolset();
    expect(() => tools.handlers.moveFile({ from: ".", to: "elsewhere" })).toThrow(/active folder root/);
  });

  test("deleteFile removes a broken symlink (AUD-L10)", () => {
    const link = path.join(active, "broken-link.txt");
    try {
      symlinkSync(path.join(active, "does-not-exist.txt"), link, "file");
    } catch {
      return; // Windows without Developer Mode cannot create symlinks: nothing to assert.
    }
    const tools = toolset();
    expect(() => tools.handlers.deleteFile({ path: "broken-link.txt" })).not.toThrow();
    expect(() => lstatSync(link)).toThrow();
  });

  test("deleteFile requires recursive for non-empty directories", async () => {
    const tools = toolset();
    await tools.handlers.writeFile({ path: "deep/file.txt", content: "x" });
    expect(await rejectionMessage(() => tools.handlers.deleteFile({ path: "deep" }))).toBeTruthy();
    expect((await tools.handlers.deleteFile({ path: "deep", recursive: true })).deleted).toBe(true);
    expect(existsSync(path.join(active, "deep"))).toBe(false);
  });

  test("deleteFile removes a directory link instead of the directory it points at (AUD-NEW-L02)", async () => {
    const tools = toolset();
    const victim = path.join(active, "delete-victim");
    mkdirSync(victim, { recursive: true });
    writeFileSync(path.join(victim, "important.txt"), "keep me", "utf8");

    // A junction needs no elevation on Windows and a symlink none on POSIX. recursive: true is the
    // dangerous spelling: a leaf that got dereferenced would take the whole target tree with it.
    const inward = path.join(active, "victim-link");
    const outward = path.join(active, "outside-link");
    expect(linkDirectory(victim, inward)).toBe(true);
    expect(linkDirectory(outside, outward)).toBe(true);
    try {
      expect((await tools.handlers.deleteFile({ path: "victim-link", recursive: true })).deleted).toBe(true);
      expect(existsSync(inward)).toBe(false);
      expect((await tools.handlers.deleteFile({ path: "outside-link", recursive: true })).deleted).toBe(true);
      expect(existsSync(outward)).toBe(false);
      expect(readFileSync(path.join(victim, "important.txt"), "utf8")).toBe("keep me");
      // The out-of-scope target is untouched too: the leaf is a link, not a handle to its target.
      expect(readFileSync(path.join(outside, "secret.txt"), "utf8")).toBe("outside-the-scope");
    } finally {
      for (const link of [inward, outward]) if (existsSync(link)) unlinkDirectoryLink(link);
    }
  });

  test("deleteFile removes a file link and keeps the file it points at (AUD-NEW-L02)", async () => {
    const target = path.join(active, "link-target.txt");
    writeFileSync(target, "keep me", "utf8");
    const link = path.join(active, "link-to-target.txt");
    try {
      symlinkSync(target, link, "file");
    } catch {
      return; // Windows without Developer Mode answers EPERM for a file symlink: nothing to assert.
    }
    const tools = toolset();
    expect((await tools.handlers.deleteFile({ path: "link-to-target.txt" })).deleted).toBe(true);
    expect(existsSync(link)).toBe(false);
    expect(readFileSync(target, "utf8")).toBe("keep me");
  });

  test("deleteFile refuses a parent reference and the active folder root (AUD-NEW-L02)", async () => {
    const tools = toolset();
    expect(await rejectionMessage(() => tools.handlers.deleteFile({ path: ".." }))).toContain(
      "path escapes the active folder",
    );
    expect(await rejectionMessage(() => tools.handlers.deleteFile({ path: "." }))).toContain(
      "refusing to delete the active folder root",
    );
    // Both refusals happen before the OS sees a path: the active folder and its parent still exist.
    expect(existsSync(active)).toBe(true);
    expect(existsSync(root)).toBe(true);
  });

  test("a CRLF file can be edited after readFile and keeps CRLF (AUD-H09)", async () => {
    const tools = toolset();
    writeFileSync(path.join(active, "crlf.txt"), "first line\r\nsecond line\r\nthird line\r\n", "utf8");

    const read = await tools.handlers.readFile({ path: "crlf.txt" });
    expect(read.content).toBe("first line\nsecond line\nthird line\n");

    // The model edits exactly what readFile showed it: LF on both sides of the match.
    const edited = await tools.handlers.editFile({
      path: "crlf.txt",
      target: "first line\nsecond line",
      replacement: "first line\nSECOND line",
    });
    expect(edited.replacements).toBe(1);
    expect(readFileSync(path.join(active, "crlf.txt"), "utf8")).toBe("first line\r\nSECOND line\r\nthird line\r\n");
  });

  test("multiEdit edits a CRLF file and keeps its line endings (AUD-H09)", async () => {
    const tools = toolset();
    writeFileSync(path.join(active, "crlf-multi.txt"), "alpha\r\nbeta\r\ngamma\r\n", "utf8");
    const result = await tools.handlers.multiEdit({
      path: "crlf-multi.txt",
      edits: [
        { target: "alpha\nbeta", replacement: "ALPHA\nBETA" },
        { target: "gamma", replacement: "GAMMA" },
      ],
    });
    expect(result.replacements).toBe(2);
    expect(readFileSync(path.join(active, "crlf-multi.txt"), "utf8")).toBe("ALPHA\r\nBETA\r\nGAMMA\r\n");
  });
});

describe("browsing the allowed directories (AUD-M06)", () => {
  test("browseDir works with no active folder and stays inside the allowed directory", () => {
    mkdirSync(path.join(active, "picker", "child"), { recursive: true });
    const scope = { activeFolder: null, allowedDirectories: [active] };

    const rootListing = browseDir(scope);
    expect(rootListing.path).toBe(resolveRealPath(active));
    expect(rootListing.parent).toBeNull();
    expect(rootListing.entries.length).toBeGreaterThan(0);

    const moved = browseDir(scope, path.join(active, "picker"));
    expect(moved.path).toBe(resolveRealPath(path.join(active, "picker")));
    // The parent is offered because it is the allowed root itself.
    expect(moved.parent).toBe(resolveRealPath(active));
    expect(moved.entries.map((entry) => entry.name)).toEqual(["child"]);
  });

  test("browseDir moves to a sibling allowed directory and refuses anything outside", () => {
    const sibling = path.join(root, "sibling");
    mkdirSync(sibling, { recursive: true });
    const scope = { activeFolder: active, allowedDirectories: [active, sibling] };

    const reached = browseDir(scope, sibling);
    expect(reached.path).toBe(resolveRealPath(sibling));

    const plain = { activeFolder: active, allowedDirectories: [active] };
    expect(() => browseDir(plain, outside)).toThrow(/outside every allowed directory/);
    expect(() => browseDir(plain, "../outside")).toThrow(/outside every allowed directory/);
    expect(() => browseDir({ activeFolder: null, allowedDirectories: [] })).toThrow(/no active folder/);
  });
});

describe("directory scope guard", () => {
  test("../ traversal is rejected", async () => {
    const tools = toolset();
    const message = await rejectionMessage(() => tools.handlers.readFile({ path: "../outside/secret.txt" }));
    expect(message).toContain("escapes the active folder");
  });

  test("an absolute path outside the active folder is rejected", async () => {
    const tools = toolset();
    const message = await rejectionMessage(() => tools.handlers.readFile({ path: path.join(outside, "secret.txt") }));
    expect(message).toContain("escapes the active folder");
  });

  test("paths outside every allowed directory are rejected", async () => {
    const tools = toolset({ allowedDirectories: [path.join(active, "allowed-only")] });
    mkdirSync(path.join(active, "allowed-only"), { recursive: true });
    await tools.handlers.writeFile({ path: "allowed-only/ok.txt", content: "ok" });
    const message = await rejectionMessage(() => tools.handlers.readFile({ path: "notes-not-allowed.txt" }));
    expect(message).toContain("outside every allowed directory");
  });

  test("NUL bytes are rejected", async () => {
    const tools = toolset();
    const message = await rejectionMessage(() => tools.handlers.readFile({ path: "notes\u0000.txt" }));
    expect(message.toLowerCase()).toContain("nul");
  });

  test("symlink escapes are rejected", async () => {
    const linkPath = path.join(active, "escape-link.txt");
    try {
      symlinkSync(path.join(outside, "secret.txt"), linkPath, "file");
    } catch {
      // Windows without Developer Mode / admin cannot create symlinks: nothing to assert.
      return;
    }
    const tools = toolset();
    const message = await rejectionMessage(() => tools.handlers.readFile({ path: "escape-link.txt" }));
    expect(message).toMatch(/outside|symlink/i);
  });

  test("a missing active folder fails closed", async () => {
    const tools = toolset({ activeFolder: null });
    const message = await rejectionMessage(() => tools.handlers.listDir({}));
    expect(message).toContain("no active folder");
  });
});

describe("blocked commands and shell", () => {
  test("destructive commands are rejected before spawn", async () => {
    const tools = toolset();
    const message = await rejectionMessage(() => tools.handlers.bash({ command: "rm -rf /" }));
    expect(message).toContain("blocked by workstation policy");
  });

  test("an unparsable blocked pattern blocks everything (fail closed)", async () => {
    expect(() => assertCommandAllowed("echo hello", effectiveBlockedPatterns(["["]))).toThrow(/blocked/);
    const tools = toolset({ blockedCommands: ["["] });
    const message = await rejectionMessage(() => tools.handlers.bash({ command: "echo hello" }));
    expect(message).toContain("blocked by workstation policy");
  });

  test("disabling blockedCommandsEnabled skips presets, custom patterns, and shape checks while keeping defaults intact", async () => {
    expect(DEFAULT_BLOCKED_COMMANDS.length).toBeGreaterThan(0);
    // Inline interpreter command is blocked by both built-in presets and shape gate when enabled.
    const enabledTools = toolset({ blockedCommandsEnabled: true, blockedCommands: ["custom-blocked-word"] });
    expect(
      await rejectionMessage(() => enabledTools.handlers.bash({ command: "bun -e \"console.log('hi')\"" })),
    ).toContain("blocked by workstation policy");
    expect(
      await rejectionMessage(() => enabledTools.handlers.bash({ command: "echo custom-blocked-word" })),
    ).toContain("blocked by workstation policy");

    // When disabled, built-in presets, custom patterns, and shape checks are not enforced.
    const disabledTools = toolset({ blockedCommandsEnabled: false, blockedCommands: ["custom-blocked-word", "["] });
    const fg = await disabledTools.handlers.bash({ command: "echo custom-blocked-word", timeoutMs: 30_000 });
    expect(fg.kind).toBe("foreground");
    expect(fg.exitCode).toBe(0);
    expect(fg.stdout.text).toContain("custom-blocked-word");

    const inlineRun = await disabledTools.handlers.bash({
      command: 'bun -e "console.log(12345)"',
      timeoutMs: 30_000,
    });
    expect(inlineRun.exitCode).toBe(0);
    expect(inlineRun.stdout.text).toContain("12345");

    // Background spawns also respect blockedCommandsEnabled: false.
    const bg = await disabledTools.handlers.bash({
      command: "echo bg-unblocked",
      background: true,
    });
    expect(bg.kind).toBe("background");
    expect(bg.procId).toBeTruthy();
  }, 30_000);

  test("a spawn spelling is refused only while the toggle is on (invariant 4)", async () => {
    // The structural rules (AUD-NEW-L04) sit inside the same gate, so invariant 4 keeps them behind
    // the per-workstation toggle instead of turning them into an unconditional kill switch.
    const enabled = toolset();
    expect(await rejectionMessage(() => enabled.handlers.bash({ command: "start-process calc" }))).toMatch(
      /refused|blocked by workstation policy/,
    );

    // "start-process" is not a cmd.exe builtin and not a POSIX command, so with the gate off the shell
    // itself answers "not recognized"; only the absence of a gate refusal is asserted, not exit 0.
    const disabled = toolset({ blockedCommandsEnabled: false });
    const result = await disabled.handlers.bash({ command: "start-process calc", timeoutMs: 30_000 });
    expect(result.kind).toBe("foreground");
    expect(result.stdout.text + result.stderr.text).not.toMatch(/refused|blocked by workstation policy/);
  }, 30_000);

  test("resolveShell maps each preference to an executable and argv prefix", () => {
    const cmd = resolveShell({ shell: "cmd" });
    if (process.platform === "win32") {
      expect(cmd.executable.toLowerCase()).toContain("cmd");
      expect(cmd.args).toEqual(["/d", "/s", "/c"]);
    } else {
      expect(cmd.fallback).toBe(true);
    }

    const custom = resolveShell({ shell: "custom", customPath: process.platform === "win32" ? "cmd.exe" : "/bin/sh" });
    expect(custom.fallback).toBe(false);
    expect(custom.args).toEqual(["-c"]);
  });

  test("echo hello runs in the configured shell", async () => {
    const tools = toolset();
    const result = await tools.handlers.bash({ command: "echo hello", timeoutMs: 30_000 });
    expect(result.kind).toBe("foreground");
    expect(result.exitCode).toBe(0);
    expect(result.stdout.text.toLowerCase()).toContain("hello");
    expect(result.stdout.truncated).toBe(false);
  }, 30_000);

  test("stdout is truncated at 256KB with the flag set", async () => {
    writeFileSync(path.join(active, "emit.js"), "console.log('x'.repeat(400000));\n", "utf8");
    const tools = toolset();
    const result = await tools.handlers.bash({ command: "bun emit.js", timeoutMs: 60_000 });
    expect(result.exitCode).toBe(0);
    expect(result.stdout.truncated).toBe(true);
    expect(result.stdout.text.length).toBeLessThanOrEqual(256 * 1024);
  }, 30_000);

  test("a command exceeding its timeout reports a killed tree", async () => {
    writeFileSync(path.join(active, "sleepy.js"), "setInterval(() => {}, 1000);\n", "utf8");
    const tools = toolset();
    const result = await tools.handlers.bash({ command: "bun sleepy.js", timeoutMs: 1_000 });
    expect(result.exitCode).toBeNull();
    expect(result.stderr.text).toContain("timed out");
  }, 30_000);

  test("bash returns after the command exits even when a grandchild holds the pipe (AUD-M18b)", async () => {
    writeFileSync(
      path.join(active, "holder.js"),
      'Bun.spawn(["bun", "-e", "setTimeout(() => {}, 20000)"], { stdin: "ignore", stdout: "inherit", stderr: "inherit" });\n' +
        'console.log("holder-exited");\n' +
        "process.exit(0);\n",
      "utf8",
    );
    const tools = toolset();
    const startedAt = Date.now();
    const result = await tools.handlers.bash({ command: "bun holder.js", timeoutMs: 60_000 });
    expect(result.stdout.text).toContain("holder-exited");
    // Without the drain deadline this waits for the grandchild: 20s and more.
    expect(Date.now() - startedAt).toBeLessThan(8_000);
  }, 60_000);
});

describe("quote-aware command gate (AUD-H03)", () => {
  const patterns = effectiveBlockedPatterns([]);

  /** Must pass: the audit's false positives, all of them ordinary development commands. */
  const MUST_PASS = [
    "python -m pip install -r requirements.txt",
    "node server.js -p 3000",
    "bun script.ts -p 8080",
    "php artisan serve -p 8000",
    "python app.py -c config.yaml",
    "python train.py -e 10",
    "node -r dotenv/config app.js",
    'git commit -m "a & $b"',
    'git commit -m "graceful shutdown"',
    "grep shutdown src/",
    'echo "cost; $5"',
    "deno run app.ts",
    "node --version",
    "php -S localhost:8000",
  ];

  /** Refused by the pattern list: the prose around them passes, the command itself does not. */
  const LIST_BLOCK = ["shutdown /s /t 0", "sudo shutdown -h now", "echo done && reboot"];

  /** Refused by the shape check: one spelling per bypass the audit lists. */
  const SHAPE_BLOCK = [
    'bash -lc "rm -rf /"',
    'sh -c "rm -rf /"',
    "r\\m -rf /",
    "(rm -rf /)",
    "echo $(rm -rf /)",
    '`rm -rf /`',
    "python3 -",
    "bash",
    "pwsh -en VwBlAGwAYwBvAG0AZQA=",
    "pwsh -enc VwBlAGwAYwBvAG0AZQA=",
    "powershell -e x",
    "powershell -comm whoami",
    "powershell -NoProfile -EncodedCommand UgA=",
    '/usr/bin/deno eval "console.log(1)"',
    'C:/tools/deno.exe eval "console.log(1)"',
    'C:\\Tools\\deno.exe eval "console.log(1)"',
    '/usr/bin/env node -e "1"',
    "\"C:/Program Files/nodejs/node.exe\" -p 1",
    "node -e 1",
    "node -p 1",
    "bun -e 1",
    "perl -wle 1",
    "ruby -e 1",
    "php -r 1",
  ];

  /** Safe spellings the same rules must keep working. */
  const MUST_PASS_EDGE = [
    "powershell -NoProfile -File deploy.ps1",
    "powershell -ExecutionPolicy Bypass -File x.ps1",
    "/usr/bin/node app.js",
    '"/usr/bin/node" app.js',
    "rm -rf build/",
    'echo "abc; def" > out.txt',
    "cat notes.txt",
  ];

  test("normal dev commands pass both the list and the shape check", () => {
    for (const command of MUST_PASS) {
      expect(isCommandBlocked(command, DEFAULT_BLOCKED_COMMANDS).blocked).toBe(false);
      expect(() => assertCommandAllowed(command, patterns)).not.toThrow();
    }
  });

  test("the same prose does not launder a real command", () => {
    for (const command of ["shutdown /s /t 0", "sudo shutdown -h now", "echo done && reboot"]) {
      expect(isCommandBlocked(command, DEFAULT_BLOCKED_COMMANDS).blocked).toBe(true);
    }
    // The outer string is clean text; only the nested payload carries the command.
    expect(isCommandBlocked('bash -c "shutdown /s /t 0"', DEFAULT_BLOCKED_COMMANDS).blocked).toBe(false);
    expect(() => assertCommandAllowed('bash -c "shutdown /s /t 0"', patterns)).toThrow(/blocked by workstation policy/);
  });

  test("bypass spellings are refused by the shape check and never reach a shell", async () => {
    const tools = toolset();
    for (const command of SHAPE_BLOCK) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
    for (const command of LIST_BLOCK) {
      // Prose alone must not be blocked; the command at command position must be.
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/blocked by workstation policy/);
    }
  }, 30_000);

  test("a command substitution inside a redirect target is still a command", () => {
    for (const command of ["echo hi > $(node -e 1)", "cat <<< $(rm -rf /)", "cat < $(python -c 1)"]) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
    }
  });

  test("a heredoc-fed interpreter and a piped one are refused", async () => {
    const tools = toolset();
    const commands = ["node <<EOF\nconsole.log(1)\nEOF", "python3 <<'PY'\nprint(1)\nPY", "echo x | python3"];
    for (const command of commands) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
  }, 30_000);

  test("safe spellings the same rules must keep working", () => {
    for (const command of MUST_PASS_EDGE) {
      expect(() => assertCommandAllowed(command, patterns)).not.toThrow();
    }
  });

  test("unterminated syntax is refused instead of guessed, and nothing is spawned", async () => {
    const marker = path.join(active, "gate-marker.txt");
    const commands = [
      'echo "abc',
      "echo 'abc",
      "echo $(rm -rf /",
      "(rm -rf /",
      "node <<EOF\nconsole.log(1)",
      "echo hi \\",
    ];
    const tools = toolset();
    for (const command of commands) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
    // The gate runs before the spawn: no command ever ran, so the marker cannot exist.
    expect(existsSync(marker)).toBe(false);
  }, 30_000);
});

describe("wrapper prefixes and attached switches (AUD-H03)", () => {
  const patterns = effectiveBlockedPatterns([]);

  /**
   * Every one of these hands its argument to a shell, so the shell is the verb the gate must judge.
   * The first entry is the verified bypass: the same pipeline ending in a bare "bash" was refused
   * while "nice bash" was allowed, because the wrapper was only stripped in first position.
   */
  const WRAPPED_SHELL = [
    "echo c2NodGFza3MgL2NyZWF0ZSAvdG4geA== | openssl enc -a -d -A | nice bash",
    "nice -n 5 bash",
    "timeout 10 bash",
    "xargs bash",
    "env -i bash",
    "setsid bash",
    "stdbuf -oL bash",
    // Nested wrappers and wrapper option values: the verb is still the shell behind them.
    "nice -n 5 timeout 10 bash",
    "xargs -I {} bash",
    "env -u FOO bash",
    "sudo -u root bash",
    "timeout -s KILL 10 bash",
    "noop=1 nohup chrt -f 1 bash",
  ];

  /** A shell name that is not in verb position stays ordinary text. */
  const STILL_ALLOWED = [
    'git commit -m "bash fixes"',
    "grep -rn shutdown src",
    "python -m pip install -r requirements.txt",
    "node server.js -p 3000",
    "find . -name '*.log' | xargs wc -l",
  ];

  /** The attached spelling of an inline switch carries the same code as the separate argument. */
  const ATTACHED_INLINE = ["python -cpass", "python3 -cpass", 'node -e"1"', "bun -e1", "perl -e'1'", "ruby -e'1'", "php -r'1'"];

  test("a wrapper cannot become the verb that hides the shell behind it", async () => {
    const tools = toolset();
    for (const command of WRAPPED_SHELL) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
  }, 30_000);

  test("a shell name outside the verb position is still ordinary text", () => {
    for (const command of STILL_ALLOWED) {
      expect(() => assertCommandAllowed(command, patterns)).not.toThrow();
    }
  });

  test("an attached inline switch is refused like its separate-argument form", async () => {
    const tools = toolset();
    for (const command of ATTACHED_INLINE) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
  }, 30_000);
});

describe("background processes", () => {
  test("start, read output, list and kill", async () => {
    writeFileSync(path.join(active, "bg.js"), "console.log('bg-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    const tools = ownedToolset("client-bg");

    const started = await tools.handlers.bash({ command: "bun bg.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;
    expect(started.pid).toBeGreaterThan(0);

    const sawOutput = await waitFor(async () => {
      const output = await tools.handlers.procOutput({ procId: started.procId });
      return output.stdout.includes("bg-ready");
    });
    expect(sawOutput).toBe(true);

    const listed = await tools.handlers.procList();
    expect(listed.procs.find((proc) => proc.procId === started.procId)?.status).toBe("running");

    const killed = await tools.handlers.procKill({ procId: started.procId });
    expect(killed.killed).toBe(true);
    const after = await tools.handlers.procOutput({ procId: started.procId });
    expect(after.status).toBe("killed");

    // Idempotent: a second kill touches nothing and says so.
    expect((await tools.handlers.procKill({ procId: started.procId })).killed).toBe(false);
  }, 30_000);

  test("a job started by one execution is still there for the next execution of the same owner", async () => {
    writeFileSync(path.join(active, "survivor.js"), "console.log('survivor-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    const first = ownedToolset("client-a");
    const second = ownedToolset("client-a");

    const started = await first.handlers.bash({ command: "bun survivor.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;

    try {
      const listed = await second.handlers.procList();
      expect(listed.procs.find((proc) => proc.procId === started.procId)?.status).toBe("running");

      const sawOutput = await waitFor(async () => {
        const output = await second.handlers.procOutput({ procId: started.procId });
        return output.stdout.includes("survivor-ready");
      });
      expect(sawOutput).toBe(true);
      expect((await second.handlers.procOutput({ procId: started.procId })).status).toBe("running");

      // The second execution can also feed the job it inherited.
      expect((await second.handlers.procInput({ procId: started.procId, input: "line\n" })).written).toBe(5);

      expect((await second.handlers.procKill({ procId: started.procId })).killed).toBe(true);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("an exited entry is readable until the TTL and then pruned away", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "quick.js"), "console.log('quick-exit');\n", "utf8");
    const tools = ownedToolset("client-t");

    const started = await tools.handlers.bash({ command: "bun quick.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;

    expect(await waitFor(() => procInfo(started.procId)?.status === "exited")).toBe(true);
    expect(procInfo(started.procId)?.exitCode).toBe(0);

    const output = await tools.handlers.procOutput({ procId: started.procId });
    expect(output.status).toBe("exited");
    expect(output.exitCode).toBe(0);
    expect(output.stdout).toContain("quick-exit");

    // Only the exported clock seam: no timer mocks, no waiting five real minutes.
    expect(pruneRegistry(Date.now() + EXITED_TTL_MS + 1)).toBe(1);
    expect(listProcesses()).toEqual([]);
    expect(await rejectionMessage(() => tools.handlers.procOutput({ procId: started.procId }))).toContain("unknown process");
  }, 30_000);

  test("admission refuses a new spawn at the cap and never evicts a running job", () => {
    const now = Date.now();
    const running = (id: string, startedAt = now) => ({ procId: id, status: "running" as const, startedAt });
    const fill = (count: number) => Array.from({ length: count }, (_, index) => running("r" + index));

    expect(MAX_TRACKED_PROCESSES).toBe(32);
    expect(planAdmission(fill(32), now)).toEqual({ evict: [], allowed: false });

    const partlyExited = [...fill(31), { procId: "e1", status: "exited" as const, startedAt: now }];
    expect(planAdmission(partlyExited, now)).toEqual({ evict: ["e1"], allowed: true });

    const withExpired = [
      ...fill(30),
      { procId: "x1", status: "exited" as const, startedAt: now - EXITED_TTL_MS - 1000 },
      { procId: "x2", status: "killed" as const, startedAt: now - EXITED_TTL_MS - 2000 },
    ];
    const plan = planAdmission(withExpired, now);
    expect(plan.allowed).toBe(true);
    expect(plan.evict.sort()).toEqual(["x1", "x2"]);
  });

  test("procKill on a finished entry is a no-op that signals nothing", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "finished.js"), "console.log('finished');\n", "utf8");
    const tools = ownedToolset("client-k");

    const started = await tools.handlers.bash({ command: "bun finished.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;
    expect(await waitFor(() => procInfo(started.procId)?.status === "exited")).toBe(true);

    // The pid may already belong to an unrelated process: no signal, no state change.
    expect((await tools.handlers.procKill({ procId: started.procId })).killed).toBe(false);
    expect((await tools.handlers.procKill({ procId: started.procId })).killed).toBe(false);

    const output = await tools.handlers.procOutput({ procId: started.procId });
    expect(output.status).toBe("exited");
    expect(output.exitCode).toBe(0);
  }, 30_000);

  test("agent shutdown empties the registry", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "shutdown.js"), "setInterval(() => {}, 1000);\n", "utf8");
    writeFileSync(path.join(active, "shutdown-done.js"), "console.log('done');\n", "utf8");
    const tools = ownedToolset("client-z");

    const one = await tools.handlers.bash({ command: "bun shutdown.js", background: true });
    const two = await tools.handlers.bash({ command: "bun shutdown.js", background: true });
    const three = await tools.handlers.bash({ command: "bun shutdown-done.js", background: true });
    expect([one.kind, two.kind, three.kind]).toEqual(["background", "background", "background"]);
    if (three.kind !== "background") return;
    expect(await waitFor(() => procInfo(three.procId)?.status === "exited")).toBe(true);

    expect(killAllProcesses()).toBe(3);
    expect(registrySize()).toBe(0);
    expect(listProcesses()).toEqual([]);
    expect(killAllProcesses()).toBe(0);
  }, 30_000);
});

/**
 * The v1.3.0 lifecycle surface. Every call goes through the same handlers the sandbox sees, so an
 * owner argument, a policy bypass or an escalated soft stop added later fails here first.
 */
describe("background process lifecycle (proc.*)", () => {
  const DAEMON = "bun daemon.js";
  /**
   * A child that survives a soft stop: on Windows "taskkill /pid N /T" without /F cannot end a
   * console child, and on POSIX the shell ignores SIGTERM and the child registers a no-op handler.
   */
  const STUBBORN = process.platform === "win32" ? "bun stubborn.js" : 'trap "" TERM; bun stubborn.js';

  type Background = { kind: "background"; procId: string; pid: number };

  beforeAll(() => {
    writeFileSync(path.join(active, "daemon.js"), "console.log('daemon-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    writeFileSync(path.join(active, "quick.js"), "console.log('quick-done');\n", "utf8");
    writeFileSync(
      path.join(active, "stubborn.js"),
      "process.on('SIGTERM', () => {});\nconsole.log('stubborn-ready');\nsetInterval(() => {}, 1000);\n",
      "utf8",
    );
    writeFileSync(
      path.join(active, "lines.js"),
      "for (let i = 1; i <= 5; i += 1) console.log('line-' + i);\nconsole.error('err-1');\nsetInterval(() => {}, 1000);\n",
      "utf8",
    );
    writeFileSync(path.join(active, "noisy.js"), "console.log('x'.repeat(400000));\n", "utf8");
  });

  /** procStart's documented envelope, asserted in one place so every test can destructure it. */
  async function startJob(tools: ReturnType<typeof ownedToolset>, args: Record<string, unknown>): Promise<Background> {
    const started = (await tools.handlers.procStart(args)) as Background;
    expect(Object.keys(started).sort()).toEqual(["kind", "pid", "procId"]);
    expect(started.kind).toBe("background");
    expect(started.procId).toBeTruthy();
    expect(started.pid).toBeGreaterThan(0);
    return started;
  }

  /** The owner's own listing entry; a missing entry fails with the id in the message. */
  async function listed(tools: ReturnType<typeof ownedToolset>, procId: string) {
    const entry = (await tools.handlers.procList()).procs.find((proc) => proc.procId === procId);
    if (!entry) throw new Error("process is not listed: " + procId);
    return entry;
  }

  function waitForOutput(tools: ReturnType<typeof ownedToolset>, procId: string, marker: string): Promise<boolean> {
    return waitFor(async () => (await tools.handlers.procOutput({ procId })).stdout.includes(marker));
  }

  test("procStart spawns a background job with the documented envelope", async () => {
    const tools = ownedToolset("client-proc-start");
    try {
      const started = await startJob(tools, { command: DAEMON, description: "accepted and ignored" });
      const status = await tools.handlers.procStatus({ procId: started.procId });
      expect(status.pid).toBe(started.pid);
      expect(status.status).toBe("running");
      expect(status.command).toBe(DAEMON);
      // A live pid, not a placeholder: the child actually runs in the active folder.
      expect(await waitForOutput(tools, started.procId, "daemon-ready")).toBe(true);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStart enforces the blocked-command gate exactly like bash", async () => {
    const guarded = ownedToolset("client-proc-gate");
    expect(await rejectionMessage(() => guarded.handlers.procStart({ command: "rm -rf /" }))).toContain(
      "blocked by workstation policy",
    );
    // Refused before the spawn, so the owner's table stays empty.
    expect((await guarded.handlers.procList()).procs).toEqual([]);

    const custom = ownedToolset("client-proc-gate-custom", { blockedCommands: ["custom-blocked-word"] });
    expect(
      await rejectionMessage(() => custom.handlers.procStart({ command: "echo custom-blocked-word" })),
    ).toContain("blocked by workstation policy");

    // Disabling enforcement on the workstation allows the same command, exactly as bash does.
    const unguarded = ownedToolset("client-proc-gate-off", {
      blockedCommandsEnabled: false,
      blockedCommands: ["custom-blocked-word"],
    });
    try {
      const allowed = await startJob(unguarded, { command: "echo custom-blocked-word" });
      expect(await waitForOutput(unguarded, allowed.procId, "custom-blocked-word")).toBe(true);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStart refuses a cwd outside the scope, a file and a missing directory", async () => {
    const tools = ownedToolset("client-proc-cwd");
    writeFileSync(path.join(active, "not-a-dir.txt"), "x", "utf8");

    expect(await rejectionMessage(() => tools.handlers.procStart({ command: DAEMON, cwd: outside }))).toContain(
      "escapes the active folder",
    );
    expect(await rejectionMessage(() => tools.handlers.procStart({ command: DAEMON, cwd: "../outside" }))).toContain(
      "escapes the active folder",
    );
    expect(await rejectionMessage(() => tools.handlers.procStart({ command: DAEMON, cwd: "not-a-dir.txt" }))).toContain(
      "not a directory",
    );
    expect(await rejectionMessage(() => tools.handlers.procStart({ command: DAEMON, cwd: "missing-dir" }))).toMatch(
      /no such file|ENOENT/i,
    );
    // Nothing reached the registry.
    expect((await tools.handlers.procList()).procs).toEqual([]);
  }, 30_000);

  test("procStart and bash({ background: true }) land in the same owner-scoped table", async () => {
    const tools = ownedToolset("client-proc-shared");
    const other = ownedToolset("client-proc-shared-other");
    try {
      const viaProc = await startJob(tools, { command: DAEMON });
      const viaBash = (await tools.handlers.bash({ command: DAEMON, background: true })) as Background;
      expect(viaBash.kind).toBe("background");

      const own = (await tools.handlers.procList()).procs.map((proc) => proc.procId).sort();
      expect(own).toEqual([viaProc.procId, viaBash.procId].sort());
      // One spawn path, one visibility boundary: another connector sees neither.
      expect((await other.handlers.procList()).procs).toEqual([]);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procList reports a running job with the resolved cwd and the null lifecycle fields", async () => {
    const sub = path.join(active, "lifecycle-sub");
    mkdirSync(sub, { recursive: true });
    const tools = ownedToolset("client-proc-list");
    try {
      const job = await startJob(tools, { command: "bun ../daemon.js", cwd: "lifecycle-sub" });
      const entry = await listed(tools, job.procId);

      expect(Object.keys(entry).sort()).toEqual(
        ["command", "cwd", "endedAt", "exitCode", "pid", "procId", "signal", "startedAt", "status", "uptimeMs"].sort(),
      );
      // cwd is the resolved spawn dir, not the argument as typed.
      expect(path.isAbsolute(entry.cwd)).toBe(true);
      expect(resolveRealPath(entry.cwd)).toBe(resolveRealPath(sub));
      expect(entry.command).toBe("bun ../daemon.js");
      expect(entry.pid).toBe(job.pid);
      expect(entry.status).toBe("running");
      expect(entry.exitCode).toBeNull();
      expect(entry.signal).toBeNull();
      expect(entry.endedAt).toBeNull();
      expect(entry.uptimeMs).toBeGreaterThanOrEqual(0);
      expect(Number.isNaN(Date.parse(entry.startedAt))).toBe(false);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procList keeps endedAt and freezes uptimeMs once the child exits", async () => {
    const tools = ownedToolset("client-proc-frozen");
    const job = await startJob(tools, { command: "bun quick.js" });
    expect(await waitFor(() => procInfo(job.procId)?.status === "exited")).toBe(true);

    const first = await listed(tools, job.procId);
    expect(first.status).toBe("exited");
    expect(first.exitCode).toBe(0);
    expect(first.signal).toBeNull();
    expect(typeof first.endedAt).toBe("string");
    expect(Date.parse(first.endedAt)).toBeGreaterThanOrEqual(Date.parse(first.startedAt));

    await Bun.sleep(150);
    const second = await listed(tools, job.procId);
    expect(second.endedAt).toBe(first.endedAt);
    expect(second.uptimeMs).toBe(first.uptimeMs);
  }, 30_000);

  test("procStatus returns the metadata, both streams and a tailLines slice", async () => {
    const tools = ownedToolset("client-proc-status");
    try {
      const job = await startJob(tools, { command: "bun lines.js" });
      expect(await waitForOutput(tools, job.procId, "line-5")).toBe(true);

      const status = await tools.handlers.procStatus({ procId: job.procId });
      expect(Object.keys(status).sort()).toEqual(
        [
          "command",
          "cwd",
          "endedAt",
          "exitCode",
          "pid",
          "procId",
          "signal",
          "startedAt",
          "status",
          "stderr",
          "stderrTruncated",
          "stdout",
          "stdoutTruncated",
          "uptimeMs",
        ].sort(),
      );
      expect(status.procId).toBe(job.procId);
      expect(status.pid).toBe(job.pid);
      expect(status.status).toBe("running");
      expect(status.exitCode).toBeNull();
      expect(status.signal).toBeNull();
      expect(status.endedAt).toBeNull();
      expect(status.uptimeMs).toBeGreaterThanOrEqual(0);
      expect(path.isAbsolute(status.cwd)).toBe(true);
      expect(status.stdout.trim().split(/\r?\n/)).toEqual(["line-1", "line-2", "line-3", "line-4", "line-5"]);
      expect(status.stderr).toContain("err-1");
      expect(status.stdoutTruncated).toBe(false);
      expect(status.stderrTruncated).toBe(false);

      // tailLines keeps the last N lines of each stream, and nothing before them.
      const tailed = await tools.handlers.procStatus({ procId: job.procId, tailLines: 2 });
      expect(tailed.stdout.trim()).toBe("line-5");
      expect(tailed.stdout).not.toContain("line-1");
      expect(tailed.stderr).toContain("err-1");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStatus reports a child that exited on its own as exited with its exit code", async () => {
    const tools = ownedToolset("client-proc-status-exit");
    const job = await startJob(tools, { command: "bun quick.js" });
    expect(await waitFor(() => procInfo(job.procId)?.status === "exited")).toBe(true);

    const status = await tools.handlers.procStatus({ procId: job.procId });
    expect(status.status).toBe("exited");
    expect(status.exitCode).toBe(0);
    expect(status.signal).toBeNull();
    expect(typeof status.endedAt).toBe("string");
    expect(status.stdout).toContain("quick-done");
    expect(status.stderr).toBe("");
  }, 30_000);

  test("procStop stops a cooperative child gracefully, and only Windows survives its window", async () => {
    const tools = ownedToolset("client-proc-stop");
    try {
      const job = await startJob(tools, { command: DAEMON });
      expect(await waitForOutput(tools, job.procId, "daemon-ready")).toBe(true);

      const stopped = await tools.handlers.procStop({ procId: job.procId, graceMs: 750 });
      expect(stopped.procId).toBe(job.procId);
      if (process.platform === "win32") {
        // taskkill /pid N /T without /F cannot end a console child, so the soft stop has to come
        // back as still running on Windows; procKill is the only way out of that window.
        expect(stopped.stopped).toBe(false);
        expect(stopped.stillRunning).toBe(true);
        expect(stopped.status).toBe("running");
        // The state the call owns is restored, so a later hard kill is legal.
        const entry = await listed(tools, job.procId);
        expect(entry.status).toBe("running");
        expect(entry.signal).toBeNull();
        expect(entry.endedAt).toBeNull();
        expect((await tools.handlers.procKill({ procId: job.procId })).killed).toBe(true);
      } else {
        expect(stopped.stopped).toBe(true);
        expect(stopped.stillRunning).toBe(false);
        expect(stopped.status).toBe("stopped");
        expect((await listed(tools, job.procId)).status).toBe("stopped");
      }
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStop never escalates to a hard kill when its grace window expires", async () => {
    const tools = ownedToolset("client-proc-escalate");
    try {
      const job = await startJob(tools, { command: STUBBORN });
      expect(await waitForOutput(tools, job.procId, "stubborn-ready")).toBe(true);

      const startedAt = Date.now();
      const stopped = await tools.handlers.procStop({ procId: job.procId, graceMs: 1 });
      // The tiny window is respected: nowhere near the 3000ms default.
      expect(Date.now() - startedAt).toBeLessThan(2_000);
      expect(stopped.stopped).toBe(false);
      expect(stopped.stillRunning).toBe(true);
      expect(stopped.status).toBe("running");

      // Not escalated: the entry is intact, still running, and a hard kill is still available.
      const entry = await listed(tools, job.procId);
      expect(entry.status).toBe("running");
      expect(entry.endedAt).toBeNull();
      expect(await tools.handlers.procKill({ procId: job.procId })).toEqual({
        procId: job.procId,
        killed: true,
        status: "killed",
        signal: "SIGKILL",
      });
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStop clamps graceMs and answers a no-op for an already exited pid", async () => {
    const tools = ownedToolset("client-proc-clamp");
    try {
      const job = await startJob(tools, { command: STUBBORN });
      expect(await waitForOutput(tools, job.procId, "stubborn-ready")).toBe(true);

      for (const graceMs of [0, -1_000]) {
        const startedAt = Date.now();
        const stopped = await tools.handlers.procStop({ procId: job.procId, graceMs });
        // Clamped to a floor of 0: an immediate answer, not a throw and not a negative timer.
        expect(Date.now() - startedAt).toBeLessThan(2_000);
        expect(stopped.stopped).toBe(false);
        expect(stopped.stillRunning).toBe(true);
        expect(stopped.status).toBe("running");
      }

      // A finished entry is a no-op: its pid may already belong to a stranger (AUD-C07).
      const finished = await startJob(tools, { command: "bun quick.js" });
      expect(await waitFor(() => procInfo(finished.procId)?.status === "exited")).toBe(true);
      expect(await tools.handlers.procStop({ procId: finished.procId })).toEqual({
        procId: finished.procId,
        stopped: false,
        stillRunning: false,
        status: "exited",
        exitCode: 0,
      });
      // Still readable: a refused stop must not erase the entry.
      expect((await tools.handlers.procStatus({ procId: finished.procId })).status).toBe("exited");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("a procKill inside a procStop grace window owns the final state", async () => {
    const tools = ownedToolset("client-proc-race");
    try {
      const job = await startJob(tools, { command: STUBBORN });
      expect(await waitForOutput(tools, job.procId, "stubborn-ready")).toBe(true);

      // 10**9 is clamped to the 15s ceiling; the hard kill below ends the wait early.
      const pendingStop = tools.handlers.procStop({ procId: job.procId, graceMs: 10 ** 9 });
      await Bun.sleep(150);
      // "stopping" is alive: the soft stop is inside its window and the entry is still reachable.
      expect((await listed(tools, job.procId)).status).toBe("stopping");
      expect((await tools.handlers.procKill({ procId: job.procId })).killed).toBe(true);

      const stopped = await pendingStop;
      expect(stopped.procId).toBe(job.procId);
      expect(stopped.stopped).toBe(true);
      expect(stopped.stillRunning).toBe(false);
      // The stop never clobbers the kill that landed inside its window.
      expect(stopped.status).toBe("killed");

      const final = await tools.handlers.procStatus({ procId: job.procId });
      expect(final.status).toBe("killed");
      expect(final.signal).toBe("SIGKILL");
      expect(typeof final.endedAt).toBe("string");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procKill hard-kills with SIGKILL, echoes an explicit signal and leaves a finished entry alone", async () => {
    const tools = ownedToolset("client-proc-kill");
    try {
      const first = await startJob(tools, { command: DAEMON });
      expect(await tools.handlers.procKill({ procId: first.procId })).toEqual({
        procId: first.procId,
        killed: true,
        status: "killed",
        signal: "SIGKILL",
      });
      const afterKill = await tools.handlers.procStatus({ procId: first.procId });
      expect(afterKill.status).toBe("killed");
      expect(afterKill.signal).toBe("SIGKILL");
      expect(typeof afterKill.endedAt).toBe("string");

      // The signal override is backward compatible and is echoed back as sent. On Windows taskkill /T /F
      // terminates immediately ("killed"); on POSIX a catchable signal keeps the entry "stopping" until
      // proc.exited confirms termination (AUD-V15-H07).
      const second = await startJob(tools, { command: DAEMON });
      expect(await tools.handlers.procKill({ procId: second.procId, signal: "SIGTERM" })).toEqual({
        procId: second.procId,
        killed: true,
        status: process.platform === "win32" ? "killed" : "stopping",
        signal: "SIGTERM",
      });
      if (process.platform !== "win32") {
        expect(await waitFor(() => procInfo(second.procId)?.status === "killed")).toBe(true);
      }

      // A finished entry keeps its status and stays readable: nothing is signalled (AUD-C07).
      expect((await tools.handlers.procKill({ procId: first.procId })).killed).toBe(false);
      expect((await tools.handlers.procStatus({ procId: first.procId })).status).toBe("killed");

      // The override is validated, not handed to the OS.
      expect(await rejectionMessage(() => tools.handlers.procKill({ procId: second.procId, signal: "9" }))).toContain(
        "invalid signal",
      );
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStatus and procStop answer unknown process for another owner's job", async () => {
    const owner = ownedToolset("client-proc-own");
    const foreign = ownedToolset("client-proc-foreign");
    try {
      const job = await startJob(owner, { command: DAEMON });
      expect((await foreign.handlers.procList()).procs).toEqual([]);
      // Indistinguishable from an id that never existed, on purpose.
      expect(await rejectionMessage(() => foreign.handlers.procStatus({ procId: job.procId }))).toContain(
        "unknown process",
      );
      expect(await rejectionMessage(() => foreign.handlers.procStop({ procId: job.procId }))).toContain(
        "unknown process",
      );
      expect(await rejectionMessage(() => foreign.handlers.procOutput({ procId: job.procId }))).toContain(
        "unknown process",
      );
      expect(await rejectionMessage(() => foreign.handlers.procKill({ procId: job.procId }))).toContain(
        "unknown process",
      );

      // The owner still sees a live job: a foreign lookup signalled nothing.
      expect((await owner.handlers.procStatus({ procId: job.procId })).status).toBe("running");
      expect((await owner.handlers.procList()).procs.map((proc) => proc.procId)).toEqual([job.procId]);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("bash({ background: true }) keeps its envelope and procOutput gains the four new fields", async () => {
    const tools = ownedToolset("client-proc-compat");
    const started = (await tools.handlers.bash({ command: "bun quick.js", background: true })) as Background;
    expect(Object.keys(started).sort()).toEqual(["kind", "pid", "procId"]);
    expect(started.kind).toBe("background");
    expect(started.pid).toBeGreaterThan(0);
    expect(await waitFor(() => procInfo(started.procId)?.status === "exited")).toBe(true);

    const output = await tools.handlers.procOutput({ procId: started.procId });
    expect(Object.keys(output).sort()).toEqual(
      [
        "endedAt",
        "exitCode",
        "procId",
        "status",
        "stderr",
        "stderrTruncated",
        "stdout",
        "stdoutTruncated",
        "uptimeMs",
      ].sort(),
    );
    // The pins that were already here.
    expect(output.procId).toBe(started.procId);
    expect(output.status).toBe("exited");
    expect(output.exitCode).toBe(0);
    expect(output.stdout).toContain("quick-done");
    expect(output.stderr).toBe("");
    // The four v1.3.0 added.
    expect(output.stdoutTruncated).toBe(false);
    expect(output.stderrTruncated).toBe(false);
    expect(typeof output.endedAt).toBe("string");
    expect(output.uptimeMs).toBeGreaterThanOrEqual(0);
  }, 30_000);

  test("procOutput flags a capped background stream as truncated and keeps only the tail", async () => {
    const tools = ownedToolset("client-proc-cap");
    const job = await startJob(tools, { command: "bun noisy.js" });
    expect(await waitForOutput(tools, job.procId, "x")).toBe(true);
    const output = await tools.handlers.procOutput({ procId: job.procId });
    expect(output.stdoutTruncated).toBe(true);
    expect(output.stdout.length).toBeLessThanOrEqual(256 * 1024);
    expect(output.stderrTruncated).toBe(false);
  }, 30_000);
});

describe("sandbox tool recording", () => {
  test("every call is recorded with a bounded preview", async () => {
    const tools = toolset();
    const result = await runSandbox({
      code: 'const written = await tools.writeFile({ path: "recorded.txt", content: "from the sandbox" });\nreturn { bytes: written.bytesWritten };',
      handlers: tools.handlers,
      timeoutMs: 20_000,
      memoryLimitBytes: 64 * 1024 * 1024,
    });

    expect(result.status).toBe("ok");
    expect(JSON.parse(result.valueJson ?? "null")).toEqual({ bytes: 16 });
    expect(tools.records).toHaveLength(1);

    const record = tools.records[0];
    expect(record.name).toBe("writeFile");
    expect(record.ok).toBe(true);
    expect(record.error).toBeNull();
    expect(record.durationMs).toBeGreaterThanOrEqual(0);
    expect((record.resultPreview ?? "").length).toBeLessThanOrEqual(500);
    expect(record.argsJson).toContain("recorded.txt");
    expect(existsSync(path.join(active, "recorded.txt"))).toBe(true);
  });

  test("a rejected tool call is recorded as failed", async () => {
    const tools = toolset();
    const result = await runSandbox({
      code: 'return await tools.readFile({ path: "../outside/secret.txt" });',
      handlers: tools.handlers,
      timeoutMs: 20_000,
      memoryLimitBytes: 64 * 1024 * 1024,
    });

    expect(result.status).toBe("error");
    expect(tools.records).toHaveLength(1);
    expect(tools.records[0].ok).toBe(false);
    expect(tools.records[0].error).toContain("escapes the active folder");
    expect(tools.records[0].resultPreview).toBeNull();
  });
});

describe("sandbox child environment (GWA-H1)", () => {
  const TOKEN_CANARY = "AGENT-TOKEN-CANARY-9f3a2b";
  const DSN_CANARY = "mysql://canary:canary@127.0.0.1:3306/canary";

  test("the agent's own credentials never reach a sandbox child", async () => {
    const previousToken = process.env.AGENT_TOKEN;
    const previousDsn = process.env.DATABASE_URL;
    process.env.AGENT_TOKEN = TOKEN_CANARY;
    process.env.DATABASE_URL = DSN_CANARY;
    try {
      const tools = toolset();
      const command = process.platform === "win32" ? "set" : "env";
      const result = await tools.handlers.bash({ command, timeoutMs: 30_000 });
      // The dump is real (PATH proves the allowlist ran), but neither credential is in it.
      expect(result.stdout.text.toLowerCase()).toContain("path=");
      expect(result.stdout.text).not.toContain(TOKEN_CANARY);
      expect(result.stdout.text).not.toContain(DSN_CANARY);
    } finally {
      if (previousToken === undefined) delete process.env.AGENT_TOKEN;
      else process.env.AGENT_TOKEN = previousToken;
      if (previousDsn === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = previousDsn;
    }
  }, 30_000);

  test("a caller-supplied env entry cannot re-add a credential", async () => {
    const tools = toolset();
    const command =
      process.platform === "win32"
        ? "echo FLAG=%ACW_TEST_FLAG% TOKEN=%AGENT_TOKEN%"
        : "echo FLAG=$ACW_TEST_FLAG TOKEN=$AGENT_TOKEN";
    const result = await tools.handlers.bash({
      command,
      env: { ACW_TEST_FLAG: "1", AGENT_TOKEN: "guest-supplied-canary" },
      timeoutMs: 30_000,
    });
    expect(result.stdout.text).toContain("FLAG=1");
    expect(result.stdout.text).not.toContain("guest-supplied-canary");
  }, 30_000);

  test("the Windows profile directories survive the allowlist (AUD-M07)", async () => {
    const previousTemp = process.env.TEMP;
    if (previousTemp === undefined) process.env.TEMP = tmpdir();
    try {
      const tools = toolset();
      const command = process.platform === "win32" ? "set" : "env";
      const result = await tools.handlers.bash({ command, timeoutMs: 30_000 });
      const dump = result.stdout.text.toLowerCase();
      // PATH and TEMP (when present in the parent env) survive on every platform; the rest only exist on Windows.
      expect(dump).toContain("path=");
      expect(dump).toContain("temp=");
      if (process.platform === "win32") {
        for (const name of ["appdata=", "localappdata=", "programfiles=", "programdata=", "systemdrive=", "systemroot=", "userprofile=", "homedrive=", "homepath="]) {
          expect(dump).toContain(name);
        }
      }
    } finally {
      if (previousTemp === undefined) delete process.env.TEMP;
      else process.env.TEMP = previousTemp;
    }
  }, 30_000);

  /**
   * AUD-NEW-M02: names something other than the command reads before its own code runs - the loader,
   * the runtime, the interpreter or the shell that starts it. Dropped from the caller's extras only.
   */
  const DENIED_EXTRA = [
    "NODE_OPTIONS",
    "BUN_INSTALL",
    "BUN_CONFIG_VERBOSE_FETCH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "RUBYOPT",
    "IFS",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    // Windows resolves environment names case-insensitively: a mixed or lower-case spelling must not
    // slip past a denylist written in upper case.
    "Node_Options",
    "ld_preload",
    "bun_install",
  ];

  test("the loader and interpreter denylist drops every spelling a caller could inject (AUD-NEW-M02)", () => {
    const extra: Record<string, string> = { ACW_TEST_FLAG: "1" };
    for (const name of DENIED_EXTRA) extra[name] = "canary-" + name;
    const env = childEnv(extra);

    for (const name of DENIED_EXTRA) expect(env[name]).toBeUndefined();
    // A harmless extra still arrives: this is a denylist, not a second allowlist.
    expect(env.ACW_TEST_FLAG).toBe("1");

    // PATH, PATHEXT and COMSPEC are on the agent's own allowlist, so the caller's value still loses -
    // and the agent's own value must still arrive, because the toolchains resolve from them (AUD-M07).
    for (const name of ["PATH", "PATHEXT", "COMSPEC"]) {
      expect(env[name]).toBe(process.env[name]);
      expect(env[name]).not.toBe("canary-" + name);
    }
  });

  test("the agent's own allowlist keeps PATH, PATHEXT and COMSPEC without caller extras (AUD-NEW-M02)", () => {
    // The denylist filters extras only: childEnv() with no argument is the anti-regression baseline.
    const env = childEnv();
    expect(env.PATH).toBe(process.env.PATH);
    expect(env.PATHEXT).toBe(process.env.PATHEXT);
    expect(env.COMSPEC).toBe(process.env.COMSPEC);
    if (process.platform === "win32") {
      expect(env.SystemRoot).toBe(process.env.SystemRoot);
    }
  });

  test("v1.6.0 childEnv denylist strips login/profile/toolchain/git/runtime overrides while keeping host passthrough (AUD-V15-H06)", () => {
    // Variables that do not exist on PASSTHROUGH_ENV must be stripped completely when supplied by callers.
    const STRIPPED_EXTRA = [
      "ZDOTDIR",
      "PSModulePath",
      "BASH_FUNC_echo%%",
      "GIT_CONFIG_COUNT",
      "GIT_CONFIG_GLOBAL",
      "GIT_EXTERNAL_DIFF",
      "GIT_ASKPASS",
      "GIT_TEMPLATE_DIR",
      "SSH_ASKPASS",
      "DOTNET_STARTUP_HOOKS",
      "COR_PROFILER",
      "CORECLR_PROFILER",
      "JAVA_TOOL_OPTIONS",
      "_JAVA_OPTIONS",
      "PYTHONHOME",
      "PYTHONUSERBASE",
      "PERL5LIB",
      "RUBYLIB",
      "NODE_PATH",
      "NODE_EXTRA_CA_CERTS",
      "NPM_CONFIG_SCRIPT_SHELL",
      "CURL_HOME",
      "WGETRC",
      "HOSTALIASES",
      "GCONV_PATH",
      // Mixed-case spellings must also be dropped.
      "git_config_global",
      "ssh_askpass",
      "psmodulepath",
      "dotnet_startup_hooks",
      "coreclr_profiler",
    ];
    // Variables on PASSTHROUGH_ENV must ignore caller overrides while preserving host process.env values.
    const PASSTHROUGH_PROTECTED = [
      "HOME",
      "USERPROFILE",
      "APPDATA",
      "LOCALAPPDATA",
      "SystemRoot",
      "WINDIR",
      "SYSTEMDRIVE",
      "SHELL",
    ];

    const extra: Record<string, string> = { MY_APP_MODE: "staging" };
    for (const name of STRIPPED_EXTRA) extra[name] = "evil-" + name;
    for (const name of PASSTHROUGH_PROTECTED) extra[name] = "evil-" + name;
    // Lowercase overrides of passthrough names must not sneak in as separate keys either.
    extra.home = "evil-lower-home";
    extra.systemroot = "evil-lower-systemroot";
    extra.appdata = "evil-lower-appdata";

    const env = childEnv(extra);
    for (const name of STRIPPED_EXTRA) expect(env[name]).toBeUndefined();
    for (const name of PASSTHROUGH_PROTECTED) {
      expect(env[name]).toBe(process.env[name]);
      expect(env[name]).not.toBe("evil-" + name);
    }
    expect(env.home).toBeUndefined();
    expect(env.systemroot).toBeUndefined();
    expect(env.appdata).toBeUndefined();
    // Safe caller extras still pass through, and host passthrough remains intact.
    expect(env.MY_APP_MODE).toBe("staging");
    expect(env.PATH).toBe(process.env.PATH);
  });
});

describe("structural command guard (GWA-H2)", () => {
  test("a spelling the regex list cannot see is still refused", async () => {
    const tools = toolset();
    const spellings = [
      'node.exe --eval "1"', // path-qualified verb
      '"/usr/bin/node" -e "1"', // quoted absolute path to an interpreter
      'python3 -u -c "import shutil;shutil.rmtree(' + "'/'" + ')"', // flags before the eval flag
      'cmd /c "node.exe --eval 1"', // nested shell, path-qualified verb
      "rm -rf C:\\", // drive root: no pattern in the list covers rm on a volume
      'r"m" -rf /', // quoted letters inside the verb
      "rm \\\n -rf /", // backslash line continuation
      "R=rm; $R -rf /", // verb expanded at run time
    ];
    for (const command of spellings) {
      // The point of the structural control: the list itself does not see these.
      expect(isCommandBlocked(command, DEFAULT_BLOCKED_COMMANDS).blocked).toBe(false);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toContain("refused");
    }
  }, 30_000);

  test("relative deletes and script files still pass the shape check", () => {
    for (const command of ["rm -rf build/", "rm -rf ./dist", "rm -i notes.txt", "node scripts/build.js", "echo hello"]) {
      expect(() => assertCommandShape(command)).not.toThrow();
    }
    expect(() => assertCommandShape("rm -rf C:\\")).toThrow(/refused/);
    expect(() => assertCommandShape("rm -rf --no-preserve-root /")).toThrow(/refused/);
    expect(() => assertCommandShape("rm -rf /*")).toThrow(/refused/);
    expect(() => assertCommandShape("rm -rf C:\\*")).toThrow(/refused/);
  });

  test("typed payloads, nested shells and wrappers are refused too", async () => {
    const tools = toolset();
    const payloads = [
      'node -e "require(' + "'fs'" + ').rmSync(' + "'/'" + ',{recursive:true})"',
      "powershell -NoProfile -EncodedCommand UgBlAG0AbwB2AGU=",
      'pwsh -e "1"',
      'cmd /c "node -e 1"',
      "bash -c 'python -c 1'",
      "FOO=1 python -c 1",
      "env python -c 1",
      "perl -wle '1'",
      "/usr/bin/perl -e '1'",
    ];
    for (const command of payloads) {
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
  }, 30_000);
});

/**
 * AUD-NEW-L04: the PowerShell/cmd spellings that launch a process or wipe a root. The preset list
 * covers the literal forms only, so the structural layer answers with the rule that fired - and the
 * same rules must keep their hands off ordinary development commands.
 */
describe("PowerShell process and delete spellings (AUD-NEW-L04)", () => {
  const patterns = effectiveBlockedPatterns([]);

  /** The refusal reason text each family must produce: the family is pinned by its own message. */
  const REFUSED: Array<{ reason: string; commands: string[] }> = [
    {
      reason: "deletes a filesystem root recursively",
      commands: ["ri -r -fo C:\\*", "ri -r -fo C:", "ri -Recurse -Force /", "ri -r -fo *"],
    },
    {
      reason: "launches another process",
      commands: [
        "start-process calc",
        "Start-Process -FilePath calc.exe",
        "saps calc",
        "invoke-command -ComputerName pc -ScriptBlock { whoami }",
        "icm -ComputerName pc { whoami }",
        "start calc.exe",
        'bash -c "Start-Process calc"',
      ],
    },
    { reason: "names the .NET Process type", commands: ['[System.Diagnostics.Process]::Start("calc")'] },
    {
      reason: "creates the .NET Process type",
      commands: ["New-Object System.Diagnostics.Process", "New-Object -TypeName System.Diagnostics.Process"],
    },
  ];

  test("every spawn and root-wipe spelling is refused by the shape check, the gate and the handler", async () => {
    const tools = toolset();
    for (const family of REFUSED) {
      for (const command of family.commands) {
        expect(() => assertCommandShape(command)).toThrow(family.reason);
        expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
        expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(
          /refused|blocked by workstation policy/,
        );
      }
    }
    // The audit's literal "ri -r -fo C:\" ends in a single backslash, which the POSIX reading of the
    // very same text refuses as a line continuation before the delete rule is reached. Still a
    // refusal before any shell exists, so it is pinned as one instead of being dropped.
    expect(() => assertCommandShape("ri -r -fo C:\\")).toThrow(/refused/);
  }, 30_000);

  test("the same rules do not misfire on ordinary development commands", () => {
    for (const command of [
      "echo hello",
      "bun run start",
      "npm start",
      "rm -rf build/",
      "rm -rf ./dist",
      // A benign "ri" in a subfolder with -r only: not a root, and not recursive-and-force.
      "ri .\\build\\out -r",
      "New-Object System.IO.FileInfo x",
      "powershell -NoProfile -File deploy.ps1",
      'git commit -m "bash fixes"',
    ]) {
      expect(() => assertCommandShape(command)).not.toThrow();
      expect(() => assertCommandAllowed(command, patterns)).not.toThrow();
    }
  });
});

describe("search scope guard (GWA-M1)", () => {
  test("absolute, drive-rooted, UNC and tilde patterns are refused", async () => {
    const tools = toolset();
    const patterns = [path.join(outside, "**/*.txt"), "C:/Users/**/*.ts", "/home/**/.env", "\\\\server\\share\\**", "\\/etc/**", "~/.."];
    for (const pattern of patterns) {
      const message = await rejectionMessage(() => tools.handlers.glob({ pattern }));
      expect(message).toContain("relative to the scoped directory");
    }
    expect(await rejectionMessage(() => tools.handlers.grep({ pattern: "needle", glob: "/etc/**/*" }))).toContain(
      "relative to the scoped directory",
    );
    const nulPattern = "notes" + String.fromCharCode(0) + ".txt";
    expect(await rejectionMessage(() => tools.handlers.glob({ pattern: nulPattern }))).toContain("NUL");
  });

  test("a symlinked directory inside the root cannot leak out-of-scope paths", async () => {
    const linkDir = path.join(active, "escape-dir");
    if (!linkDirectory(outside, linkDir)) return; // no symlink privilege: nothing to assert.
    const tools = toolset();
    const globbed = await tools.handlers.glob({ pattern: "**/*.txt" });
    expect(globbed.matches.some((match) => match.includes("secret"))).toBe(false);
    const grepped = await tools.handlers.grep({ pattern: "outside-the-scope" });
    expect(grepped.matches).toEqual([]);
  });
});

describe("process ownership (AUD-C07)", () => {
  test("a job of another owner is invisible: list, output, input and kill all answer unknown process", async () => {
    writeFileSync(path.join(active, "owned.js"), "console.log('owner-a');\nsetInterval(() => {}, 1000);\n", "utf8");
    const owner = ownedToolset("client-a");
    const other = ownedToolset("client-b");

    const started = await owner.handlers.bash({ command: "bun owned.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;
    expect(started.procId).toBeTruthy();
    try {
      const listed = await other.handlers.procList();
      expect(listed.procs.some((proc) => proc.procId === started.procId)).toBe(false);

      expect(await rejectionMessage(() => other.handlers.procOutput({ procId: started.procId }))).toContain("unknown process");
      expect(await rejectionMessage(() => other.handlers.procInput({ procId: started.procId, input: "x" }))).toContain(
        "unknown process",
      );
      expect(await rejectionMessage(() => other.handlers.procKill({ procId: started.procId }))).toContain("unknown process");

      const own = await owner.handlers.procOutput({ procId: started.procId });
      expect(own.status).toBe("running");
      const ownList = await owner.handlers.procList();
      expect(ownList.procs.some((proc) => proc.procId === started.procId)).toBe(true);
    } finally {
      await owner.handlers.procKill({ procId: started.procId });
      killAllProcesses();
    }
  }, 30_000);

  test("the sandbox surface takes no owner argument: the owner is captured in the closure", () => {
    const tools = ownedToolset("client-c");
    // The count is separate from the list on purpose: a forged sort or a duplicated name cannot
    // hide a missing tool, and a tool added to the shared catalog without an implementation fails.
    expect(Object.keys(tools.handlers)).toHaveLength(19);
    expect(Object.keys(tools.handlers).sort()).toEqual(
      [
        "bash",
        "deleteFile",
        "editFile",
        "glob",
        "grep",
        "listDir",
        "mkdir",
        "moveFile",
        "multiEdit",
        "procInput",
        "procKill",
        "procList",
        "procOutput",
        "procStart",
        "procStatus",
        "procStop",
        "readFile",
        "stat",
        "writeFile",
      ].sort(),
    );
  });
});

describe("proc.list owner scoping and pid reuse (AUD-C07)", () => {
  test("proc.list answers for the authenticated owner only, and for nobody without one", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "listed.js"), "setInterval(() => {}, 1000);\n", "utf8");
    const tools = ownedToolset("client-list");
    const started = await tools.handlers.bash({ command: "bun listed.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;

    try {
      // The relay sends the authenticated client id: that client sees its own job.
      expect(listProcesses(procListOwnerOf({ ownerId: "client-list" })).map((proc) => proc.procId)).toEqual([started.procId]);
      // Another client sees nothing of it.
      expect(listProcesses(procListOwnerOf({ ownerId: "client-other" }))).toEqual([]);
      // No usable owner fails closed instead of listing every job on the machine.
      for (const params of [{}, { ownerId: "" }, { ownerId: "   " }, { ownerId: 42 }, { ownerId: null }, null, undefined]) {
        expect(listProcesses(procListOwnerOf(params))).toEqual([]);
      }
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("killProcess refuses an entry the OS has already reaped", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "reaped.js"), "console.log('reaped');\n", "utf8");
    const tools = ownedToolset("client-reaped");
    const started = await tools.handlers.bash({ command: "bun reaped.js", background: true });
    expect(started.kind).toBe("background");
    if (started.kind !== "background") return;

    expect(await waitFor(() => procInfo(started.procId)?.status === "exited")).toBe(true);
    expect(procInfo(started.procId)?.exitCode).toBe(0);

    // The pid is free for reuse: signalling it could reach a stranger, so nothing is signalled and
    // the entry keeps the state the OS left it in.
    expect(killProcess({ procId: started.procId, owner: "client-reaped" })).toEqual({
      procId: started.procId,
      killed: false,
      status: "exited",
      signal: null,
    });
    expect(killProcess({ procId: started.procId, owner: "client-reaped" }).killed).toBe(false);
    // Still readable: a refused kill must not erase the entry.
    expect((await tools.handlers.procOutput({ procId: started.procId })).status).toBe("exited");
    killAllProcesses();
  }, 30_000);
});

describe("sandbox cancellation (GWA-L6)", () => {
  test("a timed-out run kills the command that was already in flight", async () => {
    const marker = path.join(active, "late-marker.txt");
    writeFileSync(
      path.join(active, "late-writer.js"),
      'setTimeout(() => require("node:fs").writeFileSync(require("node:path").join(__dirname, "late-marker.txt"), "landed"), 1200);\n',
      "utf8",
    );
    const tools = toolset();
    const result = await runSandbox({
      code: 'return await tools.bash({ command: "bun late-writer.js", timeoutMs: 30000 });',
      handlers: tools.handlers,
      timeoutMs: 400,
      memoryLimitBytes: 64 * 1024 * 1024,
    });
    expect(result.status).toBe("timeout");
    await Bun.sleep(1500);
    expect(existsSync(marker)).toBe(false);
  }, 30_000);
});

/**
 * AUD-NEW-M06: the hello frame reports the shell that will actually be spawned, so its wire shape is
 * the relay-facing contract. The local ResolvedShell also carries args; the wire object must not.
 *
 * fallback means "a real preference could not be honoured", because the console renders it as a
 * warning: the platform default being exactly what was asked for (no preference yet, or the Automatic
 * marker) is not a warning. A named shell this host cannot run is.
 */
describe("hello resolved shell wire shape (AUD-NEW-M06)", () => {
  const usablePath = () => (process.platform === "win32" ? "cmd.exe" : "/bin/sh");
  /** Resolved lazily: the "outside" folder is a beforeAll value, absent at collection time. */
  const missingPath = () => path.join(outside, "no-such-shell-binary.exe");

  /** The platform default resolveShell substitutes, whichever platform this host is. */
  function expectPlatformDefault(wire: { kind: string; executable: string } | undefined): void {
    if (process.platform === "win32") {
      expect(wire?.kind).toBe("powershell");
      expect(wire?.executable).toBe("powershell.exe");
    } else {
      expect(wire?.kind).toBe("bash");
      expect(wire?.executable).toBe("/bin/sh");
    }
  }

  test("a custom path that cannot exist is a substitution the console must warn about", () => {
    const pref = { shell: "custom" as const, customPath: missingPath() };
    expect(resolveShell(pref).fallback).toBe(true);

    const wire = helloResolvedShell(pref).resolvedShell;
    expect(wire).toBeDefined();
    expect(wire?.fallback).toBe(true);
    expectPlatformDefault(wire);
  });

  test("the Automatic preference and no preference are the platform default, not a fallback", () => {
    // The admin server's default for a fresh workstation: { shell: "custom" } with no customPath.
    expect(resolveShell({ shell: "custom" }).fallback).toBe(false);
    expect(resolveShell(null).fallback).toBe(false);

    const automatic = helloResolvedShell({ shell: "custom" }).resolvedShell;
    expect(automatic?.fallback).toBe(false);
    expectPlatformDefault(automatic);

    const unset = helloResolvedShell(null).resolvedShell;
    expect(unset?.fallback).toBe(false);
    expectPlatformDefault(unset);
  });

  test("a usable custom path is reported as custom, never as the default", () => {
    const customPath = usablePath();
    const wire = helloResolvedShell({ shell: "custom", customPath }).resolvedShell;
    expect(wire?.kind).toBe("custom");
    expect(wire?.executable).toBe(customPath);
    expect(wire?.fallback).toBe(false);
  });

  test("the wire object carries exactly the three relay keys, without the local args", () => {
    const wire = helloResolvedShell(null).resolvedShell;
    expect(Object.keys(wire ?? {}).sort()).toEqual(["executable", "fallback", "kind"]);
  });
});
/**
 * v1.5.0 Item 4: the admin process surface. The sandbox tools stay owner-scoped on purpose; these
 * four functions are the relay/admin-server view, which must reach a job whatever client started it.
 * Everything here is additive next to the owner-scoped lifecycle above.
 */
describe("admin process surface (v1.5.0 Item 4)", () => {
  const DAEMON = "bun admin-daemon.js";
  /**
   * Survives a soft stop on both platforms: Windows taskkill /T without /F cannot end a console
   * child, and on POSIX the shell ignores SIGTERM and the child registers a no-op handler.
   */
  const STUBBORN = process.platform === "win32" ? "bun admin-stubborn.js" : 'trap "" TERM; bun admin-stubborn.js';

  type Background = { kind: "background"; procId: string; pid: number };

  beforeAll(() => {
    writeFileSync(path.join(active, "admin-daemon.js"), "console.log('admin-daemon-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    writeFileSync(path.join(active, "admin-quick.js"), "console.log('admin-quick-done');\n", "utf8");
    writeFileSync(
      path.join(active, "admin-stubborn.js"),
      "process.on('SIGTERM', () => {});\nconsole.log('admin-stubborn-ready');\nsetInterval(() => {}, 1000);\n",
      "utf8",
    );
    writeFileSync(
      path.join(active, "admin-lines.js"),
      "for (let i = 1; i <= 5; i += 1) console.log('admin-line-' + i);\nconsole.error('admin-err-1');\nsetInterval(() => {}, 1000);\n",
      "utf8",
    );
  });

  async function startJob(tools: ReturnType<typeof ownedToolset>, args: Record<string, unknown>): Promise<Background> {
    const started = (await tools.handlers.procStart(args)) as Background;
    expect(started.kind).toBe("background");
    expect(started.pid).toBeGreaterThan(0);
    return started;
  }

  function waitForOutput(tools: ReturnType<typeof ownedToolset>, procId: string, marker: string): Promise<boolean> {
    return waitFor(async () => (await tools.handlers.procOutput({ procId })).stdout.includes(marker));
  }

  test("listProcessesWithOwner annotates every row with its owner and filters on request", async () => {
    killAllProcesses();
    const ownerA = ownedToolset("client-admin-a");
    const ownerB = ownedToolset("client-admin-b");
    try {
      const jobA = await startJob(ownerA, { command: DAEMON });
      const jobB = await startJob(ownerB, { command: DAEMON });

      // No argument is every owner's rows, each carrying the OAuth client id that started it.
      const all = listProcessesWithOwner();
      expect(all.map((row) => row.procId).sort()).toEqual([jobA.procId, jobB.procId].sort());
      expect(all.map((row) => row.ownerId).sort()).toEqual(["client-admin-a", "client-admin-b"]);
      expect(Object.keys(all[0]).sort()).toEqual(
        [
          "command",
          "cwd",
          "endedAt",
          "exitCode",
          "ownerId",
          "pid",
          "procId",
          "signal",
          "startedAt",
          "status",
          "uptimeMs",
        ].sort(),
      );

      // An owner argument is the same rows the owner-scoped listing already reports, plus ownerId.
      const mine = listProcessesWithOwner("client-admin-b");
      expect(mine.map((row) => row.procId)).toEqual([jobB.procId]);
      const scoped = listProcesses("client-admin-b").find((row) => row.procId === jobB.procId);
      if (!scoped) throw new Error("the owner-scoped listing lost the job: " + jobB.procId);
      expect({ ...mine[0], uptimeMs: 0 }).toEqual({ ...scoped, uptimeMs: 0, ownerId: "client-admin-b" });
      expect(listProcessesWithOwner("client-nobody")).toEqual([]);

      // The sandbox-facing listing keeps its old shape: no ownerId leaks into it.
      const oldShape = listProcesses();
      expect(oldShape.length).toBe(2);
      for (const row of oldShape) expect("ownerId" in row).toBe(false);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("getProcessStatusAdmin is the full snapshot plus ownerId, and a missing id still throws", async () => {
    killAllProcesses();
    const owner = ownedToolset("client-admin-status");
    try {
      const job = await startJob(owner, { command: "bun admin-lines.js" });
      expect(await waitForOutput(owner, job.procId, "admin-line-5")).toBe(true);

      const admin = getProcessStatusAdmin(job.procId, 2);
      expect(Object.keys(admin).sort()).toEqual(
        [
          "command",
          "cwd",
          "endedAt",
          "exitCode",
          "ownerId",
          "pid",
          "procId",
          "signal",
          "startedAt",
          "status",
          "stderr",
          "stderrTruncated",
          "stdout",
          "stdoutTruncated",
          "uptimeMs",
        ].sort(),
      );
      // Field for field the owner-scoped snapshot plus the owner, tailLines included. uptimeMs is the
      // one live value, so both snapshots zero it before comparing.
      const scoped = getProcessStatus({ procId: job.procId, owner: "client-admin-status", tailLines: 2 });
      expect({ ...admin, uptimeMs: 0 }).toEqual({ ...scoped, uptimeMs: 0, ownerId: "client-admin-status" });
      expect(admin.procId).toBe(job.procId);
      expect(admin.pid).toBe(job.pid);
      expect(admin.status).toBe("running");
      expect(admin.stdout.trim()).toBe("admin-line-5");
      expect(admin.stdout).not.toContain("admin-line-1");
      expect(admin.stderr).toContain("admin-err-1");

      // A missing id throws, exactly as the owner-scoped lookup does for an id nobody holds.
      expect(() => getProcessStatusAdmin("no-such-proc")).toThrow(/unknown process: no-such-proc/);
      expect(() => getProcessStatus({ procId: "no-such-proc", owner: "client-admin-status" })).toThrow(
        /unknown process: no-such-proc/,
      );
      // A foreign owner's id is not foreign to the admin path: that is the whole point of it.
      expect(getProcessStatusAdmin(job.procId).ownerId).toBe("client-admin-status");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("stopProcessAdmin and killProcessAdmin report the same envelopes as stopProcess and killProcess", async () => {
    killAllProcesses();
    const owner = ownedToolset("client-admin-signal");
    const OWNER = "client-admin-signal";
    try {
      // Two stubborn jobs: neither can end inside the grace window, so both calls take the same branch.
      const adminJob = await startJob(owner, { command: STUBBORN });
      const scopedJob = await startJob(owner, { command: STUBBORN });
      expect(await waitForOutput(owner, adminJob.procId, "admin-stubborn-ready")).toBe(true);
      expect(await waitForOutput(owner, scopedJob.procId, "admin-stubborn-ready")).toBe(true);

      const adminStop = await stopProcessAdmin(adminJob.procId, 250);
      const scopedStop = await stopProcess({ procId: scopedJob.procId, owner: OWNER, graceMs: 250 });
      expect(adminStop.procId).toBe(adminJob.procId);
      expect(Object.keys(adminStop).sort()).toEqual(["exitCode", "procId", "status", "stillRunning", "stopped"]);
      expect(Object.keys(adminStop).sort()).toEqual(Object.keys(scopedStop).sort());
      // The soft stop never escalates, whichever path asked for it.
      expect({ stopped: adminStop.stopped, stillRunning: adminStop.stillRunning, status: adminStop.status }).toEqual({
        stopped: scopedStop.stopped,
        stillRunning: scopedStop.stillRunning,
        status: scopedStop.status,
      });
      expect(getProcessStatusAdmin(adminJob.procId).status).toBe(scopedStop.status);

      const adminKill = killProcessAdmin(adminJob.procId);
      const scopedKill = killProcess({ procId: scopedJob.procId, owner: OWNER });
      expect(adminKill.procId).toBe(adminJob.procId);
      expect(Object.keys(adminKill).sort()).toEqual(["killed", "procId", "signal", "status"]);
      expect(Object.keys(adminKill).sort()).toEqual(Object.keys(scopedKill).sort());
      expect({ killed: adminKill.killed, status: adminKill.status, signal: adminKill.signal }).toEqual({
        killed: scopedKill.killed,
        status: scopedKill.status,
        signal: scopedKill.signal,
      });
      // Reached, and reached from the admin path alone: a live entry really is signalled.
      expect(adminKill.killed).toBe(true);
      expect(adminKill.signal).toBe("SIGKILL");
      expect(getProcessStatusAdmin(adminJob.procId).status).toBe("killed");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("a finished entry is a no-op through the admin path too (reaped-pid guard)", async () => {
    killAllProcesses();
    const owner = ownedToolset("client-admin-finished");
    try {
      const job = await startJob(owner, { command: "bun admin-quick.js" });
      expect(await waitFor(() => procInfo(job.procId)?.status === "exited")).toBe(true);
      expect(procInfo(job.procId)?.exitCode).toBe(0);

      // The pid may already belong to a stranger, so nothing is signalled on either path.
      expect(await stopProcessAdmin(job.procId)).toEqual({
        procId: job.procId,
        stopped: false,
        stillRunning: false,
        status: "exited",
        exitCode: 0,
      });
      expect(await stopProcessAdmin(job.procId)).toEqual(await stopProcess({ procId: job.procId, owner: "client-admin-finished" }));
      expect(killProcessAdmin(job.procId)).toEqual({ procId: job.procId, killed: false, status: "exited", signal: null });
      expect(killProcessAdmin(job.procId)).toEqual(killProcess({ procId: job.procId, owner: "client-admin-finished" }));

      // A refused signal must not erase the entry.
      expect(getProcessStatusAdmin(job.procId).status).toBe("exited");
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("a sandbox scoped to owner A never sees or signals owner B's job, while the admin path reaches it", async () => {
    killAllProcesses();
    const ownerA = ownedToolset("client-sandbox-a");
    const ownerB = ownedToolset("client-sandbox-b");
    try {
      const jobA = await startJob(ownerA, { command: DAEMON });
      // Stubborn, so the admin stop below cannot end it before the admin kill is asserted.
      const jobB = await startJob(ownerB, { command: STUBBORN });
      expect(await waitForOutput(ownerB, jobB.procId, "admin-stubborn-ready")).toBe(true);

      const ownerStatusBefore = getProcessStatus({ procId: jobB.procId, owner: "client-sandbox-b" });
      const registryBefore = registrySize();

      // A real QuickJS run, in A's tool set only: it lists, then tries every signalling tool on B's
      // id, plainly and again with privilege fields stuffed into the arguments. The handler captures
      // the owner in its closure, so only A's row is ever reachable.
      const code = [
        'const foreign = "' + jobB.procId + '";',
        'const own = "' + jobA.procId + '";',
        "const ids = (await tools.procList()).procs.map((proc) => proc.procId);",
        "const messages = [];",
        'const attempt = async (fn) => { try { await fn(); return "no-error"; } catch (err) { return String(err && err.message ? err.message : err); } };',
        "messages.push(await attempt(() => tools.procStatus({ procId: foreign })));",
        "messages.push(await attempt(() => tools.procStop({ procId: foreign })));",
        "messages.push(await attempt(() => tools.procKill({ procId: foreign })));",
        'messages.push(await attempt(() => tools.procStatus({ procId: foreign, admin: true, ownerId: "client-sandbox-b" })));',
        'messages.push(await attempt(() => tools.procStop({ procId: foreign, admin: true, ownerId: "client-sandbox-b", graceMs: 0 })));',
        'messages.push(await attempt(() => tools.procKill({ procId: foreign, ownerId: "client-sandbox-b", admin: true, signal: "SIGTERM" })));',
        'const ownRow = await tools.procStatus({ procId: own, admin: true, ownerId: "client-sandbox-b" });',
        "return { ids, messages, ownProcId: ownRow.procId };",
      ].join("\n");

      const result = await runSandbox({
        code,
        handlers: ownerA.handlers,
        timeoutMs: 20_000,
        memoryLimitBytes: 64 * 1024 * 1024,
      });
      expect(result.status).toBe("ok");
      const seen = JSON.parse(result.valueJson ?? "null") as { ids: string[]; messages: string[]; ownProcId: string };

      // procList: A's rows and only A's rows.
      expect(seen.ids).toEqual([jobA.procId]);
      // procStatus / procStop / procKill, plain and stuffed: six rejections, none can reach B's job.
      expect(seen.messages).toHaveLength(6);
      for (const message of seen.messages) expect(message).toContain("unknown process");
      // The stuffed foreign ownerId cannot redirect a call for A's own job either: the closure wins.
      expect(seen.ownProcId).toBe(jobA.procId);

      // B's job survived untouched: same registry, same owner-scoped snapshot, still running.
      expect(registrySize()).toBe(registryBefore);
      const ownerStatusAfter = getProcessStatus({ procId: jobB.procId, owner: "client-sandbox-b" });
      expect({ ...ownerStatusAfter, uptimeMs: 0 }).toEqual({ ...ownerStatusBefore, uptimeMs: 0 });
      expect(ownerStatusAfter.status).toBe("running");

      // The admin path is the one that does reach it, owner included.
      const admin = getProcessStatusAdmin(jobB.procId);
      expect(admin.ownerId).toBe("client-sandbox-b");
      expect(admin.status).toBe("running");
      const stopped = await stopProcessAdmin(jobB.procId, 250);
      expect(stopped.procId).toBe(jobB.procId);
      expect(stopped.stopped).toBe(false);
      expect(stopped.stillRunning).toBe(true);
      expect(killProcessAdmin(jobB.procId)).toEqual({
        procId: jobB.procId,
        killed: true,
        status: "killed",
        signal: "SIGKILL",
      });
      expect(getProcessStatusAdmin(jobB.procId).status).toBe("killed");
    } finally {
      killAllProcesses();
    }
  }, 60_000);
});

/** v1.5.0 Item 4: the two guards the relay's proc RPC handlers sit behind. */
describe("admin proc RPC guards (v1.5.0 Item 4)", () => {
  const DAEMON = "bun answer-daemon.js";
  type Background = { kind: "background"; procId: string; pid: number };

  beforeAll(() => {
    writeFileSync(path.join(active, "answer-daemon.js"), "setInterval(() => {}, 1000);\n", "utf8");
  });

  function thrownBy(work: () => unknown): string {
    try {
      work();
    } catch (err) {
      return err instanceof Error ? err.message : String(err);
    }
    throw new Error("expected the call to be rejected, but it resolved");
  }

  test("procAdminOwnerOf needs admin:true or an explicit ownerId, and reads the owner it is given", () => {
    // Admin visibility is never granted by anything but the boolean the relay stamps itself, and an
    // empty owner is not "every owner" either: both fail closed with a message.
    for (const params of [{}, { procId: "p-1" }, { admin: "true" }, { ownerId: "   " }]) {
      // The method name is what the operator reads, so the message must name the call that was refused.
      expect(thrownBy(() => procAdminOwnerOf(params, "proc.status"))).toContain("proc.status");
      expect(thrownBy(() => procAdminOwnerOf(params, "proc.kill"))).toContain("proc.kill");
      expect(thrownBy(() => procAdminOwnerOf(params, "proc.status"))).toContain("admin");
    }

    expect(procAdminOwnerOf({ admin: true }, "proc.status")).toBeUndefined();
    // An explicit owner is used, trimmed, and admin:false does not hide it.
    expect(procAdminOwnerOf({ ownerId: " client-a " }, "proc.stop")).toBe("client-a");
    expect(procAdminOwnerOf({ ownerId: "client-a", admin: false }, "proc.stop")).toBe("client-a");
  });

  test("procListAnswerOf lists every owner for includeAll and stays fail-closed for anything else", async () => {
    killAllProcesses();
    const ownerA = ownedToolset("client-answer-a");
    const ownerB = ownedToolset("client-answer-b");
    try {
      const jobA = (await ownerA.handlers.procStart({ command: DAEMON })) as Background;
      const jobB = (await ownerB.handlers.procStart({ command: DAEMON })) as Background;

      const every = procListAnswerOf({ includeAll: true });
      expect(every.procs.map((row) => row.procId).sort()).toEqual([jobA.procId, jobB.procId].sort());
      expect(every.procs.map((row) => row.ownerId).sort()).toEqual(["client-answer-a", "client-answer-b"]);

      expect(procListAnswerOf({ ownerId: "client-answer-a" }).procs.map((row) => row.procId)).toEqual([jobA.procId]);

      // No usable owner, and no boolean true for includeAll: nobody's rows, never everybody's.
      for (const params of [undefined, {}, { ownerId: "" }, { ownerId: "   " }, { ownerId: 42 }, { includeAll: "true" }]) {
        const answer = procListAnswerOf(params);
        expect(answer.procs).toEqual([]);
      }
    } finally {
      killAllProcesses();
    }
  }, 30_000);
});

describe("structural command guard v1.6.0 bypass hardening (AUD-V15-H05)", () => {
  const patterns = effectiveBlockedPatterns([]);

  test("interactive REPL stdin bypasses are blocked while benign interpreter invocations pass", async () => {
    const tools = toolset();
    const BLOCKED_REPL = [
      "python3 -u",
      "python3 -i",
      "node -i",
      "node --no-warnings",
      "php -a",
      "perl -w",
      "ruby -w",
      "bun --smol",
      "deno repl",
    ];
    for (const command of BLOCKED_REPL) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }

    const BENIGN = ["python3 --version", "python3 -m pytest", "node -v", "bun --version", "python3 script.py"];
    for (const command of BENIGN) {
      expect(() => assertCommandShape(command)).not.toThrow();
      expect(() => assertCommandAllowed(command, patterns)).not.toThrow();
    }
  }, 30_000);

  test("cmd.exe slash flags before /c and /k cannot hide payloads or interactive shells", async () => {
    const tools = toolset();
    const BLOCKED_CMD = [
      'cmd /d /c "rm -rf /"',
      'cmd /q /c "node -e 1"',
      'cmd /q /c "shutdown /s /t 0"',
      "cmd /k dir",
      "cmd /q /k whoami",
      "cmd /q whoami",
    ];
    for (const command of BLOCKED_CMD) {
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }
    // Shape check specifically catches /k keep-open, non-/c interactive shells, and shape-blocked /c payloads.
    for (const command of ['cmd /d /c "rm -rf /"', 'cmd /q /c "node -e 1"', "cmd /k dir", "cmd /q /k whoami", "cmd /q whoami"]) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
    }
    // Benign /c payload with slash flags still unwraps and passes.
    expect(() => assertCommandAllowed("cmd /q /c echo hi", patterns)).not.toThrow();
  }, 30_000);

  test("PowerShell positional commands, slash/Unicode flags, call operators, delete aliases and spawners are blocked while -File passes", async () => {
    const tools = toolset();
    const BLOCKED_PS = [
      'powershell "del -r -fo C:\\\\"',
      'powershell "whoami"',
      "powershell /e VwBlAGwAYwBvAG0AZQA=",
      "powershell \u2013enc VwBlAGwAYwBvAG0AZQA=",
      "& ('Start-' + 'Process') calc",
      '& { cmd /c "rm -rf /" }',
      "& { Start-Process calc }",
      "del -r -fo C:/",
      "erase -Recurse -Force C:\\*",
      'iex "whoami"',
      'Invoke-Expression "whoami"',
      "Invoke-CimMethod -ClassName Win32_Process -MethodName Create",
      "Invoke-WmiMethod -Class Win32_Process -Name Create",
      "Start-Job -ScriptBlock { whoami }",
      "sajb { whoami }",
      "Invoke-Item calc.exe",
      "ii calc.exe",
    ];
    for (const command of BLOCKED_PS) {
      expect(() => assertCommandShape(command)).toThrow(/refused/);
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }

    expect(() => assertCommandShape("powershell -NoProfile -File build.ps1")).not.toThrow();
    expect(() => assertCommandAllowed("powershell -NoProfile -File build.ps1", patterns)).not.toThrow();
  }, 30_000);

  test("POSIX syntax, subcommand wrappers and equals-form inline switches are blocked while benign find -exec passes", async () => {
    const tools = toolset();
    const BLOCKED_POSIX = [
      "{ bash -c 'rm -rf /'; }",
      "{ rm -rf /; }",
      "! bash -c 'rm -rf /'",
      "! rm -rf /",
      "! shutdown -h now",
      "if true; then rm -rf /; fi",
      'eval "rm -rf /"',
      'eval "echo hi"',
      'env -S "bash -c id"',
      'env --split-string="sh -c id"',
      "find . -exec bash -c 'rm -rf /' \\;",
      "find . -exec bash \\;",
      "busybox sh -c 'rm -rf /'",
      "busybox sh",
      "wsl -e sh -c 'rm -rf /'",
      "wsl -e bash",
      'bun -p "1+1"',
      "node --eval=1",
      "python3 --command=1",
    ];
    for (const command of BLOCKED_POSIX) {
      expect(() => assertCommandAllowed(command, patterns)).toThrow(/refused|blocked by workstation policy/);
      expect(await rejectionMessage(() => tools.handlers.bash({ command }))).toMatch(/refused|blocked by workstation policy/);
    }

    for (const benign of ["find . -name '*.ts' -exec grep foo {} +", "echo src/{a,b}.ts", "git show HEAD@{1}"]) {
      expect(() => assertCommandShape(benign)).not.toThrow();
      expect(() => assertCommandAllowed(benign, patterns)).not.toThrow();
    }
  }, 30_000);
});

describe("kill signal allowlist (AUD-V15-H07)", () => {
  test("assertAllowedKillSignal allows only strict uppercase termination signals", () => {
    expect([...ALLOWED_KILL_SIGNALS].sort()).toEqual(["SIGHUP", "SIGINT", "SIGKILL", "SIGQUIT", "SIGTERM"]);
    for (const allowed of ALLOWED_KILL_SIGNALS) {
      expect(assertAllowedKillSignal(allowed)).toBe(allowed);
    }
    for (const bad of ["SIGCONT", "SIGCHLD", "SIGWINCH", "SIGBOGUS", "sigkill", "9", "", null, undefined, 9]) {
      expect(() => assertAllowedKillSignal(bad)).toThrow(/invalid signal/);
    }
  });

  test("killProcess and killProcessAdmin reject non-termination signals while keeping the process alive and tracked", async () => {
    killAllProcesses();
    writeFileSync(path.join(active, "signal-guard.js"), "console.log('signal-guard-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    const tools = ownedToolset("client-sig-guard");
    try {
      const started = await tools.handlers.procStart({ command: "bun signal-guard.js" });
      expect(started.kind).toBe("background");
      const procId = (started as { procId: string }).procId;

      for (const bad of ["SIGCONT", "SIGCHLD", "SIGWINCH", "SIGBOGUS"]) {
        expect(() => killProcess({ procId, owner: "client-sig-guard", signal: bad as NodeJS.Signals })).toThrow(/invalid signal/);
        expect(() => killProcessAdmin(procId, bad as NodeJS.Signals)).toThrow(/invalid signal/);
        expect(await rejectionMessage(() => tools.handlers.procKill({ procId, signal: bad }))).toContain("invalid signal");
      }

      // Process stays running and tracked; never silently marked "killed".
      const info = listProcesses("client-sig-guard").find((entry) => entry.procId === procId);
      expect(info).toBeDefined();
      expect(info?.status).toBe("running");
      expect(info?.signal).toBeNull();
      expect(info?.endedAt).toBeNull();

      expect(killProcess({ procId, owner: "client-sig-guard" }).killed).toBe(true);
    } finally {
      killAllProcesses();
    }
  }, 30_000);
});

describe("grep worker resolution and abort cancellation (AUD-V15-H08)", () => {
  test("resolveGrepWorkerUrl resolves the real worker and fails closed when missing (no main-thread fallback)", () => {
    const resolved = resolveGrepWorkerUrl();
    expect(resolved.startsWith("file://")).toBe(true);
    expect(existsSync(fileURLToPath(resolved))).toBe(true);

    const emptyDir = mkdtempSync(path.join(tmpdir(), "acw-no-worker-"));
    try {
      const missingBase = pathToFileURL(path.join(emptyDir, "search.ts")).href;
      expect(() => resolveGrepWorkerUrl(missingBase)).toThrow(/grep worker module not found/);

      // A bundled .js entrypoint prefers ./grep-worker.js when present.
      const jsWorker = path.join(emptyDir, "grep-worker.js");
      writeFileSync(jsWorker, "// worker stub\n", "utf8");
      const jsBase = pathToFileURL(path.join(emptyDir, "index.js")).href;
      expect(resolveGrepWorkerUrl(jsBase)).toBe(pathToFileURL(jsWorker).href);
    } finally {
      rmSync(emptyDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  test("grepFiles aborts cleanly when AbortSignal fires, terminating the worker", async () => {
    const scope = { activeFolder: active, allowedDirectories: [active] };
    const preAborted = new AbortController();
    preAborted.abort();
    expect(
      await rejectionMessage(() => grepFiles({ scope, pattern: "needle", signal: preAborted.signal })),
    ).toContain("grep aborted");

    const redosFile = path.join(active, "redos-abort.txt");
    const lines = Array.from({ length: 300 }, () => "a".repeat(32) + "!").join("\n");
    writeFileSync(redosFile, lines + "\n", "utf8");

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 100);
    const startedAt = Date.now();
    try {
      const message = await rejectionMessage(() =>
        grepFiles({ scope, pattern: "(a+)+$", path: "redos-abort.txt", signal: controller.signal }),
      );
      expect(message).toContain("grep aborted");
      expect(Date.now() - startedAt).toBeLessThan(3_500);
    } finally {
      clearTimeout(timer);
    }
  }, 15_000);
});

describe("secret hiding, file size bounds, browse caps and symlink traversal guards (AUD-V15-M12, AUD-V15-M13, AUD-V15-L11)", () => {
  test("glob and grep hide SECRET_DIRS, SECRET_FILES and canonical symlinks while explicit readFile remains allowed (AUD-V15-M13, Invariant 13)", async () => {
    const secretSub = path.join(active, "secret-scope");
    const awsDir = path.join(secretSub, ".aws");
    const sshDir = path.join(secretSub, ".ssh");
    mkdirSync(awsDir, { recursive: true });
    mkdirSync(sshDir, { recursive: true });
    writeFileSync(path.join(awsDir, "credentials"), "AWS_SECRET=canary-aws\n", "utf8");
    writeFileSync(path.join(sshDir, "id_test"), "SSH_KEY=canary-ssh\n", "utf8");
    writeFileSync(path.join(secretSub, ".env"), "ENV_SECRET=canary-env\n", "utf8");
    writeFileSync(path.join(secretSub, "normal.txt"), "NORMAL_TOKEN=visible\n", "utf8");

    const tools = toolset({ activeFolder: secretSub, allowedDirectories: [secretSub] });
    const scope = { activeFolder: secretSub, allowedDirectories: [secretSub] };

    // Direct entry into SECRET_DIRS or SECRET_FILES must return empty results.
    expect(globFiles({ scope, cwd: ".aws", pattern: "*" }).matches).toEqual([]);
    expect((await tools.handlers.glob({ cwd: ".aws", pattern: "*" })).matches).toEqual([]);
    expect((await grepFiles({ scope, path: ".ssh/id_test", pattern: "SSH_KEY" })).matches).toEqual([]);
    expect((await tools.handlers.grep({ path: ".ssh/id_test", pattern: "SSH_KEY" })).matches).toEqual([]);
    expect((await tools.handlers.grep({ path: ".aws", pattern: "AWS_SECRET" })).matches).toEqual([]);

    // In-scope directory link pointing to .aws is canonicalised and hidden by both glob and grep.
    const awsAlias = path.join(secretSub, "aws-alias");
    expect(linkDirectory(awsDir, awsAlias)).toBe(true);
    try {
      expect((await tools.handlers.glob({ pattern: "aws-alias/*" })).matches).toEqual([]);
      expect((await tools.handlers.glob({ cwd: "aws-alias", pattern: "*" })).matches).toEqual([]);
      expect((await tools.handlers.grep({ path: "aws-alias", pattern: "AWS_SECRET" })).matches).toEqual([]);
    } finally {
      unlinkDirectoryLink(awsAlias);
    }

    // Invariant 13: explicit in-scope readFile of .env remains allowed.
    expect((await tools.handlers.readFile({ path: ".env" })).content).toContain("ENV_SECRET=canary-env");

    // In-scope file symlink alias.txt -> .env is hidden from glob/grep while explicit readFile stays allowed.
    const envAlias = path.join(secretSub, "alias.txt");
    let fileLinked = false;
    try {
      symlinkSync(path.join(secretSub, ".env"), envAlias, "file");
      fileLinked = true;
    } catch {
      fileLinked = false; // Windows without Developer Mode refuses file symlinks.
    }
    if (fileLinked) {
      try {
        expect((await tools.handlers.glob({ pattern: "alias.txt" })).matches).toEqual([]);
        expect((await tools.handlers.glob({ pattern: "*" })).matches).not.toContain("alias.txt");
        expect((await tools.handlers.grep({ path: "alias.txt", pattern: "ENV_SECRET" })).matches).toEqual([]);
        expect((await tools.handlers.grep({ pattern: "ENV_SECRET" })).matches).toEqual([]);
        expect((await tools.handlers.readFile({ path: "alias.txt" })).content).toContain("ENV_SECRET=canary-env");
      } finally {
        unlinkSync(envAlias);
      }
    }
  }, 15_000);

  test("editFile and multiEdit refuse files exceeding MAX_EDIT_FILE_BYTES (5 MiB) before reading (AUD-V15-M12)", async () => {
    expect(MAX_EDIT_FILE_BYTES).toBe(5 * 1024 * 1024);
    const bigPath = path.join(active, "too-big-to-edit.txt");
    writeFileSync(bigPath, Buffer.alloc(MAX_EDIT_FILE_BYTES + 1, 0x61));
    const tools = toolset();
    try {
      expect(
        await rejectionMessage(() => tools.handlers.editFile({ path: "too-big-to-edit.txt", target: "aaa", replacement: "bbb" })),
      ).toContain(`exceeding the ${MAX_EDIT_FILE_BYTES}-byte edit limit`);
      expect(
        await rejectionMessage(() =>
          tools.handlers.multiEdit({
            path: "too-big-to-edit.txt",
            edits: [{ target: "aaa", replacement: "bbb" }],
          }),
        ),
      ).toContain(`exceeding the ${MAX_EDIT_FILE_BYTES}-byte edit limit`);
    } finally {
      rmSync(bigPath, { force: true });
    }
  });

  test("browseDir caps returned entries at MAX_BROWSE_ENTRIES (AUD-V15-M12)", () => {
    expect(MAX_BROWSE_ENTRIES).toBe(2_000);
    const hugeDir = mkdtempSync(path.join(tmpdir(), "acw-browse-cap-"));
    try {
      const total = MAX_BROWSE_ENTRIES + 25;
      for (let i = 0; i < total; i += 1) {
        writeFileSync(path.join(hugeDir, `f-${String(i).padStart(4, "0")}.txt`), "", "utf8");
      }
      const listing = browseDir({ activeFolder: hugeDir, allowedDirectories: [hugeDir] });
      expect(listing.entries).toHaveLength(MAX_BROWSE_ENTRIES);
    } finally {
      rmSync(hugeDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }, 30_000);

  test("deleteFile and browseDir reject NUL bytes cleanly (AUD-V15-L11)", async () => {
    const tools = toolset();
    expect(await rejectionMessage(() => tools.handlers.deleteFile({ path: "ok\u0000.txt" }))).toMatch(/nul/i);
    expect(await rejectionMessage(() => tools.handlers.deleteFile({ path: "sub/ok\u0000.txt" }))).toMatch(/nul/i);

    const scope = { activeFolder: active, allowedDirectories: [active] };
    expect(() => browseDir(scope, "sub\u0000dir")).toThrow(/nul/i);
    expect(() => browseDir({ activeFolder: active + "\u0000", allowedDirectories: [active] })).toThrow(/nul/i);
  });

  test("listDir does not recurse into symlinked or junctioned directories (AUD-V15-L11)", async () => {
    const listSub = path.join(active, "listdir-symlink-guard");
    const realChild = path.join(listSub, "real-child");
    mkdirSync(realChild, { recursive: true });
    writeFileSync(path.join(realChild, "visible.txt"), "ok", "utf8");

    const outLink = path.join(listSub, "linked-outside");
    const loopLink = path.join(listSub, "linked-loop");
    expect(linkDirectory(outside, outLink)).toBe(true);
    expect(linkDirectory(listSub, loopLink)).toBe(true);

    const tools = toolset({ activeFolder: listSub, allowedDirectories: [listSub] });
    try {
      const listing = await tools.handlers.listDir({ maxDepth: 4 });
      const names = listing.entries.map((entry) => entry.name);
      // Real child directory is traversed, so its file is listed.
      expect(names).toContain("real-child");
      expect(names).toContain("visible.txt");
      // Neither the external target's files nor duplicate cycle entries may be descended into.
      expect(names).not.toContain("secret.txt");
      expect(names.filter((name) => name === "visible.txt")).toHaveLength(1);
    } finally {
      unlinkDirectoryLink(outLink);
      unlinkDirectoryLink(loopLink);
    }
  });
});
