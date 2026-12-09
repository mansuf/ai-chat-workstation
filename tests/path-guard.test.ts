import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertAllowedDirectory,
  assertNoAlternateDataStream,
  hasAlternateDataStream,
  isPathInside,
  isPathInsidePortable,
  isWindowsAbsolutePath,
  MAX_SYMLINK_HOPS,
  PathScopeError,
  realpathAllowMissing,
  resolveAllowedPath,
  resolveScopedPath,
  stripNamespace,
  type PathScopeErrorCode,
} from "../packages/shared/src/path-guard.ts";
import { validateSkillRelativePath, validateSkillsDirectory } from "../packages/shared/src/skills.ts";

const NUL = String.fromCharCode(0);
const BS = String.fromCharCode(92);

let root: string;
let active: string;
let outside: string;
let realActive: string;
let junctionCreated = false;
let insideJunctionCreated = false;
/** Relative entry whose resolution must hit the 32-hop limit, or null when links are unavailable. */
let cycleEntry: string | null = null;
let danglingCreated = false;
/** Multi-root allowlist for resolveAllowedPath: containment has to hold for any entry, not just the first. */
let allowed: string[];
let realAllowed: string[];
let libJunctionCreated = false;
/** A link that plays the role of an allowed root, pointing at one real root. */
let linkedRoot: string | null = null;

const inside: Parameters<typeof resolveScopedPath>[1] = { activeFolder: null, allowedDirectories: [] };

beforeAll(() => {
  root = mkdtempSync(path.join(os.tmpdir(), "acw-scope-"));
  active = path.join(root, "active");
  outside = path.join(root, "outside");
  mkdirSync(path.join(active, "sub"), { recursive: true });
  mkdirSync(outside, { recursive: true });
  writeFileSync(path.join(active, "file.txt"), "x");
  writeFileSync(path.join(active, "sub", "nested.txt"), "y");
  writeFileSync(path.join(outside, "secret.txt"), "s");
  allowed = ["lib-a", "lib-b", "lib-c"].map((name) => path.join(root, name));
  for (const dir of allowed) mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(allowed[1], "note.txt"), "n");
  mkdirSync(path.join(allowed[2], "sub"), { recursive: true });
  writeFileSync(path.join(allowed[2], "sub", "note.txt"), "n");
  realAllowed = allowed.map((dir) => realpathAllowMissing(dir));

  realActive = realpathAllowMissing(active);
  inside.activeFolder = active;
  inside.allowedDirectories = [active];

  // Directory junctions work unprivileged on Windows; plain symlinks may not.
  const kind = process.platform === "win32" ? "junction" : "dir";
  try {
    symlinkSync(outside, path.join(active, "link-out"), kind);
    junctionCreated = true;
  } catch {
    junctionCreated = false;
  }
  try {
    symlinkSync(path.join(active, "sub"), path.join(active, "link-in"), kind);
    insideJunctionCreated = true;
  } catch {
    insideJunctionCreated = false;
  }

  // A root the operator configured through a link: it must not swallow its own children.
  try {
    linkedRoot = path.join(root, "link-lib");
    symlinkSync(allowed[1], linkedRoot, kind);
  } catch {
    linkedRoot = null;
  }

  // An escape that is lexically inside its allowed root, so only the link walk can catch it.
  try {
    symlinkSync(outside, path.join(allowed[0], "link-out"), kind);
    libJunctionCreated = true;
  } catch {
    libJunctionCreated = false;
  }

  // A link whose target is missing: the AUD-C04 case realpathSync cannot see. A Windows junction
  // needs its target present at creation and this user may not create file symlinks, so the target
  // is linked and then deleted — the walk sees the same dangling link either way.
  try {
    mkdirSync(path.join(outside, "gone"), { recursive: true });
    symlinkSync(path.join(outside, "gone"), path.join(active, "evil"), kind);
    rmSync(path.join(outside, "gone"), { recursive: true, force: true });
    danglingCreated = true;
  } catch {
    danglingCreated = false;
  }

  // The hop limit. A POSIX pair of links pointing at each other is a true cycle; a Windows junction
  // cannot express one unprivileged, so the same limit is proven with a chain longer than it.
  try {
    if (process.platform === "win32") {
      // Short names keep the full path under MAX_PATH, otherwise lstat answers ENOENT and the walk
      // would report a missing tail instead of exercising the limit.
      const segments: string[] = [];
      for (let index = 0; index <= MAX_SYMLINK_HOPS; index += 1) {
        symlinkSync(active, path.join(active, "h" + index), "junction");
        segments.push("h" + index);
      }
      cycleEntry = path.join(...segments);
    } else {
      symlinkSync("loop-b", path.join(active, "loop-a"));
      symlinkSync("loop-a", path.join(active, "loop-b"));
      cycleEntry = "loop-a";
    }
  } catch {
    cycleEntry = null;
  }
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

function scopeError(fn: () => unknown): PathScopeErrorCode {
  try {
    fn();
  } catch (err) {
    if (err instanceof PathScopeError) return err.code;
    throw err;
  }
  throw new Error("expected the call to throw PathScopeError");
}

describe("isPathInside", () => {
  it("accepts the parent itself, direct children and deep descendants", () => {
    expect(isPathInside(active, active)).toBe(true);
    expect(isPathInside(path.join(active, "file.txt"), active)).toBe(true);
    expect(isPathInside(path.join(active, "a", "b", "c.txt"), active)).toBe(true);
  });

  it("rejects siblings that only share a string prefix (classic prefix bug)", () => {
    const sibling = active + "-evil"; // sibling, not a child: shares the prefix only
    expect(sibling.startsWith(active)).toBe(true); // a naive prefix check would allow it
    expect(isPathInside(sibling, active)).toBe(false);
    expect(isPathInside(path.join(root, "outside", "secret.txt"), active)).toBe(false);
    expect(isPathInside(root, active)).toBe(false);
  });

  it("compares case-insensitively on win32", () => {
    if (process.platform !== "win32") return;
    expect(isPathInside(active.toUpperCase(), active)).toBe(true);
    expect(isPathInside(path.join(active, "FILE.TXT"), active)).toBe(true);
  });

  it("treats a name that starts with two dots as a file, not a parent reference", () => {
    expect(isPathInside(path.join(active, "..foo"), active)).toBe(true);
    expect(isPathInside(path.join(active, "..foo", "x"), active)).toBe(true);
    expect(isPathInside(path.join(active, ".."), active)).toBe(false);
    expect(isPathInside(root, active)).toBe(false);
  });

  it("keeps a Windows drive root a volume, not the current directory on that drive", () => {
    if (process.platform !== "win32") return;
    expect(isPathInside("C:" + BS, "C:" + BS)).toBe(true);
    expect(isPathInside("C:" + BS + "work", "C:" + BS)).toBe(true);
    expect(isPathInside("D:" + BS + "work", "C:" + BS)).toBe(false);
  });
});

describe("realpathAllowMissing", () => {
  it("resolves existing paths through realpath", () => {
    expect(realpathAllowMissing(active)).toBe(realpathSync(active));
  });

  it("resolves the nearest existing ancestor and re-appends the missing segments", () => {
    expect(realpathAllowMissing(path.join(active, "brandnew", "leaf.txt"))).toBe(
      path.join(realActive, "brandnew", "leaf.txt"),
    );
    // On POSIX, lstat beneath a verified regular file throws ENOTDIR instead of ENOENT.
    expect(realpathAllowMissing(path.join(active, "file.txt", "nested.txt"))).toBe(
      path.join(realActive, "file.txt", "nested.txt"),
    );
  });
});

describe("resolveScopedPath", () => {
  it("resolves relative paths against the active folder and returns the canonical absolute path", () => {
    expect(resolveScopedPath("file.txt", inside)).toBe(path.join(realActive, "file.txt"));
    expect(resolveScopedPath("sub/nested.txt", inside)).toBe(path.join(realActive, "sub", "nested.txt"));
  });

  it("accepts absolute paths inside the active folder, canonicalised", () => {
    const result = resolveScopedPath(path.join(active, "sub", "nested.txt"), inside);
    expect(result).toBe(path.join(realActive, "sub", "nested.txt"));
    expect(isPathInside(result, realActive)).toBe(true);
  });

  it("rejects traversal out of the active folder", () => {
    expect(scopeError(() => resolveScopedPath("../x", inside))).toBe("outside_scope");
    expect(scopeError(() => resolveScopedPath("../../etc/passwd", inside))).toBe("outside_scope");
    expect(scopeError(() => resolveScopedPath("a/../../x", inside))).toBe("outside_scope");
  });

  it("rejects NUL bytes before any filesystem access", () => {
    expect(scopeError(() => resolveScopedPath("sub/" + NUL, inside))).toBe("null_byte");
    expect(scopeError(() => resolveScopedPath("a" + NUL + "b", inside))).toBe("null_byte");
  });

  it("rejects empty and non-string paths", () => {
    expect(scopeError(() => resolveScopedPath("", inside))).toBe("empty_path");
    expect(scopeError(() => resolveScopedPath("   ", inside))).toBe("empty_path");
    expect(scopeError(() => resolveScopedPath(null as unknown as string, inside))).toBe("empty_path");
    expect(scopeError(() => resolveScopedPath(42 as unknown as string, inside))).toBe("empty_path");
  });

  it("rejects every path when no active folder is configured (fail closed)", () => {
    expect(scopeError(() => resolveScopedPath("file.txt", { activeFolder: null, allowedDirectories: [] }))).toBe(
      "no_active_folder",
    );
    expect(scopeError(() => resolveScopedPath("file.txt", { activeFolder: "", allowedDirectories: [] }))).toBe(
      "no_active_folder",
    );
  });

  it("rejects a path inside the active folder but inside no allowed root", () => {
    const narrowed = { activeFolder: active, allowedDirectories: [path.join(active, "sub")] };
    expect(scopeError(() => resolveScopedPath("file.txt", narrowed))).toBe("outside_scope");
    expect(resolveScopedPath("sub/nested.txt", narrowed)).toBe(path.join(realActive, "sub", "nested.txt"));
  });

  it("falls back to the active folder when allowedDirectories is empty", () => {
    const fallback = { activeFolder: active, allowedDirectories: [] };
    expect(resolveScopedPath("file.txt", fallback)).toBe(path.join(realActive, "file.txt"));
    expect(scopeError(() => resolveScopedPath("../x", fallback))).toBe("outside_scope");
  });

  it("rejects sibling-prefix escapes through the allowed-root check", () => {
    const evil = active + "-evil";
    mkdirSync(evil, { recursive: true });
    writeFileSync(path.join(evil, "payload.txt"), "p");
    const opts = { activeFolder: active, allowedDirectories: [active] };
    expect(path.join(evil, "payload.txt").startsWith(active)).toBe(true);
    expect(scopeError(() => resolveScopedPath(path.join(evil, "payload.txt"), opts))).toBe("outside_scope");
  });

  it("rejects a symlink that escapes the active folder", () => {
    if (!junctionCreated) {
      console.log("skipped: this filesystem/user cannot create symlinks");
      return;
    }
    // The allowed root must be wider than the active folder, otherwise the escape
    // is already caught as a plain outside_scope before the symlink check runs.
    const opts = { activeFolder: active, allowedDirectories: [root] };
    expect(scopeError(() => resolveScopedPath("link-out", opts))).toBe("symlink_escape");
  });

  it("allows a symlink that stays inside the active folder", () => {
    if (!insideJunctionCreated) return;
    expect(resolveScopedPath("link-in", { activeFolder: active, allowedDirectories: [] })).toBe(
      path.join(realActive, "sub"),
    );
  });

  it("allows write targets that do not exist yet when their parent is inside scope", () => {
    expect(resolveScopedPath("sub/new-file.txt", inside)).toBe(path.join(realActive, "sub", "new-file.txt"));
    expect(resolveScopedPath("brandnew/leaf.txt", inside)).toBe(path.join(realActive, "brandnew", "leaf.txt"));
  });

  it("compares case-insensitively on win32", () => {
    if (process.platform !== "win32") return;
    const result = resolveScopedPath("FILE.TXT", inside);
    expect(isPathInside(result, realActive)).toBe(true);
    expect(result.toLowerCase()).toBe(path.join(realActive, "file.txt").toLowerCase());
  });
});

describe("symlink escapes (AUD-C04, AUD-H11)", () => {
  it("rejects a new file created through a symlinked directory inside the active folder", () => {
    if (!junctionCreated) {
      console.log("skipped: this filesystem/user cannot create symlinks");
      return;
    }
    // The allowed root is wider than the active folder, so only the link walk can catch this.
    expect(
      scopeError(() => resolveScopedPath("link-out/new.txt", { activeFolder: active, allowedDirectories: [root] })),
    ).toBe("symlink_escape");
  });

  it("rejects a dangling symlink whose target does not exist yet", () => {
    if (!danglingCreated) {
      console.log("skipped: this filesystem/user cannot create dangling symlinks");
      return;
    }
    expect(scopeError(() => resolveScopedPath("evil", { activeFolder: active, allowedDirectories: [root] }))).toBe(
      "symlink_escape",
    );
    // A narrow allowlist does not change the outcome: the active-folder proof runs first.
    expect(scopeError(() => resolveScopedPath("evil", { activeFolder: active, allowedDirectories: [active] }))).toBe(
      "symlink_escape",
    );
  });

  it("follows a dangling link to its missing target instead of echoing the link path", () => {
    if (!danglingCreated) return;
    expect(realpathAllowMissing(path.join(active, "evil"))).toBe(path.join(realpathAllowMissing(outside), "gone"));
  });

  it("refuses a symlink cycle (or a chain past the hop limit) instead of looping", () => {
    const entry = cycleEntry;
    if (entry === null) {
      console.log("skipped: this filesystem/user cannot create symlinks");
      return;
    }
    expect(scopeError(() => resolveScopedPath(entry, { activeFolder: active, allowedDirectories: [root] }))).toBe(
      "symlink_escape",
    );
  });
});

describe("resolveAllowedPath", () => {
  it("contains a path under the second or third allowed directory, not just the first", () => {
    expect(resolveAllowedPath(path.join(allowed[1], "note.txt"), allowed)).toBe(path.join(realAllowed[1], "note.txt"));
    expect(resolveAllowedPath(path.join(allowed[2], "sub", "note.txt"), allowed)).toBe(
      path.join(realAllowed[2], "sub", "note.txt"),
    );
    // A file that does not exist yet is appended to the canonical form, same as the scoped guard.
    expect(resolveAllowedPath(path.join(allowed[1], "brandnew", "leaf.txt"), allowed)).toBe(
      path.join(realAllowed[1], "brandnew", "leaf.txt"),
    );
  });

  it("rejects a path outside every allowed directory", () => {
    expect(scopeError(() => resolveAllowedPath(path.join(outside, "secret.txt"), allowed))).toBe("outside_scope");
    // Sibling that shares the string prefix only: the classic prefix bug must not pass.
    expect(scopeError(() => resolveAllowedPath(allowed[0] + "-evil", allowed))).toBe("outside_scope");
  });

  it("rejects NUL bytes before any filesystem access", () => {
    expect(scopeError(() => resolveAllowedPath(allowed[0] + path.sep + "x" + NUL, allowed))).toBe("null_byte");
  });

  it("rejects traversal out of an allowed root lexically", () => {
    // Built by hand so the guard, not path.join, is what normalises the "..".
    const above = allowed[0] + path.sep + ".." + path.sep + "outside";
    expect(scopeError(() => resolveAllowedPath(above, allowed))).toBe("outside_scope");
    expect(scopeError(() => resolveAllowedPath(allowed[2] + "/../../etc/passwd", allowed))).toBe("outside_scope");
  });

  it("rejects a symlink inside an allowed root that points outside every root", () => {
    if (!libJunctionCreated) {
      console.log("skipped: this filesystem/user cannot create symlinks");
      return;
    }
    // Lexically inside lib-a, so only the realpath stage can report the escape.
    expect(scopeError(() => resolveAllowedPath(path.join(allowed[0], "link-out"), allowed))).toBe("symlink_escape");
  });

  it("treats an allowed root itself as contained, with or without a trailing separator", () => {
    expect(resolveAllowedPath(allowed[0], allowed)).toBe(realAllowed[0]);
    expect(resolveAllowedPath(allowed[1] + path.sep, allowed)).toBe(realAllowed[1]);
  });

  it("does not treat a symlinked allowed root as an escape from itself", () => {
    const linkRoot = linkedRoot;
    if (linkRoot === null) {
      console.log("skipped: this filesystem/user cannot create symlinks");
      return;
    }
    expect(resolveAllowedPath(path.join(linkRoot, "note.txt"), [linkRoot])).toBe(path.join(realAllowed[1], "note.txt"));
  });

  it("never consults activeFolder", () => {
    const target = path.join(allowed[1], "note.txt");
    expect(resolveAllowedPath(target, allowed)).toBe(path.join(realAllowed[1], "note.txt"));
    // Same target, same list, but a different directory playing activeFolder: the strict scope guard
    // refuses it, which is exactly why the local skills roots cannot use it.
    expect(scopeError(() => resolveScopedPath(target, { activeFolder: active, allowedDirectories: allowed }))).toBe(
      "outside_scope",
    );
  });

  it("rejects an empty target, a relative target and an unusable allowed list", () => {
    expect(scopeError(() => resolveAllowedPath("", allowed))).toBe("empty_path");
    expect(scopeError(() => resolveAllowedPath("  ", allowed))).toBe("empty_path");
    // No activeFolder to resolve against, so a relative path must fail rather than fall back to cwd.
    expect(scopeError(() => resolveAllowedPath("relative/dir/file.txt", allowed))).toBe("invalid_path");
    expect(scopeError(() => resolveAllowedPath(allowed[0], []))).toBe("outside_scope");
    expect(scopeError(() => resolveAllowedPath(allowed[0], ["  ", ""]))).toBe("outside_scope");
  });
});

describe("foreign-platform paths (relay/admin run on Linux, agents are Windows)", () => {
  const win = (...parts: string[]) => parts.join(BS);
  const unc = (...parts: string[]) => BS + BS + parts.join(BS);

  it("recognises Windows absolute paths and UNC shares", () => {
    expect(isWindowsAbsolutePath(win("C:", "Users"))).toBe(true);
    expect(isWindowsAbsolutePath("C:/Users")).toBe(true);
    expect(isWindowsAbsolutePath(unc("server", "share"))).toBe(true);
    expect(isWindowsAbsolutePath("/srv/app")).toBe(false);
    expect(isWindowsAbsolutePath("relative/path")).toBe(false);
  });

  it("contains a nested Windows path through the portable lexer", () => {
    expect(isPathInsidePortable(win("C:", "Users", "me", "proj", "app"), win("C:", "Users", "me", "proj"))).toBe(true);
    expect(isPathInsidePortable("c:/users/ME/proj", win("C:", "Users", "me", "proj"))).toBe(true);
    expect(isPathInsidePortable(win("C:", "Users", "me", "proj"), win("C:", "Users", "me", "proj"))).toBe(true);
  });

  it("rejects siblings, other drives and near-miss UNC shares", () => {
    expect(isPathInsidePortable(win("C:", "Users", "proj-evil"), win("C:", "Users", "proj"))).toBe(false);
    expect(isPathInsidePortable(win("D:", "Users", "proj"), win("C:", "Users", "proj"))).toBe(false);
    expect(isPathInsidePortable(unc("server", "share2"), unc("server", "share"))).toBe(false);
  });

  it("resolves dot segments instead of letting '..' escape the root", () => {
    expect(isPathInsidePortable(win("C:", "work", "sub", "..", "app"), win("C:", "work"))).toBe(true);
    expect(isPathInsidePortable(win("C:", "work", "..", "..", "Windows"), win("C:", "work"))).toBe(false);
    expect(isPathInsidePortable("/srv/app/../../etc/passwd", "/srv/app")).toBe(false);
    expect(isPathInsidePortable("/srv/app/./src/../lib", "/srv/app")).toBe(true);
  });

  it("never mixes an absolute root with a relative one", () => {
    expect(isPathInsidePortable(win("C:", "work"), "/srv/work")).toBe(false);
    expect(isPathInsidePortable("app/src", "app")).toBe(true);
    expect(isPathInsidePortable("app-evil", "app")).toBe(false);
  });

  it("keeps posix, drive and UNC apart and never eats the volume anchor", () => {
    // The anchor comparison must run before the "root has no segments" shortcut, otherwise every
    // volume root would contain every other one.
    expect(isPathInsidePortable("C:/Windows", "/")).toBe(false);
    expect(isPathInsidePortable("C:/work", "C:/")).toBe(true);
    expect(isPathInsidePortable("D:/x", "C:/")).toBe(false);
    expect(isPathInsidePortable("//server/share/a", "/server/share/a")).toBe(false);
    expect(isPathInsidePortable("//server/share/a", "//server/share")).toBe(true);
    expect(isPathInsidePortable("//server/share2/a", "//server/share")).toBe(false);
  });

  it("folds a depth-1 '..' back to the volume root, and still refuses a climb above it", () => {
    // The anchor already lives outside the folded list, so the first ".." at depth 1 is a legal fold.
    // Every "true" below was rejected before the floor fix; the relay (Linux) rejects a legal Windows
    // path, so the whole execution fails closed.
    // accepts a legal child: depth-1 fold on a drive root
    expect(isPathInsidePortable(win("C:", "a", "..", "b"), win("C:", "b"))).toBe(true);
    // accepts a legal child: fold back into the root, then descend again
    expect(isPathInsidePortable(win("C:", "work", "..", "work", "sub"), win("C:", "work"))).toBe(true);
    // accepts a legal child: depth-1 fold on a UNC share root
    expect(isPathInsidePortable(unc("server", "share", "a", "..", "b"), unc("server", "share", "b"))).toBe(true);
    // accepts a legal child: case-insensitivity survives the fix
    expect(isPathInsidePortable("c:/A/../B", "C:/b")).toBe(true);

    // still refuses the climb: above the drive root, before any match is even attempted
    expect(isPathInsidePortable(win("C:", "..", "x"), win("C:", "b"))).toBe(false);
    // still refuses the climb: the volume-root shortcut must not rescue a target that left the volume
    expect(isPathInsidePortable(win("C:", "..", "x"), "C:" + BS)).toBe(false);
    // still refuses the climb: two levels up from a depth-1 root
    expect(isPathInsidePortable(win("C:", "b", "..", "..", "x"), win("C:", "b"))).toBe(false);
    // still refuses the climb: above a UNC share root
    expect(isPathInsidePortable(unc("server", "share", "..", "x"), unc("server", "share"))).toBe(false);
  });
});

describe("assertAllowedDirectory", () => {
  it("accepts and canonicalises absolute directories", () => {
    expect(assertAllowedDirectory(active)).toBe(path.resolve(active));
    expect(assertAllowedDirectory(path.join(active, "sub") + path.sep)).toBe(path.resolve(path.join(active, "sub")));
  });

  it("rejects relative directories", () => {
    expect(scopeError(() => assertAllowedDirectory("relative/dir"))).toBe("invalid_path");
    expect(scopeError(() => assertAllowedDirectory("./here"))).toBe("invalid_path");
  });

  it("rejects NUL bytes", () => {
    expect(scopeError(() => assertAllowedDirectory("C:" + BS + "a" + NUL + "b"))).toBe("null_byte");
  });

  it("accepts a Windows-agent directory even when this process is not on Windows", () => {
    // The relay and admin server validate paths produced by remote Windows agents.
    expect(assertAllowedDirectory("C:" + BS + "Users" + BS + "me" + BS + "proj")).toBeTruthy();
    expect(assertAllowedDirectory(BS + BS + "server" + BS + "share" + BS + "proj")).toBeTruthy();
  });

  it("rejects NTFS alternate data streams and Win32 device namespaces (AUD-V15-M13)", () => {
    for (const bad of [
      "C:" + BS + "Users" + BS + "me" + BS + "proj:ads",
      "C:/Users/me/proj:hidden",
      BS + BS + "server" + BS + "share" + BS + "proj:ads",
      BS + BS + "?" + BS + "C:" + BS + "Users" + BS + "me" + BS + "proj",
      BS + "??" + BS + "C:" + BS + "Users" + BS + "me" + BS + "proj",
      BS + BS + "." + BS + "C:" + BS + "Users" + BS + "me" + BS + "proj",
      "//?/C:/Users/me/proj",
      BS + BS,
      BS + BS + "server",
      BS + BS + "server" + BS,
    ]) {
      expect(scopeError(() => assertAllowedDirectory(bad))).toBe("invalid_path");
    }
    for (const badUnc of [BS + BS, BS + BS + "server", BS + BS + "server" + BS]) {
      expect(scopeError(() => resolveScopedPath(badUnc, inside))).toBe("invalid_path");
    }
  });
});

describe("NTFS alternate data streams, Win32 namespaces and per-root isolation (AUD-V15-M13)", () => {
  it("detects colons outside a Windows drive anchor in Windows mode and on foreign Windows paths", () => {
    for (const ads of [
      "file:stream",
      ".:stream",
      "sub/foo:bar",
      "a:b",
      "C:relative.txt",
      "C:" + BS + "dir" + BS + "file.txt:hidden",
      "C:/dir/file.txt:Zone.Identifier",
      "file.txt::$DATA",
      BS + BS + "server" + BS + "share" + BS + "file.txt:ads",
    ]) {
      expect(hasAlternateDataStream(ads, true)).toBe(true);
      expect(scopeError(() => assertNoAlternateDataStream(ads, true))).toBe("invalid_path");
    }

    for (const clean of [
      "file.txt",
      "sub/nested.txt",
      "C:" + BS + "dir" + BS + "file.txt",
      "C:/dir/file.txt",
      "C:" + BS,
      "C:/",
      BS + BS + "server" + BS + "share" + BS + "file.txt",
    ]) {
      expect(hasAlternateDataStream(clean, true)).toBe(false);
      expect(() => assertNoAlternateDataStream(clean, true)).not.toThrow();
    }

    // POSIX hosts allow ordinary colons in native POSIX filenames, while still refusing foreign Windows ADS.
    expect(hasAlternateDataStream("/tmp/foo:bar", false)).toBe(false);
    expect(hasAlternateDataStream("sub/foo:bar", false)).toBe(false);
    expect(hasAlternateDataStream("C:" + BS + "dir" + BS + "file.txt:hidden", false)).toBe(true);
    expect(hasAlternateDataStream("C:/dir/file.txt:hidden", false)).toBe(true);
    expect(hasAlternateDataStream(BS + BS + "server" + BS + "share" + BS + "file.txt:ads", false)).toBe(true);
  });

  it("blocks ADS and Win32 namespace targets in resolveScopedPath and resolveAllowedPath on Windows", () => {
    if (process.platform !== "win32") return;
    for (const bad of [
      "file:stream",
      ".:stream",
      "sub/foo:bar",
      "file.txt::$DATA",
      "C:file.txt",
      path.join(active, "file.txt:hidden"),
      BS + BS + "?" + BS + active,
      BS + "??" + BS + active,
      BS + BS + "." + BS + "pipe" + BS + "acw",
    ]) {
      expect(scopeError(() => resolveScopedPath(bad, inside))).toBe("invalid_path");
    }

    for (const bad of [
      path.join(allowed[0], "note.txt:hidden"),
      path.join(allowed[0], ".:stream"),
      BS + BS + "?" + BS + allowed[0],
      BS + "??" + BS + allowed[0],
    ]) {
      expect(scopeError(() => resolveAllowedPath(bad, allowed))).toBe("invalid_path");
    }
  });

  it("normalises extended UNC targets and refuses Volume{...} and device namespaces in stripNamespace", () => {
    // Extended drive prefixes strip cleanly to standard drive paths.
    expect(stripNamespace(BS + BS + "?" + BS + "C:" + BS + "Users" + BS + "me" + BS + "proj")).toBe(
      "C:" + BS + "Users" + BS + "me" + BS + "proj",
    );
    expect(stripNamespace(BS + "??" + BS + "C:" + BS + "work")).toBe("C:" + BS + "work");
    expect(stripNamespace(BS + BS + "?" + BS + "C:" + BS)).toBe("C:" + BS);

    // Extended UNC prefixes must become \\server\share..., never a relative-looking UNC\server\share...
    expect(stripNamespace(BS + BS + "?" + BS + "UNC" + BS + "server" + BS + "share" + BS + "dir")).toBe(
      BS + BS + "server" + BS + "share" + BS + "dir",
    );
    expect(stripNamespace(BS + "??" + BS + "UNC" + BS + "server" + BS + "share")).toBe(
      BS + BS + "server" + BS + "share",
    );
    expect(stripNamespace(BS + BS + "?" + BS + "unc" + BS + "files" + BS + "public" + BS + "a.txt")).toBe(
      BS + BS + "files" + BS + "public" + BS + "a.txt",
    );

    // Volume GUID, GLOBALROOT, malformed UNC, and raw device namespaces fail closed as symlink_escape.
    for (const bad of [
      BS + BS + "?" + BS + "Volume{01234567-89ab-cdef-0123-456789abcdef}" + BS + "Windows",
      BS + "??" + BS + "Volume{01234567-89ab-cdef-0123-456789abcdef}" + BS,
      BS + "??" + BS + "volume{abc}",
      BS + BS + "?" + BS + "GLOBALROOT" + BS + "Device" + BS + "HarddiskVolume1" + BS + "Windows",
      BS + BS + "?" + BS + "UNC" + BS + "onlyserver",
      BS + BS + "." + BS + "PhysicalDrive0",
    ]) {
      expect(scopeError(() => stripNamespace(bad))).toBe("symlink_escape");
    }

    // Ordinary symlink targets pass through untouched.
    expect(stripNamespace("../outside")).toBe("../outside");
    expect(stripNamespace("/etc/passwd")).toBe("/etc/passwd");
    expect(stripNamespace(BS + BS + "server" + BS + "share" + BS + "dir")).toBe(
      BS + BS + "server" + BS + "share" + BS + "dir",
    );
  });

  it("isolates a broken allowed root so valid roots remain usable, while still failing closed when none match", () => {
    // A Win32 device namespace always throws inside resolveRealPath on every OS; when symlinks are
    // available we also exercise a real cyclic root on disk.
    const brokenRoots = [BS + BS + "?" + BS + "C:" + BS + "unusable"];
    if (cycleEntry !== null) brokenRoots.push(path.join(active, cycleEntry));

    for (const brokenRoot of brokenRoots) {
      expect(
        resolveScopedPath("file.txt", { activeFolder: active, allowedDirectories: [brokenRoot, active] }),
      ).toBe(path.join(realActive, "file.txt"));
      // Still fails closed if the broken root is the only root or the target is outside every valid root.
      expect(
        scopeError(() => resolveScopedPath("file.txt", { activeFolder: active, allowedDirectories: [brokenRoot] })),
      ).toBe("outside_scope");
      expect(
        scopeError(() =>
          resolveScopedPath("file.txt", { activeFolder: active, allowedDirectories: [brokenRoot, allowed[0]] }),
        ),
      ).toBe("outside_scope");

      expect(resolveAllowedPath(path.join(allowed[1], "note.txt"), [brokenRoot, allowed[1]])).toBe(
        path.join(realAllowed[1], "note.txt"),
      );
      expect(scopeError(() => resolveAllowedPath(path.join(outside, "secret.txt"), [brokenRoot, allowed[1]]))).toBe(
        "outside_scope",
      );
      expect(scopeError(() => resolveAllowedPath(path.join(allowed[1], "note.txt"), [brokenRoot]))).toBe(
        "outside_scope",
      );
    }
  });
});

describe("skill path validators (AUD-V15-L11)", () => {
  it("rejects trailing separators in validateSkillRelativePath", () => {
    for (const bad of ["notes/", "notes" + BS, "a/b/", "a" + BS + "b" + BS, "notes///"]) {
      expect(() => validateSkillRelativePath(bad)).toThrow(/must name a file/);
    }
    expect(validateSkillRelativePath("notes/readme.md")).toBe("notes/readme.md");
    expect(validateSkillRelativePath("notes" + BS + "deep//file.md")).toBe("notes/deep/file.md");
  });

  it("rejects Win32 device namespaces and colons outside a drive anchor in validateSkillsDirectory", () => {
    for (const bad of [
      BS + BS + "?" + BS + "C:" + BS + "work" + BS + "skills",
      BS + "??" + BS + "C:" + BS + "work" + BS + "skills",
      BS + BS + "." + BS + "C:" + BS + "work" + BS + "skills",
      BS + BS + "." + BS + "pipe" + BS + "skills",
      "//?/C:/work/skills",
      "//./C:/work/skills",
    ]) {
      expect(() => validateSkillsDirectory(bad)).toThrow(/Win32 device or namespace/);
    }

    for (const bad of [
      "C:" + BS + "work" + BS + "skills:ads",
      "C:/work/skills:hidden",
      BS + BS + "server" + BS + "share" + BS + "skills:ads",
      "/opt/skills:ads",
    ]) {
      expect(() => validateSkillsDirectory(bad)).toThrow(/must not contain ":"/);
    }

    for (const bad of ["foo:bar", "C:skills"]) {
      expect(() => validateSkillsDirectory(bad)).toThrow(/expected an absolute path/);
    }

    for (const good of [
      "/opt/skills",
      "/data/skills",
      "C:" + BS + "work" + BS + "skills",
      "C:/work/skills",
      BS + BS + "server" + BS + "share" + BS + "skills",
    ]) {
      expect(validateSkillsDirectory(good)).toBe(good);
    }
  });
});
