/** Scope-checked file system tools. Every path goes through resolveScopedPath first. */
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  opendirSync,
  readdirSync,
  renameSync,
  rmdirSync,
  rmSync,
  statSync,
  unlinkSync,
} from "node:fs";
import { appendFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  PathScopeError,
  assertNoAlternateDataStream,
  assertNoNullByte,
  isPathInside,
  resolveRealPath,
  resolveScopedPath,
  type DirEntry,
  type DirListing,
} from "@ai-chat-workstation/shared";
import type { Scope } from "./scope.ts";

const MAX_READ_BYTES = 512 * 1024;
const MAX_LIST_ENTRIES = 2000;
const MAX_LIST_DEPTH = 10;
/** Cap returned entries in browseDir so huge directories cannot OOM the agent or blow up WS frames (AUD-V15-M12). */
export const MAX_BROWSE_ENTRIES = 2_000;

export interface ReadFileResult {
  path: string;
  content: string;
  totalLines: number;
  truncated: boolean;
}

export async function readFile(opts: {
  scope: Scope;
  path: string;
  startLine?: number;
  endLine?: number;
}): Promise<ReadFileResult> {
  const target = resolveScopedPath(opts.path, opts.scope);
  // Verify statSync().isFile() BEFORE opening so FIFOs, sockets, devices, or directories are
  // rejected immediately and can never hang the event loop (AUD-V20-L13).
  let info: ReturnType<typeof statSync>;
  try {
    info = statSync(target);
  } catch {
    throw new Error("file not found: " + opts.path);
  }
  if (!info.isFile()) {
    throw new Error("not a regular file: " + opts.path);
  }

  const file = Bun.file(target);
  const size = info.size;
  const bytesTruncated = size > MAX_READ_BYTES;
  const text = bytesTruncated ? await file.slice(0, MAX_READ_BYTES).text() : await file.text();
  const lines = text.split(/\r?\n/);
  const totalLines = lines.length;

  const start = Math.max(1, opts.startLine ?? 1);
  if (start > totalLines) {
    // Past the end is an empty window, not the last line: the caller asked for lines that are not there.
    return { path: target, content: "", totalLines, truncated: true };
  }
  const end = Math.max(start, Math.min(opts.endLine ?? totalLines, totalLines));
  const content = lines.slice(start - 1, end).join("\n");
  return { path: target, content, totalLines, truncated: bytesTruncated || start > 1 || end < totalLines };
}

export async function writeFile(opts: {
  scope: Scope;
  path: string;
  content: string;
  overwrite?: boolean;
  append?: boolean;
}): Promise<{ path: string; bytesWritten: number }> {
  const target = resolveScopedPath(opts.path, opts.scope);
  const bytesWritten = Buffer.byteLength(opts.content, "utf8");
  mkdirSync(path.dirname(target), { recursive: true });
  if (opts.append) {
    await appendFile(target, opts.content, "utf8");
  } else {
    if (opts.overwrite === false && existsSync(target)) {
      throw new Error("file already exists and overwrite is false: " + opts.path);
    }
    await Bun.write(target, opts.content);
  }
  return { path: target, bytesWritten };
}

export function deleteFile(opts: { scope: Scope; path: string; recursive?: boolean }): { path: string; deleted: boolean } {
  // Check the raw leaf before dirname/basename splits it: a NUL byte or NTFS ADS on the leaf name
  // would never be seen by resolveScopedPath(path.dirname(opts.path), ...) (AUD-V15-L11).
  assertNoNullByte(opts.path);
  assertNoAlternateDataStream(opts.path);
  // The parent goes through the guard and the leaf is joined onto it without ever being
  // dereferenced, so deleting an in-scope link removes the link instead of whatever it points at,
  // and an in-scope broken link is deletable at all (AUD-NEW-L02). Relative paths keep working:
  // dirname("a/b.txt") is "a", dirname("b.txt") is ".", and the guard resolves "." to the folder.
  const parent = resolveScopedPath(path.dirname(opts.path), opts.scope);
  const target = path.join(parent, path.basename(opts.path));
  if (typeof opts.scope.activeFolder === "string" && opts.scope.activeFolder.trim() !== "") {
    if (target === resolveScopedPath(".", opts.scope)) {
      throw new Error("refusing to delete the active folder root");
    }
  }
  // ".." is a parent reference, not a leaf name: the join would normalise it away and could hand the
  // OS a path above the parent the guard just approved, so that spelling is refused here.
  if (path.dirname(target) !== parent) throw new PathScopeError("outside_scope", "path escapes the active folder: " + opts.path);
  // lstat, not stat: a link has to be inspected as itself (a broken one has no target to stat and
  // would look like "path not found", leaving a dangling link that can never be removed, AUD-L10).
  let info: ReturnType<typeof lstatSync>;
  try {
    info = lstatSync(target);
  } catch {
    throw new Error("path not found: " + opts.path);
  }
  if (info.isSymbolicLink()) {
    // The link only, never its target, and never a recursive delete: a caller must not be able to
    // take a whole tree down through the one link. unlinkSync is the POSIX path; a Windows junction
    // and a Windows directory symlink are reparse points that it refuses, and rmdirSync removes that
    // reparse point alone — it can never descend into the directory it points at.
    try {
      unlinkSync(target);
    } catch {
      rmdirSync(target);
    }
    return { path: target, deleted: true };
  }
  if (info.isDirectory()) {
    if (opts.recursive !== true) rmdirSync(target);
    else rmSync(target, { recursive: true, force: false });
  } else {
    rmSync(target, { force: false });
  }
  return { path: target, deleted: true };
}

export function moveFile(opts: { scope: Scope; from: string; to: string }): { from: string; to: string } {
  const source = resolveScopedPath(opts.from, opts.scope);
  const destination = resolveScopedPath(opts.to, opts.scope);
  if (typeof opts.scope.activeFolder === "string" && opts.scope.activeFolder.trim() !== "") {
    if (source === resolveScopedPath(".", opts.scope)) {
      throw new Error("refusing to move the active folder root");
    }
  }
  mkdirSync(path.dirname(destination), { recursive: true });
  try {
    renameSync(source, destination);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EXDEV") throw err;
    // A cross-device move is a copy plus a delete, and it has to work for directory trees too.
    cpSync(source, destination, { recursive: true });
    rmSync(source, { recursive: true, force: true });
  }
  return { from: source, to: destination };
}

export function mkdir(opts: { scope: Scope; path: string }): { path: string; created: boolean } {
  const target = resolveScopedPath(opts.path, opts.scope);
  const created = !existsSync(target);
  mkdirSync(target, { recursive: true });
  return { path: target, created };
}

export function listDir(opts: { scope: Scope; path?: string; maxDepth?: number }): { path: string; entries: DirEntry[] } {
  const root = resolveScopedPath(opts.path ?? ".", opts.scope);
  if (!statSync(root).isDirectory()) throw new Error("not a directory: " + (opts.path ?? "."));
  const maxDepth = Math.max(1, Math.min(opts.maxDepth ?? 1, MAX_LIST_DEPTH));
  const followSymlinkDirs = opts.scope.symlinkGuardEnabled === false;
  const visited = new Set<string>([root]);
  const entries: DirEntry[] = [];

  const walk = (dir: string, depth: number): void => {
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      if (entries.length >= MAX_LIST_ENTRIES) return;
      const full = path.join(dir, dirent.name);
      const isLink = dirent.isSymbolicLink();
      let isDir = dirent.isDirectory();
      if (isLink && followSymlinkDirs) {
        try {
          isDir = statSync(full).isDirectory();
        } catch {
          isDir = false;
        }
      }
      let sizeBytes: number | null = null;
      if (!isDir && !isLink) {
        try {
          sizeBytes = statSync(full).size;
        } catch {
          sizeBytes = null;
        }
      }
      entries.push({ name: dirent.name, path: full, isDir, sizeBytes });
      // Never follow symlinked directories or Windows directory junctions during traversal when
      // symlinkGuardEnabled is true (default): a link can point outside the active folder or create
      // a directory cycle (AUD-V15-L11). When symlinkGuardEnabled is false, follow with cycle detection.
      if (isDir && depth < maxDepth) {
        if (!followSymlinkDirs) {
          if (isLink) continue;
          let confirmedLink = false;
          try {
            confirmedLink = lstatSync(full).isSymbolicLink();
          } catch {
            continue;
          }
          if (!confirmedLink) walk(full, depth + 1);
        } else {
          let canonicalDir: string;
          try {
            canonicalDir = resolveRealPath(full);
          } catch {
            continue;
          }
          if (visited.has(canonicalDir)) continue;
          visited.add(canonicalDir);
          walk(full, depth + 1);
        }
      }
    }
  };
  walk(root, 1);

  entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : a.isDir ? -1 : 1));
  return { path: root, entries };
}

export function stat(opts: { scope: Scope; path: string }): {
  path: string;
  isFile: boolean;
  isDir: boolean;
  isSymlink: boolean;
  sizeBytes: number;
  mtimeMs: number;
} {
  const target = resolveScopedPath(opts.path, opts.scope);
  const link = lstatSync(target);
  const info = link.isSymbolicLink() ? statSync(target) : link;
  return {
    path: target,
    isFile: info.isFile(),
    isDir: info.isDirectory(),
    isSymlink: link.isSymbolicLink(),
    sizeBytes: info.size,
    mtimeMs: info.mtimeMs,
  };
}

/** The directories the folder picker may enter: every allowed root, plus the active folder. */
function browseRoots(scope: Scope): string[] {
  const configured = (scope.allowedDirectories ?? []).filter((dir) => typeof dir === "string" && dir.trim() !== "");
  const candidates = scope.activeFolder ? [scope.activeFolder, ...configured] : configured;
  const roots: string[] = [];
  for (const candidate of candidates) {
    try {
      const canonical = resolveRealPath(candidate);
      if (!roots.includes(canonical)) roots.push(canonical);
    } catch {
      // An unusable root is skipped; it must never widen the scope.
    }
  }
  if (roots.length === 0) {
    throw new PathScopeError("no_active_folder", "workstation has no active folder or allowed directory configured");
  }
  return roots;
}

/**
 * Directory listing for the Admin UI folder picker (relay rpc fs.browse). The picker runs before a
 * workstation has an active folder and has to move between sibling projects, so browse is scoped to
 * the allowed directories instead of being clamped to the active folder (AUD-M06). Every other tool
 * keeps the active-folder clamp.
 */
function isExistingDir(candidate: string): boolean {
  try {
    return statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

export function browseDir(scope: Scope, target?: string): DirListing {
  if (typeof target === "string") assertNoNullByte(target);
  if (typeof scope.activeFolder === "string") assertNoNullByte(scope.activeFolder);
  const directoryScopeEnabled = scope.directoryScopeEnabled !== false;
  const roots = directoryScopeEnabled ? browseRoots(scope) : [];
  // Handle a broken, missing, or cyclic activeFolder gracefully by falling back to the first
  // usable allowed root (or os.homedir() when directory scope is disabled) instead of crashing (AUD-V20-L13).
  let base: string | null = null;
  if (typeof scope.activeFolder === "string" && scope.activeFolder.trim() !== "") {
    try {
      const resolvedActive = resolveRealPath(scope.activeFolder);
      if (isExistingDir(resolvedActive)) base = resolvedActive;
    } catch {
      // Unusable activeFolder falls back to roots below.
    }
  }
  if (base === null) {
    if (directoryScopeEnabled) {
      base = roots.find((root) => isExistingDir(root)) ?? roots[0];
    } else {
      const configured = (scope.allowedDirectories ?? []).filter((dir) => typeof dir === "string" && dir.trim() !== "");
      for (const candidate of configured) {
        try {
          const canonical = resolveRealPath(candidate);
          if (isExistingDir(canonical)) {
            base = canonical;
            break;
          }
        } catch {
          // Try next configured root.
        }
      }
      base ??= resolveRealPath(os.homedir());
    }
  }
  const requested = target && target.trim() !== "" ? target.trim() : base;
  const absolute = path.isAbsolute(requested) ? path.resolve(requested) : path.resolve(base, requested);
  const dir = resolveRealPath(absolute);
  if (directoryScopeEnabled && !roots.some((root) => isPathInside(dir, root))) {
    throw new PathScopeError("outside_scope", "path is outside every allowed directory: " + (target ?? "."));
  }
  let isDirectory = false;
  try {
    isDirectory = statSync(dir).isDirectory();
  } catch {
    isDirectory = false;
  }
  if (!isDirectory) throw new Error("not a directory: " + (target ?? "."));

  const entries: DirEntry[] = [];
  const handle = opendirSync(dir);
  try {
    for (;;) {
      if (entries.length >= MAX_BROWSE_ENTRIES) break;
      const dirent = handle.readSync();
      if (dirent === null) break;
      const full = path.join(dir, dirent.name);
      let sizeBytes: number | null = null;
      if (!dirent.isDirectory() && !dirent.isSymbolicLink()) {
        try {
          sizeBytes = statSync(full).size;
        } catch {
          sizeBytes = null;
        }
      }
      entries.push({ name: dirent.name, path: full, isDir: dirent.isDirectory(), sizeBytes });
    }
  } finally {
    handle.closeSync();
  }
  entries.sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : a.isDir ? -1 : 1));

  // The parent is offered only while it stays inside one of the roots (when directory scope is enabled).
  const parentPath = path.dirname(dir);
  const parent =
    parentPath === dir || (directoryScopeEnabled && !roots.some((root) => isPathInside(parentPath, root)))
      ? null
      : parentPath;
  return { path: dir, parent, entries };
}
