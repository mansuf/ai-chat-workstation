/**
 * Directory scope guard. Every path the sandbox touches is resolved and proven to live
 * inside the workstation's active folder (and its allowed roots) before any fs call.
 * Runs inside the PC agent, so it must never trust caller-supplied paths.
 */
import { lstatSync, readlinkSync, type Stats } from "node:fs";
import path from "node:path";

export type PathScopeErrorCode =
  | "null_byte"
  | "empty_path"
  | "no_active_folder"
  | "outside_scope"
  | "symlink_escape"
  | "invalid_path";

export class PathScopeError extends Error {
  readonly code: PathScopeErrorCode;
  constructor(code: PathScopeErrorCode, message: string) {
    super(message);
    this.name = "PathScopeError";
    this.code = code;
  }
}

const isWin = process.platform === "win32";

const WINDOWS_ABS = /^[a-zA-Z]:[\\/]/;
const UNC_ABS = /^\\\\[^\\]/;
const COMPLETE_UNC = /^\\\\[^\\/]+[\\/][^\\/]+/;
const WIN32_NAMESPACE_SLASHED = /^(?:\/\/[?.](?:\/|$)|\/\?\?(?:\/|$))/;
const EXTENDED_PREFIX = /^(?:\\\\\?\\|\\\?\?\\)/;
const EXTENDED_UNC = /^(?:\\\\\?\\|\\\?\?\\)unc\\([^\\/]+[\\/][^\\/]+.*)$/i;
const EXTENDED_VOLUME = /^(?:\\\\\?\\|\\\?\?\\)volume\{[^}]*\}(?:[\\/]|$)/i;
const EXTENDED_DRIVE = /^(?:\\\\\?\\|\\\?\?\\)([A-Za-z]:[\\/].*)$/;
const DEVICE_PREFIX = /^\\\\\.[\\/]/;

function isWin32Namespace(p: string): boolean {
  return WIN32_NAMESPACE_SLASHED.test(p.replace(/\\/g, "/"));
}

function isIncompleteUnc(p: string): boolean {
  return p.startsWith("\\\\") && !COMPLETE_UNC.test(p);
}

/** Windows-style absolute path: `C:\\...`, `C:/...` or a `\\\\server\\share` UNC path. */
export function isWindowsAbsolutePath(p: string): boolean {
  return WINDOWS_ABS.test(p) || UNC_ABS.test(p);
}

/**
 * Lexical containment for paths that do not belong to the running OS.
 *
 * The relay and the admin server run in Linux containers but manage Windows agents, so
 * `path.relative` (which treats "\\" as an ordinary character on POSIX) would report every
 * Windows path as unrelated — silently blocking every execution. This resolves "." / ".."
 * without touching the filesystem, accepts either separator style, and compares
 * case-insensitively the way Windows does.
 *
 * The three schemes (posix, drive, unc) are kept apart on purpose: `\\server\\share\\a` is not
 * inside `/server/share/a`, and `D:/x` is not inside `C:/`. The volume anchor (`C:`, `//s/share`)
 * is compared before the empty-segment shortcut, otherwise every volume root would contain every
 * other one, and ".." can never pop the anchor.
 */
interface PortablePath {
  scheme: "posix" | "drive" | "unc" | "relative" | "invalid";
  anchor: string[];
  segments: string[];
}

function portableOf(value: string): PortablePath {
  const unified = value.replace(/\\/g, "/");
  // Reject bare UNC prefixes like "\\server" or "//server/" (no share name) so they are never
  // misclassified as POSIX "/server" (AUD-V20-L01).
  if (/^\/\/[^/]/.test(unified)) {
    const unc = /^\/\/([^/]+)\/([^/]+)/.exec(unified);
    if (!unc) {
      return { scheme: "invalid", anchor: [], segments: [] };
    }
    return {
      scheme: "unc",
      anchor: ["//" + unc[1].toLowerCase() + "/" + unc[2].toLowerCase()],
      segments: unified.slice(unc[0].length).split("/"),
    };
  }
  const drive = /^([a-z]):\//i.exec(unified);
  if (drive) {
    return { scheme: "drive", anchor: [drive[1].toLowerCase() + ":"], segments: unified.slice(drive[0].length).split("/") };
  }
  if (unified.startsWith("/")) return { scheme: "posix", anchor: [], segments: unified.slice(1).split("/") };
  return { scheme: "relative", anchor: [], segments: unified.split("/") };
}

export function isPathInsidePortable(child: string, parent: string): boolean {
  const target = portableOf(child);
  const root = portableOf(parent);
  if (target.scheme === "invalid" || root.scheme === "invalid") return false;
  if (target.scheme !== root.scheme) return false; // posix vs drive vs unc
  if (target.anchor.length !== root.anchor.length) return false; // C: vs D:, //s/share vs //s/share2
  if (!root.anchor.every((part, index) => target.anchor[index] === part)) return false;
  // Windows roots (drive / UNC) compare case-insensitively; POSIX & relative paths remain case-sensitive (AUD-V20-L01).
  const caseInsensitive = root.scheme === "drive" || root.scheme === "unc";
  // "out" holds only the segments after the anchor (the anchor itself was compared above), so a ".."
  // here folds back to the volume root and cannot pop the anchor. Flooring at root.anchor.length
  // rejected the first ".." at depth 1 on a drive or UNC root, so "C:\a\..\b" was not inside "C:\b".
  const floor = 0;
  const fold = (parts: string[]): string[] | null => {
    const out: string[] = [];
    for (const part of parts) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        if (out.length <= floor) return null; // climbed above the volume root
        out.pop();
        continue;
      }
      out.push(caseInsensitive ? part.toLowerCase() : part);
    }
    return out;
  };
  const targetSegments = fold(target.segments);
  const rootSegments = fold(root.segments);
  if (targetSegments === null || rootSegments === null) return false;
  if (rootSegments.length === 0) return true; // the volume root covers everything
  if (targetSegments.length < rootSegments.length) return false;
  return rootSegments.every((segment, index) => targetSegments[index] === segment);
}

function normalizeForCompare(p: string): string {
  let resolved = path.resolve(p);
  if (isWin) resolved = resolved.toLowerCase();
  // A drive root must keep its separator: "C:" means "the current directory on C:", "C:\" means
  // the volume. Stripping it made isPathInside("C:\\work", "C:\\") false.
  const isDriveRoot = /^[a-z]:[\\/]$/.test(resolved);
  if (resolved.length > 1 && /[\\/]$/.test(resolved) && !isDriveRoot) resolved = resolved.slice(0, -1);
  return resolved;
}

/** True when `child` is `parent` itself or nested under it. */
export function isPathInside(child: string, parent: string): boolean {
  // Foreign-style paths are compared lexically; native ones go through path.relative.
  if (!isWin && (isWindowsAbsolutePath(child) || isWindowsAbsolutePath(parent))) {
    return isPathInsidePortable(child, parent);
  }
  const rel = path.relative(normalizeForCompare(parent), normalizeForCompare(child));
  if (rel === "") return true;
  // ".." is the parent; ".." + sep is a sibling; "..foo" is a file that merely starts with dots.
  if (rel === ".." || rel.startsWith(".." + path.sep)) return false;
  return !path.isAbsolute(rel);
}

/** Rejects embedded NUL bytes, which truncate paths inside the OS layer. */
export function assertNoNullByte(p: string): void {
  if (p.includes("\u0000")) throw new PathScopeError("null_byte", "path contains a NUL byte");
}

/**
 * True when `p` carries a colon outside a Windows drive anchor (`^[A-Za-z]:[\\/]`), which on NTFS
 * opens an Alternate Data Stream (`file:stream`, `.:stream`, `C:\dir\file.txt:hidden`) or names a
 * drive-relative path (`C:foo`). Enforced on Windows and on foreign Windows-style paths validated
 * from POSIX hosts; ordinary POSIX filenames on POSIX hosts are left alone.
 */
export function hasAlternateDataStream(p: string, windowsStyle: boolean = isWin): boolean {
  if (!p.includes(":")) return false;
  if (!windowsStyle && !isWindowsAbsolutePath(p)) return false;
  const body = WINDOWS_ABS.test(p) ? p.slice(2) : p;
  return body.includes(":");
}

/** Rejects Win32 device/namespace prefixes, bare/incomplete UNC roots, and NTFS Alternate Data Streams (`:` after drive anchor). */
export function assertNoAlternateDataStream(p: string, windowsStyle: boolean = isWin): void {
  if (isWin32Namespace(p)) {
    throw new PathScopeError("invalid_path", `Win32 device namespace paths are not allowed: ${p}`);
  }
  if (isIncompleteUnc(p)) {
    throw new PathScopeError("invalid_path", `incomplete UNC path: ${p}`);
  }
  if (hasAlternateDataStream(p, windowsStyle)) {
    throw new PathScopeError("invalid_path", `path contains a disallowed colon (NTFS alternate data stream): ${p}`);
  }
}

/** Refuses more link hops than any real tree needs; a cycle must fail closed, not spin. */
export const MAX_SYMLINK_HOPS = 32;

/**
 * Normalises the Win32/NT namespace prefix Windows `readlink` returns on junctions and symlinks.
 * Drive targets (`\\?\C:\...`) drop the prefix, UNC targets (`\\?\UNC\server\share...`) become
 * `\\server\share...`, and volume-GUID / raw device targets fail closed instead of collapsing into
 * a relative-looking path that would resolve inside the active folder (AUD-V15-M13).
 */
export function stripNamespace(value: string): string {
  if (EXTENDED_PREFIX.test(value)) {
    const unc = EXTENDED_UNC.exec(value);
    if (unc) return "\\\\" + unc[1];
    if (EXTENDED_VOLUME.test(value)) {
      throw new PathScopeError("symlink_escape", `symlink targets a Windows volume namespace: ${value}`);
    }
    const drive = EXTENDED_DRIVE.exec(value);
    if (drive) return drive[1];
    throw new PathScopeError("symlink_escape", `symlink targets an unsupported Windows namespace: ${value}`);
  }
  if (DEVICE_PREFIX.test(value)) {
    throw new PathScopeError("symlink_escape", `symlink targets a Windows device namespace: ${value}`);
  }
  return value;
}

function splitRoot(absolute: string): { root: string; parts: string[] } {
  const sep = isWin ? /[\\/]+/ : /\/+/; // a POSIX filename may contain a backslash
  if (isWin && /^[\\/]{2}/.test(absolute)) {
    const unc = /^[\\/]{2}([^\\/]+)[\\/]([^\\/]+)(?:[\\/]|$)/.exec(absolute);
    if (!unc) {
      throw new PathScopeError("invalid_path", `incomplete UNC path: ${absolute}`);
    }
    return {
      root: "\\\\" + unc[1] + "\\" + unc[2] + "\\",
      parts: absolute.slice(unc[0].length).split(sep).filter(Boolean),
    };
  }
  const drive = isWin ? /^([A-Za-z]:)[\\/]?/.exec(absolute) : null;
  if (drive) return { root: drive[1] + "\\", parts: absolute.slice(drive[0].length).split(sep).filter(Boolean) };
  return { root: path.sep, parts: absolute.split(sep).filter(Boolean) };
}

/**
 * Canonicalises a path that may not exist: every segment is inspected with lstat, every symlink is
 * followed through readlink (so a link whose target is missing is still followed), and the missing
 * tail is appended verbatim. Native paths of this platform only.
 *
 * lstat is what makes a dangling link visible: realpathSync refuses a link whose target is missing,
 * so a walk built on it stopped at the link and handed the link path back — and the caller's write
 * then followed the link out of scope.
 */
export function resolveRealPath(target: string, hops = 0): string {
  if (hops > MAX_SYMLINK_HOPS) {
    throw new PathScopeError("symlink_escape", "symlink chain is too deep to resolve");
  }
  if (hops === 0) assertNoAlternateDataStream(target);
  const absolute = path.resolve(target);
  const { root, parts } = splitRoot(absolute);
  let current = root;
  for (let index = 0; index < parts.length; index += 1) {
    const candidate = path.join(current, parts[index]);
    let stats: Stats;
    try {
      stats = lstatSync(candidate);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ENOTDIR") {
        // Nothing at or below this segment exists (either missing or a verified non-symlink
        // ancestor is a regular file rather than a directory), so no later segment can be a link.
        return path.join(candidate, ...parts.slice(index + 1));
      }
      throw new PathScopeError("symlink_escape", "cannot inspect " + candidate);
    }
    if (!stats.isSymbolicLink()) {
      current = candidate;
      continue;
    }
    let rawLink: string;
    try {
      rawLink = readlinkSync(candidate);
    } catch {
      throw new PathScopeError("symlink_escape", "cannot read the link at " + candidate);
    }
    const link = stripNamespace(rawLink);
    if (hasAlternateDataStream(link)) {
      throw new PathScopeError("symlink_escape", "symlink targets an NTFS alternate data stream: " + candidate);
    }
    const next = path.isAbsolute(link) ? link : path.join(current, link);
    const rest = parts.slice(index + 1);
    return resolveRealPath(rest.length === 0 ? next : path.join(next, ...rest), hops + 1);
  }
  return current;
}

/**
 * Resolves each configured allowed root independently so one unreadable, unmounted or cyclic root
 * does not break access to the remaining valid roots (AUD-V15-M13). Dropping a broken entry can
 * only narrow scope; if no usable root remains the caller still fails closed.
 */
function resolveUsableRoots(roots: string[]): string[] {
  const resolved: string[] = [];
  for (const root of roots) {
    if (typeof root !== "string" || root.trim() === "") continue;
    try {
      resolved.push(resolveRealPath(root));
    } catch {
      // Skip unreadable/broken roots individually; callers still fail closed if none contain target.
    }
  }
  return resolved;
}

/** Kept for its callers and tests; now the lstat/readlink walk. */
export function realpathAllowMissing(target: string): string {
  return resolveRealPath(target);
}

export interface ScopeOptions {
  activeFolder: string | null | undefined;
  allowedDirectories: string[];
  /** When false, paths outside activeFolder and allowedDirectories are permitted (default true). */
  directoryScopeEnabled?: boolean;
  /** When false, symlinks inside scope may resolve outside activeFolder / allowedDirectories (default true). */
  symlinkGuardEnabled?: boolean;
}

export interface AllowedPathOptions {
  /** When false, absolute paths outside allowedDirectories are permitted (default true). */
  directoryScopeEnabled?: boolean;
  /** When false, symlinks inside allowedDirectories may resolve outside them (default true). */
  symlinkGuardEnabled?: boolean;
}

/**
 * Resolves `target` (absolute, or relative to activeFolder) to a canonical absolute path
 * proven to sit inside the active folder and inside one allowed root (when directory scope
 * and symlink guards are enabled, the default).
 *
 * The active-folder proof runs unconditionally, before the allowed-root one: a link that leaves the
 * active folder must report symlink_escape, and a path the walker cannot prove must not fall through
 * to a weaker check just because its leaf did not exist yet.
 */
export function resolveScopedPath(target: string, opts: ScopeOptions): string {
  if (typeof target !== "string" || target.trim() === "") {
    throw new PathScopeError("empty_path", "path must be a non-empty string");
  }
  assertNoNullByte(target);
  assertNoAlternateDataStream(target);

  const directoryScopeEnabled = opts.directoryScopeEnabled !== false;
  const symlinkGuardEnabled = opts.symlinkGuardEnabled !== false;

  if (!directoryScopeEnabled) {
    let abs: string;
    if (path.isAbsolute(target)) {
      abs = path.resolve(target);
    } else {
      const activeFolder = opts.activeFolder;
      if (typeof activeFolder !== "string" || activeFolder.trim() === "") {
        throw new PathScopeError("no_active_folder", "workstation has no active folder configured");
      }
      assertNoNullByte(activeFolder);
      assertNoAlternateDataStream(activeFolder);
      const activeRoot = resolveRealPath(activeFolder);
      abs = path.resolve(activeRoot, target);
    }
    return resolveRealPath(abs);
  }

  const activeFolder = opts.activeFolder;
  if (typeof activeFolder !== "string" || activeFolder.trim() === "") {
    throw new PathScopeError("no_active_folder", "workstation has no active folder configured");
  }
  assertNoNullByte(activeFolder);
  assertNoAlternateDataStream(activeFolder);

  // Symmetrical with the target walk, so a symlinked active folder (e.g. macOS /var -> /private/var)
  // accepts absolute paths under either the logical activeFolder or its canonical realpath (AUD-V20-L01).
  const activeLogical = path.resolve(activeFolder);
  const activeRoot = resolveRealPath(activeFolder);
  const abs = path.isAbsolute(target) ? path.resolve(target) : path.resolve(activeRoot, target);

  // Lexical pre-check: keeps the plain "../" traversal reporting outside_scope.
  if (!isPathInside(abs, activeRoot) && !isPathInside(abs, activeLogical)) {
    throw new PathScopeError("outside_scope", `path escapes the active folder: ${target}`);
  }

  // Every segment is canonicalised here, including the links in a path that does not exist yet.
  const canonical = resolveRealPath(abs);
  if (symlinkGuardEnabled && !isPathInside(canonical, activeRoot)) {
    throw new PathScopeError("symlink_escape", `symlinked path resolves outside the active folder: ${target}`);
  }

  // Filter blank/whitespace strings so [""] never resolves to process.cwd() (AUD-V20-L01).
  const configuredRoots = opts.allowedDirectories.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  const roots = opts.allowedDirectories.length > 0 ? configuredRoots : [activeFolder];
  // No cross-call cache: an admin config change must take effect on the next tool call.
  const usableRoots = resolveUsableRoots(roots);
  const rootTarget = symlinkGuardEnabled ? canonical : abs;
  const inAllowed =
    usableRoots.some((root) => isPathInside(rootTarget, root)) ||
    (!symlinkGuardEnabled && roots.some((root) => isPathInside(abs, root)));
  if (!inAllowed) {
    throw new PathScopeError("outside_scope", `path is outside every allowed directory: ${target}`);
  }

  return canonical;
}

/**
 * Resolves `target` (absolute only) to a canonical path proven to sit inside one of
 * `allowedDirectories` (when directory scope and symlink guards are enabled, the default).
 * Same defences as resolveScopedPath, minus the active-folder proof: a local skills root is a
 * workstation setting, not a child of the active folder, so containment is decided against the
 * list alone.
 *
 * The stage order mirrors resolveScopedPath on purpose: a lexical escape reports outside_scope, and
 * only a path the walker canonicalises out of every root reports symlink_escape.
 */
export function resolveAllowedPath(
  target: string,
  allowedDirectories: string[],
  opts?: AllowedPathOptions,
): string {
  if (typeof target !== "string" || target.trim() === "") {
    throw new PathScopeError("empty_path", "path must be a non-empty string");
  }
  assertNoNullByte(target);
  assertNoAlternateDataStream(target);
  // Nothing here resolves a relative path: activeFolder is not part of this contract, and folding
  // against process.cwd() would contain the path against whichever directory the agent started in.
  if (!path.isAbsolute(target)) {
    throw new PathScopeError("invalid_path", `path must be absolute: ${target}`);
  }

  const directoryScopeEnabled = opts?.directoryScopeEnabled !== false;
  const symlinkGuardEnabled = opts?.symlinkGuardEnabled !== false;

  if (!directoryScopeEnabled) {
    return resolveRealPath(path.resolve(target));
  }

  const roots = allowedDirectories.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  if (roots.length === 0) {
    throw new PathScopeError("outside_scope", `no allowed directory is configured to contain the path: ${target}`);
  }

  const abs = path.resolve(target);
  const usableRoots = resolveUsableRoots(roots);
  // Lexical pre-check against both configured roots and their canonical targets: a symlinked allowed
  // root must accept children addressed through either its logical path or its canonical path.
  if (!roots.some((root) => isPathInside(abs, root)) && !usableRoots.some((root) => isPathInside(abs, root))) {
    throw new PathScopeError("outside_scope", `path is outside every allowed directory: ${target}`);
  }

  const canonical = resolveRealPath(abs);
  // No cross-call cache: an admin config change must take effect on the next tool call.
  if (symlinkGuardEnabled && !usableRoots.some((root) => isPathInside(canonical, root))) {
    throw new PathScopeError("symlink_escape", `symlinked path resolves outside every allowed directory: ${target}`);
  }

  return canonical;
}

/** Validates an `allowed_directories` entry from admin config. */
export function assertAllowedDirectory(dir: string): string {
  assertNoNullByte(dir);
  assertNoAlternateDataStream(dir);
  // A remote Windows agent contributes Windows paths while this process may run on Linux.
  if (path.isAbsolute(dir)) return path.resolve(dir);
  if (isWindowsAbsolutePath(dir)) return dir;
  throw new PathScopeError("invalid_path", "allowed directory must be absolute");
}
