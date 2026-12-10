/**
 * Local MCP store behind the relay's mcp.* RPC methods: one folder per MCP server, rooted in a
 * directory the workstation's scope already allows.
 *
 * Security mirror of pc-agent/src/tools/skills.ts (Invariant 3):
 *  - Every root and everything below it goes through resolveAllowedPath (contained by
 *    allowedDirectories, falling back to activeFolder when allowedDirectories is empty).
 *  - Every MCP folder read, write, and recursive delete passes the 3-check gate:
 *    (1) leaf is not a symlink, (2) canonical basename equals the requested slug,
 *    (3) canonical folder sits strictly inside the root that owns it.
 *  - Every supporting file read, write, or delete checks for symlinks along the relative path,
 *    refuses aliasing mcp.json, and proves containment inside the MCP folder.
 */
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
  type Dirent,
  type Stats,
} from "node:fs";
import { readFile as readFileAsync } from "node:fs/promises";
import path from "node:path";
import {
  DEFAULT_LOCAL_MCPS_DIR_NAME,
  MAX_MCP_FILE_BYTES,
  MAX_MCP_FILES,
  MCP_MANIFEST_FILE,
  MCP_NAME_PATTERN,
  McpValidationError,
  PathScopeError,
  assertMcpFileBudget,
  assertMcpFileCount,
  computeMcpContentHash,
  isMcpManifestPath,
  isPathInside,
  parseMcpManifest,
  resolveAllowedPath,
  validateMcpDirectory,
  validateMcpName,
  validateMcpRelativePath,
  type AgentConfig,
  type McpDetail,
  type McpFileMap,
  type McpManifest,
  type McpSummary,
  type McpsAddParams,
  type McpsListParams,
  type McpsReadParams,
  type McpsRemoveParams,
  type McpsUpdateParams,
} from "@ai-chat-workstation/shared";
import { terminateClientsUsingFolder } from "./mcp-runtime.ts";
import type { Scope } from "./scope.ts";

/** Walk budget for a listing: well past the 50-file cap, small enough that a pathological tree cannot stall. */
const MAX_LISTED_FILES = MAX_MCP_FILES * 4;
/** Total byte cap read when hashing a local MCP folder so oversized trees cannot stall or OOM (AUD-V20-M13). */
const MAX_LOCAL_MCP_HASH_TOTAL_BYTES = MAX_MCP_FILES * MAX_MCP_FILE_BYTES;
/** Heavy dependency/VCS directories excluded from local MCP listing & hashing (AUD-V20-M13). */
const IGNORED_MCP_DIRS = new Set(["node_modules", ".git", ".venv", "__pycache__"]);

/** One MCP folder, with its mcp.json already proven inside it. */
interface McpFolder {
  path: string;
  manifestFile: string;
}

export interface ResolvedLocalMcp {
  folderPath: string;
  manifest: McpManifest;
  manifestRaw: string;
  contentHash: string;
}

export interface LocalMcpUpdateDetail {
  mcp: McpSummary;
  writtenFiles: string[];
  deletedFiles: string[];
}

export interface LocalMcpRemoveResult {
  removed: true;
  scope: "local";
  name: string;
  workstationId: string;
  path: string;
}

function scopeOf(config: AgentConfig): Scope {
  return {
    activeFolder: config.activeFolder,
    allowedDirectories: Array.isArray(config.allowedDirectories) ? config.allowedDirectories : [],
    directoryScopeEnabled: config.directoryScopeEnabled !== false,
    symlinkGuardEnabled: config.symlinkGuardEnabled !== false,
  };
}

/**
 * Containment list for local MCP roots: allowedDirectories decides it, falling back to
 * activeFolder only when allowedDirectories is empty (matching resolveScopedPath and skills.ts).
 */
export function allowedRootsOf(scope: Scope): string[] {
  const configured = scope.allowedDirectories.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  if (configured.length > 0) return configured;
  return typeof scope.activeFolder === "string" && scope.activeFolder.trim() !== "" ? [scope.activeFolder] : [];
}

/**
 * Resolves candidate MCP roots for one call:
 *  - Explicit `directory` is shape-validated via validateMcpDirectory and scope-checked via
 *    resolveAllowedPath; failures propagate loudly (never fall back).
 *  - Otherwise `config.localMcpsDirs` are checked in order, followed by `<activeFolder>/.mcps`.
 *    Any configured entry outside allowedDirectories is skipped so revoking a root hides its MCPs
 *    without breaking the rest of the listing.
 *  - "scan" returns every usable deduplicated root; "write" returns the first usable root.
 */
function resolveMcpRoots(scope: Scope, config: AgentConfig, mode: "scan" | "write", directory?: string): string[] {
  const allowed = allowedRootsOf(scope);
  const pathOpts = {
    directoryScopeEnabled: scope.directoryScopeEnabled,
    symlinkGuardEnabled: scope.symlinkGuardEnabled,
  };
  if (directory !== undefined) {
    const validated = validateMcpDirectory(directory);
    return [resolveAllowedPath(validated, allowed, pathOpts)];
  }

  const configured = Array.isArray(config.localMcpsDirs) ? config.localMcpsDirs : [];
  const candidates = configured.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  if (typeof config.activeFolder === "string" && config.activeFolder.trim() !== "") {
    candidates.push(path.join(config.activeFolder, DEFAULT_LOCAL_MCPS_DIR_NAME));
  }

  const roots: string[] = [];
  for (const candidate of candidates) {
    let root: string;
    try {
      const validated = validateMcpDirectory(candidate);
      root = resolveAllowedPath(validated, allowed, pathOpts);
    } catch {
      continue;
    }
    if (mode === "write") return [root];
    if (roots.includes(root)) continue;
    roots.push(root);
  }
  if (roots.length > 0) return roots;
  throw new Error(
    "no usable MCP directory: localMcpsDirs and <activeFolder>/" +
      DEFAULT_LOCAL_MCPS_DIR_NAME +
      " are unset or outside allowedDirectories [" +
      (allowed.join(", ") || "none configured") +
      "]",
  );
}

/**
 * 3-check gate between a caller-supplied MCP slug and node:fs, used by every read, write, and
 * recursive delete:
 *  1. The leaf must not be a symlink/junction (prevents deleting or escaping into a linked target).
 *  2. Canonical basename must equal the requested slug (prevents aliasing another sibling folder).
 *  3. Canonical folder must sit strictly inside its MCP root (never equal to the root itself).
 */
function resolveMcpFolder(root: string, name: string, scope: Scope): McpFolder {
  const leaf = path.join(root, name);
  let leafIsLink: boolean;
  try {
    leafIsLink = lstatSync(leaf).isSymbolicLink();
  } catch {
    leafIsLink = false; // a missing leaf is legal: add creates the folder below
  }
  if (leafIsLink) throw new PathScopeError("symlink_escape", "MCP folder must not be a link: " + name);

  const folder = resolveAllowedPath(leaf, allowedRootsOf(scope));
  if (path.basename(folder) !== name) {
    throw new PathScopeError("symlink_escape", "MCP folder resolves to a different name: " + name);
  }
  if (folder === root || !isPathInside(folder, root)) {
    throw new PathScopeError("symlink_escape", "MCP folder resolves outside its MCP root: " + name);
  }
  return { path: folder, manifestFile: resolveMcpFile(folder, MCP_MANIFEST_FILE, scope) };
}

function resolveMcpFile(folder: string, relPath: string, scope: Scope): string {
  const rel = validateMcpRelativePath(relPath);
  const file = resolveAllowedPath(path.join(folder, ...rel.split("/")), allowedRootsOf(scope));
  if (!isPathInside(file, folder)) {
    throw new PathScopeError("symlink_escape", "MCP file resolves outside its MCP folder: " + relPath);
  }
  return file;
}

/**
 * Refuses any pre-existing symlink along `rel` inside `folder` (both intermediate directories and
 * the leaf file itself) so a planted symlink can never redirect a read, write, or delete onto
 * `mcp.json` or outside the MCP folder.
 */
function assertNoSymlinkInMcpPath(folder: string, rel: string): void {
  const segments = rel.split("/");
  let current = folder;
  for (const segment of segments) {
    current = path.join(current, segment);
    let isLink: boolean;
    try {
      isLink = lstatSync(current).isSymbolicLink();
    } catch {
      return;
    }
    if (isLink) {
      throw new PathScopeError("symlink_escape", "MCP file path must not target or traverse a symlink: " + rel);
    }
  }
}

function resolveMutableSupportingFile(folder: string, relPath: string, scope: Scope): string {
  const rel = validateMcpRelativePath(relPath);
  assertNoSymlinkInMcpPath(folder, rel);
  const file = resolveMcpFile(folder, rel, scope);
  if (path.relative(folder, file).toLowerCase() === MCP_MANIFEST_FILE.toLowerCase()) {
    throw new PathScopeError("symlink_escape", "supporting file resolves to mcp.json: " + relPath);
  }
  return file;
}

/**
 * Locates the unique MCP folder matching `name` across the scan root list for mutations (update /
 * remove). A folder that fails the 3-check gate throws immediately and is never skipped. Two
 * matches across roots are refused rather than guessed.
 */
function locateMcpFolder(scope: Scope, config: AgentConfig, name: string, directory?: string): McpFolder {
  const matches: McpFolder[] = [];
  for (const root of resolveMcpRoots(scope, config, "scan", directory)) {
    const folder = resolveMcpFolder(root, name, scope);
    if (isDirectory(folder.path)) matches.push(folder);
  }
  if (matches.length === 1) return matches[0];
  if (matches.length === 0) throw new Error("MCP not found: " + name);
  throw new Error(
    "MCP " +
      name +
      " exists in more than one MCP directory: " +
      matches.map((match) => match.path).join(", ") +
      "; pass an explicit directory",
  );
}

/** Sorted, '/'-separated regular files, mcp.json first; symlinks and dependency/VCS dirs are skipped. */
function listMcpFiles(folder: string): string[] {
  const files: string[] = [];
  let visited = 0;
  const walk = (dir: string, prefix: string): void => {
    for (const entry of readEntries(dir)) {
      if (visited >= MAX_LISTED_FILES) return;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (IGNORED_MCP_DIRS.has(entry.name.toLowerCase())) continue;
        visited += 1;
        const rel = prefix === "" ? entry.name : prefix + "/" + entry.name;
        walk(path.join(dir, entry.name), rel);
      } else if (entry.isFile()) {
        visited += 1;
        const rel = prefix === "" ? entry.name : prefix + "/" + entry.name;
        files.push(rel);
      }
    }
  };
  walk(folder, "");
  let manifestEntry: string | null = null;
  const rest: string[] = [];
  for (const file of files) {
    if (file.toLowerCase() === MCP_MANIFEST_FILE) {
      manifestEntry ??= file;
    } else {
      rest.push(file);
    }
  }
  rest.sort((a, b) => a.localeCompare(b));
  return manifestEntry !== null ? [manifestEntry, ...rest] : rest;
}

function readValidatedManifest(folder: McpFolder): { manifestRaw: string; manifest: McpManifest } {
  assertNoSymlinkInMcpPath(folder.path, MCP_MANIFEST_FILE);
  const info = lstatOrNull(folder.manifestFile);
  if (!info || info.isSymbolicLink() || !info.isFile()) {
    throw new Error("MCP manifest not found: " + MCP_MANIFEST_FILE);
  }
  if (info.size > MAX_MCP_FILE_BYTES) {
    throw new McpValidationError(
      "file_too_large",
      `${MCP_MANIFEST_FILE} is ${info.size} bytes; the limit is ${MAX_MCP_FILE_BYTES} bytes`,
    );
  }
  const manifestRaw = readFileSync(folder.manifestFile, "utf8");
  const manifest = parseMcpManifest(manifestRaw);
  return { manifestRaw, manifest };
}

/**
 * Computes the canonical SHA-256 contentHash for a local MCP folder asynchronously via
 * `@ai-chat-workstation/shared`'s `computeMcpContentHash`, verifying regular non-symlink files (no FIFO hangs)
 * and bounding total read bytes so large supporting files fall back to size+mtime metadata
 * instead of blocking the event loop (AUD-V20-M01, AUD-V20-M13, AUD-V20-L09, AUD-V20-L13).
 */
async function computeLocalMcpHash(
  folder: McpFolder,
  manifestRaw: string,
  scope: Scope,
  listedFiles?: string[],
): Promise<string> {
  const files = listedFiles ?? listMcpFiles(folder.path);
  const entries: Array<{ path: string; content: string | Uint8Array }> = [];
  let totalReadBytes = 0;

  for (const rel of files) {
    if (isMcpManifestPath(rel)) continue;
    assertNoSymlinkInMcpPath(folder.path, rel);
    const file = resolveMcpFile(folder.path, rel, scope);
    const info = lstatOrNull(file);
    if (!info || info.isSymbolicLink() || !info.isFile()) continue;
    if (info.size <= MAX_MCP_FILE_BYTES && totalReadBytes + info.size <= MAX_LOCAL_MCP_HASH_TOTAL_BYTES) {
      const content = await readFileAsync(file);
      totalReadBytes += content.byteLength;
      if (content.byteLength <= MAX_MCP_FILE_BYTES) {
        entries.push({ path: rel, content });
      } else {
        entries.push({ path: rel, content: `oversized:${info.size}:${info.mtimeMs}` });
      }
    } else {
      entries.push({ path: rel, content: `oversized:${info.size}:${info.mtimeMs}` });
    }
  }
  return computeMcpContentHash(manifestRaw, entries);
}

function toSummary(folder: McpFolder, manifest: McpManifest, files: string[], config: AgentConfig): McpSummary {
  return {
    name: path.basename(folder.path),
    scope: "local",
    transport: manifest.transport,
    description: manifest.description ?? null,
    tags: manifest.tags ?? [],
    version: manifest.version ?? null,
    path: folder.path,
    files,
    workstationId: config.id,
    updatedAt: mtimeIso(folder.manifestFile) ?? mtimeIso(folder.path),
    manifest,
  };
}

function mcpFileEntries(files: McpFileMap | undefined): Array<[string, string]> {
  if (!files || typeof files !== "object" || Array.isArray(files)) return [];
  return Object.entries(files);
}

/** Validates all supporting writes upfront before any disk mutation occurs. */
function plannedWrites(files: McpFileMap | undefined): Array<[string, string]> {
  const writes: Array<[string, string]> = [];
  for (const [relPath, content] of mcpFileEntries(files)) {
    const rel = validateMcpRelativePath(relPath);
    if (isMcpManifestPath(rel)) {
      throw new McpValidationError("invalid_path", "mcp.json cannot be supplied through files; use manifest");
    }
    if (typeof content !== "string") {
      throw new McpValidationError("invalid_path", "MCP file content must be a string: " + rel);
    }
    assertMcpFileBudget(content, rel);
    writes.push([rel, content]);
  }
  const lowerPaths = writes.map(([rel]) => rel.toLowerCase());
  for (let i = 0; i < lowerPaths.length; i += 1) {
    for (let j = i + 1; j < lowerPaths.length; j += 1) {
      const a = lowerPaths[i];
      const b = lowerPaths[j];
      if (a === b || a.startsWith(b + "/") || b.startsWith(a + "/")) {
        throw new McpValidationError(
          "invalid_path",
          "conflicting MCP file paths: " + writes[i][0] + " and " + writes[j][0],
        );
      }
    }
  }
  return writes;
}

function plannedDeletions(deleteFiles: string[] | undefined): string[] {
  const paths = Array.isArray(deleteFiles) ? deleteFiles : [];
  return paths.map((relPath) => {
    const rel = validateMcpRelativePath(relPath);
    if (isMcpManifestPath(rel)) {
      throw new McpValidationError("invalid_path", "mcp.json cannot be deleted");
    }
    return rel;
  });
}

/** Rejects writes that collide with an existing entry of the opposite kind (file vs directory). */
function assertNoDiskCollisions(folder: string, writes: ReadonlyArray<[string, string]>): void {
  const checkedDirs = new Set<string>();
  for (const [rel] of writes) {
    const parts = rel.split("/");
    for (let i = 1; i < parts.length; i += 1) {
      const ancestorRel = parts.slice(0, i).join("/");
      if (checkedDirs.has(ancestorRel)) continue;
      checkedDirs.add(ancestorRel);
      const ancestorPath = path.join(folder, ...parts.slice(0, i));
      const info = lstatOrNull(ancestorPath);
      if (info === null) continue;
      if (info.isSymbolicLink()) {
        throw new PathScopeError("symlink_escape", "MCP directory is a link: " + ancestorRel);
      }
      if (!info.isDirectory()) {
        throw new McpValidationError("invalid_path", `MCP path collision: ${ancestorRel} already exists as a file`);
      }
    }
    const leafInfo = lstatOrNull(path.join(folder, ...parts));
    if (leafInfo !== null) {
      if (leafInfo.isSymbolicLink()) {
        throw new PathScopeError("symlink_escape", "MCP file is a link: " + rel);
      }
      if (leafInfo.isDirectory()) {
        throw new McpValidationError("invalid_path", `MCP path collision: ${rel} already exists as a directory`);
      }
    }
  }
}

function writeMcpFile(file: string, content: string): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content, "utf8");
}

function readEntries(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
}

function lstatOrNull(target: string): Stats | null {
  try {
    return lstatSync(target);
  } catch {
    return null;
  }
}

function isDirectory(target: string): boolean {
  try {
    return statSync(target).isDirectory();
  } catch {
    return false;
  }
}

function isFile(target: string): boolean {
  try {
    return statSync(target).isFile();
  } catch {
    return false;
  }
}

/** lstat, not existsSync: a dangling link counts as "already exists" so add never writes through it. */
function pathExists(target: string): boolean {
  return lstatOrNull(target) !== null;
}

function mtimeIso(target: string): string | null {
  try {
    return new Date(statSync(target).mtimeMs).toISOString();
  } catch {
    return null;
  }
}

function requireConfig(params: { config?: AgentConfig }): AgentConfig {
  if (!params || typeof params.config !== "object" || params.config === null) {
    throw new Error("mcp.* calls require a workstation AgentConfig");
  }
  return params.config;
}

export async function listLocalMcps(params: McpsListParams): Promise<McpSummary[]> {
  const config = requireConfig(params);
  const scope = scopeOf(config);
  const found = new Map<string, McpSummary>();
  for (const root of resolveMcpRoots(scope, config, "scan", params.directory)) {
    for (const entry of readEntries(root)) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      if (!MCP_NAME_PATTERN.test(entry.name)) continue;
      let folder: McpFolder;
      try {
        folder = resolveMcpFolder(root, entry.name, scope);
      } catch {
        continue; // an escaping or symlinked folder is excluded without failing the listing
      }
      if (!isDirectory(folder.path) || !isFile(folder.manifestFile)) continue;
      let parsed: { manifestRaw: string; manifest: McpManifest };
      try {
        parsed = readValidatedManifest(folder);
      } catch {
        continue; // one malformed or oversized mcp.json must not hide other valid MCPs
      }
      const summary = toSummary(folder, parsed.manifest, listMcpFiles(folder.path), config);
      if (!found.has(summary.name)) found.set(summary.name, summary); // earlier localMcpsDirs entries win
    }
  }
  return [...found.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export async function readLocalMcp(params: McpsReadParams): Promise<McpDetail> {
  const config = requireConfig(params);
  const scope = scopeOf(config);
  const name = validateMcpName(params.name);
  const requested =
    typeof params.filePath === "string" && params.filePath.trim() !== ""
      ? validateMcpRelativePath(params.filePath)
      : MCP_MANIFEST_FILE;
  if (requested.toLowerCase() !== MCP_MANIFEST_FILE && isMcpManifestPath(requested)) {
    throw new McpValidationError("invalid_path", "invalid MCP file path: " + requested);
  }

  for (const root of resolveMcpRoots(scope, config, "scan", params.directory)) {
    const folder = resolveMcpFolder(root, name, scope);
    if (!isDirectory(folder.path) || !isFile(folder.manifestFile)) continue;
    const { manifestRaw, manifest } = readValidatedManifest(folder);
    const listedFiles = listMcpFiles(folder.path);
    const contentHash = await computeLocalMcpHash(folder, manifestRaw, scope, listedFiles);
    const detail: McpDetail = {
      ...toSummary(folder, manifest, listedFiles, config),
      manifestRaw,
      contentHash,
    };
    if (requested.toLowerCase() !== MCP_MANIFEST_FILE) {
      assertNoSymlinkInMcpPath(folder.path, requested);
      const file = resolveMcpFile(folder.path, requested, scope);
      const info = lstatOrNull(file);
      if (!info || info.isSymbolicLink() || !info.isFile()) {
        throw new Error("MCP file not found: " + requested);
      }
      if (info.size > MAX_MCP_FILE_BYTES) {
        throw new McpValidationError(
          "file_too_large",
          `${requested} is ${info.size} bytes; the limit is ${MAX_MCP_FILE_BYTES} bytes`,
        );
      }
      detail.filePath = requested;
      detail.fileContent = await readFileAsync(file, "utf8");
    }
    return detail;
  }
  throw new Error("MCP not found: " + name);
}

export async function addLocalMcp(params: McpsAddParams): Promise<McpSummary> {
  const config = requireConfig(params);
  const scope = scopeOf(config);
  const name = validateMcpName(params.name);
  const manifestRaw = typeof params.manifest === "string" ? params.manifest : "";
  const manifest = parseMcpManifest(manifestRaw);
  const writes = plannedWrites(params.files);
  assertMcpFileCount(1 + writes.length);

  const root = resolveMcpRoots(scope, config, "write", params.directory)[0];
  const folder = resolveMcpFolder(root, name, scope);
  if (pathExists(folder.path)) throw new Error("MCP already exists: " + name);

  // Create parent root first, then create the leaf slug folder WITHOUT recursive: true so
  // concurrent creates fail atomically with EEXIST instead of merging or clobbering.
  mkdirSync(root, { recursive: true });
  try {
    mkdirSync(folder.path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error("MCP already exists: " + name);
    }
    throw err;
  }

  try {
    assertNoSymlinkInMcpPath(folder.path, MCP_MANIFEST_FILE);
    writeMcpFile(folder.manifestFile, manifestRaw);
    for (const [rel, text] of writes) {
      const target = resolveMutableSupportingFile(folder.path, rel, scope);
      writeMcpFile(target, text);
    }
  } catch (err) {
    try {
      rmSync(folder.path, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of the partial folder; preserve the original error.
    }
    throw err;
  }
  return toSummary(folder, manifest, listMcpFiles(folder.path), config);
}

/** Shared core for updateLocalMcp and relay RPC reporting written/deleted file lists. */
export async function updateLocalMcpDetailed(params: McpsUpdateParams): Promise<LocalMcpUpdateDetail> {
  const config = requireConfig(params);
  const scope = scopeOf(config);
  const name = validateMcpName(params.name);
  const writes = plannedWrites(params.files);
  const deletions = plannedDeletions(params.deleteFiles);
  if (params.manifest === undefined && writes.length === 0 && deletions.length === 0) {
    throw new Error("nothing to update: provide manifest, files or deleteFiles");
  }

  let nextManifest: McpManifest | undefined;
  let nextManifestRaw: string | undefined;
  if (params.manifest !== undefined) {
    if (typeof params.manifest !== "string") {
      throw new McpValidationError("invalid_manifest", "mcp.json content must be a non-empty JSON object");
    }
    nextManifest = parseMcpManifest(params.manifest);
    nextManifestRaw = params.manifest;
  }

  const folder = locateMcpFolder(scope, config, name, params.directory);
  const currentManifest = nextManifest ?? readValidatedManifest(folder).manifest;

  // Exclude any path also written in this update from deletions (case-insensitive for Windows parity).
  const writtenLower = new Set(writes.map(([rel]) => rel.toLowerCase()));
  const effectiveDeletions = deletions.filter((rel) => !writtenLower.has(rel.toLowerCase()));

  const after = new Set(listMcpFiles(folder.path).map((file) => file.toLowerCase()));
  if (nextManifestRaw !== undefined) after.add(MCP_MANIFEST_FILE.toLowerCase());
  for (const [rel] of writes) after.add(rel.toLowerCase());
  for (const rel of effectiveDeletions) after.delete(rel.toLowerCase());
  assertMcpFileCount(after.size);

  // Pre-validate every target path against symlinks, containment, and disk collisions before any write.
  if (nextManifestRaw !== undefined) {
    assertNoSymlinkInMcpPath(folder.path, MCP_MANIFEST_FILE);
  }
  assertNoDiskCollisions(folder.path, writes);
  const resolvedWrites: Array<[string, string, string]> = writes.map(([rel, text]) => [
    rel,
    resolveMutableSupportingFile(folder.path, rel, scope),
    text,
  ]);
  const resolvedDeletions: Array<[string, string]> = effectiveDeletions.map((rel) => [
    rel,
    resolveMutableSupportingFile(folder.path, rel, scope),
  ]);

  // Terminate any pooled stdio MCP server rooted in this folder before mutating files on disk so
  // stale server processes do not linger and Windows releases file handles cleanly (AUD-V20-M12).
  const terminated = terminateClientsUsingFolder(folder.path);
  if (terminated > 0 && process.platform === "win32") {
    await Bun.sleep(50);
  }

  const writtenFiles: string[] = [];
  if (nextManifestRaw !== undefined) {
    writeMcpFile(folder.manifestFile, nextManifestRaw);
    writtenFiles.push(MCP_MANIFEST_FILE);
  }
  for (const [rel, file, text] of resolvedWrites) {
    writeMcpFile(file, text);
    writtenFiles.push(rel);
  }
  const deletedFiles: string[] = [];
  for (const [rel, file] of resolvedDeletions) {
    if (!isFile(file)) continue;
    rmSync(file, { force: false });
    deletedFiles.push(rel);
  }
  return {
    mcp: toSummary(folder, currentManifest, listMcpFiles(folder.path), config),
    writtenFiles,
    deletedFiles,
  };
}

export async function updateLocalMcp(params: McpsUpdateParams): Promise<McpSummary> {
  const result = await updateLocalMcpDetailed(params);
  return result.mcp;
}

export async function removeLocalMcp(params: McpsRemoveParams): Promise<LocalMcpRemoveResult> {
  const config = requireConfig(params);
  const scope = scopeOf(config);
  const name = validateMcpName(params.name);
  // The recursive delete only ever receives a folder proven by resolveMcpFolder: a non-link leaf
  // whose basename equals the requested slug and which sits strictly inside its allowed root.
  const folder = locateMcpFolder(scope, config, name, params.directory);
  const info = lstatOrNull(folder.path);
  if (!info || info.isSymbolicLink() || !info.isDirectory()) {
    throw new PathScopeError("symlink_escape", "MCP folder cannot be removed safely: " + name);
  }
  // Terminate pooled MCP servers rooted in this folder BEFORE deleting so Windows never fails with
  // EBUSY and removed MCPs never keep running (AUD-V20-M12).
  const terminated = terminateClientsUsingFolder(folder.path);
  if (terminated > 0 && process.platform === "win32") {
    await Bun.sleep(50);
  }
  rmSync(folder.path, { recursive: true, force: false, maxRetries: 5, retryDelay: 50 });
  return { removed: true, scope: "local", name, workstationId: config.id, path: folder.path };
}

/**
 * Locates a local MCP folder for execution in mcp-runtime.ts, validates its manifest, and computes
 * a deterministic canonical SHA-256 contentHash via `computeMcpContentHash` so edits invalidate
 * pooled stdio server instances and TOCTOU pins automatically (AUD-V20-M01, AUD-V20-M13).
 */
export async function resolveLocalMcpFolder(
  config: AgentConfig,
  name: string,
  directory?: string,
): Promise<ResolvedLocalMcp> {
  const scope = scopeOf(config);
  const slug = validateMcpName(name);
  for (const root of resolveMcpRoots(scope, config, "scan", directory)) {
    const folder = resolveMcpFolder(root, slug, scope);
    if (!isDirectory(folder.path) || !isFile(folder.manifestFile)) continue;
    const { manifestRaw, manifest } = readValidatedManifest(folder);
    const contentHash = await computeLocalMcpHash(folder, manifestRaw, scope);
    return {
      folderPath: folder.path,
      manifest,
      manifestRaw,
      contentHash,
    };
  }
  throw new Error("MCP not found: " + slug);
}
