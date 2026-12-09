/**
 * Per-user global MCP bundle store on the relay host: one namespace directory per tenant UUID under
 * GLOBAL_MCPS_DIR (`<GLOBAL_MCPS_DIR>/<ownerUserId>/<slug>`), each holding a validated `mcp.json`
 * manifest plus optional supporting files.
 *
 * HARD SECURITY INVARIANT 15 (PC-Agent-Only MCP Execution):
 * This store ONLY reads, validates, writes, deletes, and hashes MCP bundle files on disk. The relay
 * NEVER spawns, imports, evaluates, or opens outbound network connections to any configured MCP
 * server. For runtime execution, `loadGlobalMcpBundle` packages the validated folder into a
 * deterministic `McpBundle` streamed over WSS to the target PC-Agent.
 */
import type { Stats } from "node:fs";
import { lstat, mkdir, readdir, rm, stat } from "node:fs/promises";
import path from "node:path";
import {
  MAX_MCP_FILE_BYTES,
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
  resolveScopedPath,
  serializeMcpManifest,
  validateMcpName,
  validateMcpRelativePath,
  validateOwnerUserId,
  type GlobalStoreLimits,
  type McpBundle,
  type McpDetail,
  type McpFileMap,
  type McpManifest,
  type McpSummary,
} from "@ai-chat-workstation/shared";
import { GLOBAL_MCPS_DIR, getStorageLimitsHostCaps } from "../env.ts";

/**
 * Absolute once, at import: the guard resolves a relative target against its own scope root, not
 * process.cwd().
 */
const MCPS_ROOT = path.resolve(GLOBAL_MCPS_DIR);

/**
 * Serialises every mutation (add/update/remove/purge) of the global MCP store in-process so
 * concurrent requests cannot race past per-user quotas or collide on the same folder.
 */
let writeQueue: Promise<void> = Promise.resolve();

function withWriteLock<T>(run: () => Promise<T>): Promise<T> {
  const previous = writeQueue;
  let release!: () => void;
  writeQueue = new Promise<void>((resolve) => {
    release = resolve;
  });
  return previous.then(run).finally(release);
}

export type McpStoreErrorCode =
  | "invalid_name"
  | "invalid_path"
  | "invalid_manifest"
  | "invalid_request"
  | "file_too_large"
  | "too_many_files"
  | "not_found"
  | "conflict"
  | "path_out_of_scope"
  | "quota_exceeded"
  | "io_error";

export class McpStoreError extends Error {
  readonly code: McpStoreErrorCode;
  constructor(code: McpStoreErrorCode, message: string) {
    super(message);
    this.name = "McpStoreError";
    this.code = code;
  }
}

const notFound = (slug: string): McpStoreError =>
  new McpStoreError("not_found", `MCP ${JSON.stringify(slug)} does not exist`);

function resolveRoot(rootDir?: string): string {
  return path.resolve(rootDir ?? MCPS_ROOT);
}

function guardAgainst(target: string, scopeRoot: string): string {
  try {
    return resolveScopedPath(target, { activeFolder: scopeRoot, allowedDirectories: [scopeRoot] });
  } catch (err) {
    if (err instanceof PathScopeError) {
      throw new McpStoreError("path_out_of_scope", `MCP path rejected by the path guard (${err.code})`);
    }
    throw err;
  }
}

function mapValidationError(err: unknown, fallback: McpStoreErrorCode): McpStoreError {
  if (err instanceof McpStoreError) return err;
  if (err instanceof McpValidationError) {
    const code: McpStoreErrorCode =
      err.code === "invalid_name" ||
      err.code === "invalid_path" ||
      err.code === "invalid_manifest" ||
      err.code === "file_too_large" ||
      err.code === "too_many_files"
        ? err.code
        : "invalid_request";
    return new McpStoreError(code, err.message);
  }
  return new McpStoreError(fallback, err instanceof Error ? err.message : String(err));
}

function ownerId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new McpStoreError("invalid_request", "ownerUserId must be a UUID string");
  }
  try {
    return validateOwnerUserId(raw);
  } catch (err) {
    throw mapValidationError(err, "invalid_request");
  }
}

function mcpName(raw: unknown): string {
  if (typeof raw !== "string") throw new McpStoreError("invalid_name", "MCP name must be a string");
  try {
    return validateMcpName(raw);
  } catch (err) {
    throw mapValidationError(err, "invalid_name");
  }
}

function mcpFilePath(raw: unknown): string {
  if (typeof raw !== "string") throw new McpStoreError("invalid_path", "MCP file path must be a string");
  try {
    return validateMcpRelativePath(raw);
  } catch (err) {
    throw mapValidationError(err, "invalid_path");
  }
}

function normalizeManifestInput(raw: string | McpManifest): { manifestRaw: string; manifest: McpManifest } {
  try {
    if (typeof raw === "string") {
      const manifest = parseMcpManifest(raw);
      return { manifestRaw: raw, manifest };
    }
    if (typeof raw === "object" && raw !== null && !Array.isArray(raw)) {
      const manifestRaw = serializeMcpManifest(raw);
      const manifest = parseMcpManifest(manifestRaw);
      return { manifestRaw, manifest };
    }
    throw new McpStoreError("invalid_manifest", "manifest must be a JSON string or manifest object");
  } catch (err) {
    throw mapValidationError(err, "invalid_manifest");
  }
}

function checkBytes(rel: string, content: string): void {
  try {
    assertMcpFileBudget(content, rel);
  } catch (err) {
    throw mapValidationError(err, "file_too_large");
  }
}

function checkCount(count: number): void {
  try {
    assertMcpFileCount(count);
  } catch (err) {
    throw mapValidationError(err, "too_many_files");
  }
}

function missing(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException).code;
  return code === "ENOENT" || code === "ENOTDIR";
}

async function statOrNull(target: string): Promise<Stats | null> {
  try {
    return await stat(target);
  } catch (err) {
    if (missing(err)) return null;
    throw err;
  }
}

async function lstatOrNull(target: string): Promise<Stats | null> {
  try {
    return await lstat(target);
  } catch (err) {
    if (missing(err)) return null;
    throw err;
  }
}

/**
 * Resolves one tenant's MCP namespace (`<root>/<ownerUserId>`) behind the 3-check non-symlink +
 * UUID basename + strict containment guard.
 */
async function userMcpsRoot(rawOwnerId: string, rootDir?: string): Promise<{ root: string; userDir: string; userId: string }> {
  const root = resolveRoot(rootDir);
  const canonicalRoot = guardAgainst(root, root);
  const userId = ownerId(rawOwnerId);
  const addressed = path.join(canonicalRoot, userId);
  if ((await lstatOrNull(addressed))?.isSymbolicLink() === true) {
    throw new McpStoreError("path_out_of_scope", "user MCPs namespace is a link");
  }
  const userDir = guardAgainst(addressed, canonicalRoot);
  if (userDir === canonicalRoot || !isPathInside(userDir, canonicalRoot) || path.basename(userDir) !== userId) {
    throw new McpStoreError("path_out_of_scope", "user MCPs namespace resolves outside store root");
  }
  return { root: canonicalRoot, userDir, userId };
}

function scoped(userDir: string, base: string, ...segments: string[]): string {
  const folder = guardAgainst(base, userDir);
  const canonical = guardAgainst(path.join(folder, ...segments), userDir);
  if (canonical === folder || !isPathInside(canonical, folder)) {
    throw new McpStoreError("path_out_of_scope", "MCP path resolves to its own folder or to another MCP");
  }
  return canonical;
}

/**
 * 3-check non-symlink + slug match + strict containment folder guard (mirrors skills/store.ts
 * and pc-agent/src/tools/mcps.ts).
 */
async function mcpFolder(userDir: string, slug: string): Promise<string> {
  const addressed = path.join(userDir, slug);
  if ((await lstatOrNull(addressed))?.isSymbolicLink() === true) {
    throw new McpStoreError("path_out_of_scope", `MCP folder ${JSON.stringify(slug)} is a link`);
  }
  const folder = guardAgainst(addressed, userDir);
  if (folder === userDir || !isPathInside(folder, userDir)) {
    throw new McpStoreError("path_out_of_scope", `MCP folder ${JSON.stringify(slug)} resolves to the store root`);
  }
  if (path.basename(folder) !== slug) {
    throw new McpStoreError("path_out_of_scope", `MCP folder ${JSON.stringify(slug)} resolves to another folder`);
  }
  return folder;
}

/** Reads a regular non-symlink file, returning null if missing or not a regular file. */
async function readRegularText(target: string): Promise<string | null> {
  const info = await lstatOrNull(target);
  if (!info || info.isSymbolicLink() || !info.isFile()) return null;
  if (info.size > MAX_MCP_FILE_BYTES) {
    throw new McpStoreError(
      "file_too_large",
      `MCP file exceeds the ${MAX_MCP_FILE_BYTES}-byte per-file limit`,
    );
  }
  return Bun.file(target).text();
}

async function collectFiles(folder: string, prefix = ""): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(path.join(folder, prefix), { withFileTypes: true })) {
    const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) files.push(...(await collectFiles(folder, rel)));
    else if (entry.isFile()) files.push(rel);
  }
  return files.sort();
}

async function folderBytes(folder: string): Promise<number> {
  let entries;
  try {
    entries = await readdir(folder, { withFileTypes: true });
  } catch (err) {
    if (missing(err)) return 0;
    throw err;
  }
  let bytes = 0;
  for (const entry of entries) {
    if (entry.isDirectory()) {
      bytes += await folderBytes(path.join(folder, entry.name));
    } else if (entry.isFile()) {
      const info = await statOrNull(path.join(folder, entry.name));
      bytes += info?.isFile() ? info.size : 0;
    }
  }
  return bytes;
}

export interface GlobalMcpStoreUsage {
  folders: number;
  bytes: number;
}

async function usageInDir(userDir: string): Promise<GlobalMcpStoreUsage> {
  const root = await statOrNull(userDir);
  if (!root?.isDirectory()) return { folders: 0, bytes: 0 };
  let folders = 0;
  let bytes = 0;
  for (const entry of await readdir(userDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || !MCP_NAME_PATTERN.test(entry.name)) continue;
    folders += 1;
    bytes += await folderBytes(path.join(userDir, entry.name));
  }
  return { folders, bytes };
}

export async function globalMcpsUsage(ownerUserId: string, rootDir?: string): Promise<GlobalMcpStoreUsage> {
  return io(async () => {
    const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
    return usageInDir(userDir);
  });
}

function effectiveMcpsLimits(limits?: GlobalStoreLimits): GlobalStoreLimits {
  const hostCap = getStorageLimitsHostCaps().globalMcps;
  if (!limits) return hostCap;
  const maxFolders =
    typeof limits.maxFolders === "number" && Number.isFinite(limits.maxFolders) && limits.maxFolders >= 1
      ? Math.min(hostCap.maxFolders, Math.floor(limits.maxFolders))
      : hostCap.maxFolders;
  const maxBytes =
    typeof limits.maxBytes === "number" && Number.isFinite(limits.maxBytes) && limits.maxBytes >= 1
      ? Math.min(hostCap.maxBytes, Math.floor(limits.maxBytes))
      : hostCap.maxBytes;
  return { maxFolders, maxBytes };
}

export function globalMcpQuotaProblem(
  existing: GlobalMcpStoreUsage,
  incoming: GlobalMcpStoreUsage,
  limits?: GlobalStoreLimits,
): string | null {
  const fallback = getStorageLimitsHostCaps().globalMcps;
  const maxFolders =
    typeof limits?.maxFolders === "number" && Number.isFinite(limits.maxFolders) && limits.maxFolders >= 1
      ? Math.floor(limits.maxFolders)
      : fallback.maxFolders;
  const maxBytes =
    typeof limits?.maxBytes === "number" && Number.isFinite(limits.maxBytes) && limits.maxBytes >= 1
      ? Math.floor(limits.maxBytes)
      : fallback.maxBytes;
  if (existing.folders + incoming.folders > maxFolders) {
    return `global MCPs quota reached: ${existing.folders}/${maxFolders} folders (remove an MCP before adding another)`;
  }
  const total = existing.bytes + incoming.bytes;
  if (total > maxBytes) {
    return `global MCPs storage quota reached: ${existing.bytes}/${maxBytes} bytes; this MCP needs ${total - maxBytes} more bytes`;
  }
  return null;
}

function contentBytes(content: string): number {
  return Buffer.byteLength(content, "utf8");
}

async function summaryOf(
  slug: string,
  folder: string,
  manifestFile: string,
  manifest: McpManifest,
): Promise<McpSummary> {
  const info = await statOrNull(manifestFile);
  return {
    name: slug,
    scope: "global",
    transport: manifest.transport,
    description: manifest.description ?? null,
    tags: manifest.tags ?? [],
    version: manifest.version ?? null,
    // Slug only: callers must never learn the relay host's filesystem layout.
    path: slug,
    files: await collectFiles(folder),
    workstationId: null,
    updatedAt: info ? info.mtime.toISOString() : null,
    manifest,
  };
}

async function loadMcp(
  userDir: string,
  slug: string,
): Promise<{ folder: string; manifestRaw: string; manifest: McpManifest; summary: McpSummary }> {
  const folder = await mcpFolder(userDir, slug);
  const manifestFile = scoped(userDir, folder, MCP_MANIFEST_FILE);
  const manifestRaw = await readRegularText(manifestFile);
  if (manifestRaw === null) throw notFound(slug);
  let manifest: McpManifest;
  try {
    manifest = parseMcpManifest(manifestRaw);
  } catch (err) {
    throw mapValidationError(err, "invalid_manifest");
  }
  return {
    folder,
    manifestRaw,
    manifest,
    summary: await summaryOf(slug, folder, manifestFile, manifest),
  };
}

function assertNoPathCollisions(rels: ReadonlyArray<string>): void {
  // Case-insensitive collision detection (AUD-V20-L09) so Linux relay and Windows/macOS PC-Agent
  // agree and a bundle can never contain two files or a file+dir that collide on case-insensitive FS.
  const files = new Set<string>();
  const dirs = new Set<string>();
  for (const rel of rels) {
    const key = rel.toLowerCase();
    if (files.has(key)) {
      throw new McpStoreError("invalid_path", `duplicate MCP file path: ${JSON.stringify(rel)}`);
    }
    files.add(key);
    const parts = key.split("/");
    for (let i = 1; i < parts.length; i += 1) {
      dirs.add(parts.slice(0, i).join("/"));
    }
  }
  for (const rel of rels) {
    if (dirs.has(rel.toLowerCase())) {
      throw new McpStoreError(
        "invalid_path",
        `MCP path collision: ${JSON.stringify(rel)} cannot be both a file and a directory`,
      );
    }
  }
}

async function assertNoDiskCollisions(folder: string, writes: ReadonlyArray<{ rel: string }>): Promise<void> {
  const checkedDirs = new Set<string>();
  for (const write of writes) {
    const parts = write.rel.split("/");
    for (let i = 1; i < parts.length; i += 1) {
      const ancestorRel = parts.slice(0, i).join("/");
      if (checkedDirs.has(ancestorRel)) continue;
      checkedDirs.add(ancestorRel);
      const info = await lstatOrNull(path.join(folder, ...parts.slice(0, i)));
      if (info === null) continue;
      if (info.isSymbolicLink()) {
        throw new McpStoreError("path_out_of_scope", `MCP directory ${JSON.stringify(ancestorRel)} is a link`);
      }
      if (!info.isDirectory()) {
        throw new McpStoreError(
          "invalid_path",
          `MCP path collision: ${JSON.stringify(ancestorRel)} already exists as a file`,
        );
      }
    }
    const leafInfo = await lstatOrNull(path.join(folder, ...parts));
    if (leafInfo === null) continue;
    if (leafInfo.isSymbolicLink()) {
      throw new McpStoreError("path_out_of_scope", `MCP file ${JSON.stringify(write.rel)} is a link`);
    }
    if (leafInfo.isDirectory()) {
      throw new McpStoreError(
        "invalid_path",
        `MCP path collision: ${JSON.stringify(write.rel)} already exists as a directory`,
      );
    }
    if (!leafInfo.isFile()) {
      throw new McpStoreError("invalid_path", `MCP file target is not a regular file: ${JSON.stringify(write.rel)}`);
    }
  }
}

function supportingFiles(files: McpFileMap | undefined): Array<[string, string]> {
  const raw: unknown = files;
  if (raw === undefined || raw === null) return [];
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new McpStoreError("invalid_request", "files must map relative paths to file content");
  }
  const entries = Object.entries(raw as Record<string, unknown>).map(([rawPath, value]): [string, string] => {
    const rel = mcpFilePath(rawPath);
    if (isMcpManifestPath(rel)) {
      throw new McpStoreError("invalid_path", "mcp.json is written from manifest, not from files");
    }
    if (typeof value !== "string") {
      throw new McpStoreError("invalid_request", `files[${JSON.stringify(rawPath)}] must be a string`);
    }
    checkBytes(rel, value);
    return [rel, value];
  });
  assertNoPathCollisions(entries.map(([rel]) => rel));
  return entries;
}

function deletePaths(raw: string[] | undefined): string[] {
  const value: unknown = raw;
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new McpStoreError("invalid_request", "deleteFiles must be an array of paths");
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of value) {
    const rel = mcpFilePath(entry);
    if (isMcpManifestPath(rel)) throw new McpStoreError("invalid_path", "mcp.json cannot be deleted");
    const key = rel.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(rel);
  }
  return out;
}

async function io<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof McpStoreError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    throw new McpStoreError("io_error", `MCP store filesystem error${code ? ` (${code})` : ""}`);
  }
}

export async function listGlobalMcps(ownerUserId: string, rootDir?: string): Promise<McpSummary[]> {
  return io(async () => {
    const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
    const root = await statOrNull(userDir);
    if (!root?.isDirectory()) return [];
    const found: McpSummary[] = [];
    for (const entry of await readdir(userDir, { withFileTypes: true })) {
      if (!entry.isDirectory() || !MCP_NAME_PATTERN.test(entry.name)) continue;
      try {
        found.push((await loadMcp(userDir, entry.name)).summary);
      } catch (err) {
        if (!(err instanceof McpStoreError || missing(err))) throw err;
      }
    }
    return found.sort((a, b) => a.name.localeCompare(b.name));
  });
}

export async function readGlobalMcp(
  ownerUserId: string,
  name: string,
  filePath?: string,
  rootDir?: string,
): Promise<McpDetail> {
  return io(async () => {
    const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
    const slug = mcpName(name);
    const wanted = mcpFilePath(filePath ?? MCP_MANIFEST_FILE);
    const { folder, manifestRaw, summary } = await loadMcp(userDir, slug);
    const detail: McpDetail = { ...summary, manifestRaw };
    if (!isMcpManifestPath(wanted)) {
      const text = await readRegularText(scoped(userDir, folder, wanted));
      if (text === null) {
        throw new McpStoreError("not_found", `MCP ${JSON.stringify(slug)} has no file ${JSON.stringify(wanted)}`);
      }
      detail.filePath = wanted;
      detail.fileContent = text;
    }
    return detail;
  });
}

export async function addGlobalMcp(
  ownerUserId: string,
  input: { name: string; manifest: string | McpManifest; files?: McpFileMap },
  rootDir?: string,
  limits?: GlobalStoreLimits,
): Promise<McpSummary> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
      const slug = mcpName(input.name);
      const { manifestRaw } = normalizeManifestInput(input.manifest);
      const supporting = supportingFiles(input.files);
      checkCount(1 + supporting.length);
      const folder = await mcpFolder(userDir, slug);
      const writes = supporting.map(([rel, content]) => ({ file: scoped(userDir, folder, rel), content }));
      if ((await lstatOrNull(folder)) !== null) {
        throw new McpStoreError("conflict", `MCP ${JSON.stringify(slug)} already exists`);
      }
      const quota = globalMcpQuotaProblem(
        await usageInDir(userDir),
        {
          folders: 1,
          bytes: contentBytes(manifestRaw) + supporting.reduce((sum, [, content]) => sum + contentBytes(content), 0),
        },
        effectiveMcpsLimits(limits),
      );
      if (quota !== null) throw new McpStoreError("quota_exceeded", quota);

      await mkdir(userDir, { recursive: true });
      try {
        await mkdir(folder);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          throw new McpStoreError("conflict", `MCP ${JSON.stringify(slug)} already exists`);
        }
        throw err;
      }
      try {
        await Bun.write(scoped(userDir, folder, MCP_MANIFEST_FILE), manifestRaw);
        for (const write of writes) {
          await mkdir(path.dirname(write.file), { recursive: true });
          await Bun.write(write.file, write.content);
        }
        return (await loadMcp(userDir, slug)).summary;
      } catch (err) {
        try {
          const verified = await mcpFolder(userDir, slug);
          await rm(verified, { recursive: true, force: true });
        } catch {
          // Best effort cleanup; preserve original write error.
        }
        throw err;
      }
    }),
  );
}

export async function updateGlobalMcp(
  ownerUserId: string,
  name: string,
  input: { manifest?: string | McpManifest; files?: McpFileMap; deleteFiles?: string[] },
  rootDir?: string,
  limits?: GlobalStoreLimits,
): Promise<{ mcp: McpSummary; writtenFiles: string[]; deletedFiles: string[] }> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
      const slug = mcpName(name);
      const normalizedManifest = input.manifest !== undefined ? normalizeManifestInput(input.manifest) : null;
      const supporting = supportingFiles(input.files);
      const removals = deletePaths(input.deleteFiles);
      if (normalizedManifest === null && supporting.length === 0 && removals.length === 0) {
        throw new McpStoreError("invalid_request", "provide manifest, files or deleteFiles");
      }

      const { folder } = await loadMcp(userDir, slug);
      const existing = await collectFiles(folder);
      const writes = supporting.map(([rel, content]) => ({ rel, content, file: scoped(userDir, folder, rel) }));
      if (
        normalizedManifest !== null &&
        (await lstatOrNull(path.join(folder, MCP_MANIFEST_FILE)))?.isSymbolicLink() === true
      ) {
        throw new McpStoreError("path_out_of_scope", "mcp.json is a link");
      }
      await assertNoDiskCollisions(folder, writes);

      const writtenRelSet = new Set(writes.map((write) => write.rel.toLowerCase()));
      const deleted: Array<{ rel: string; file: string; existingBytes: number }> = [];
      for (const rel of removals) {
        if (writtenRelSet.has(rel.toLowerCase())) continue;
        const file = scoped(userDir, folder, rel);
        const info = await lstatOrNull(file);
        if (info === null) continue;
        if (!info.isFile()) {
          throw new McpStoreError("invalid_path", `only a regular file can be deleted: ${JSON.stringify(rel)}`);
        }
        deleted.push({ rel, file, existingBytes: info.size });
      }

      const next = new Set(existing);
      if (normalizedManifest !== null) next.add(MCP_MANIFEST_FILE);
      for (const write of writes) next.add(write.rel);
      for (const removal of deleted) next.delete(removal.rel);
      checkCount(next.size);

      // AUD-V20-L09: subtract replaced and deleted file sizes from folderAlready so updating
      // existing files near the quota never double-counts old + new bytes.
      const folderAlready = await folderBytes(folder);
      const usage = await usageInDir(userDir);
      let replacedBytes = deleted.reduce((sum, removal) => sum + removal.existingBytes, 0);
      if (normalizedManifest !== null) {
        const info = await lstatOrNull(path.join(folder, MCP_MANIFEST_FILE));
        if (info?.isFile()) replacedBytes += info.size;
      }
      for (const write of writes) {
        const info = await lstatOrNull(write.file);
        if (info?.isFile()) replacedBytes += info.size;
      }
      const incomingBytes =
        (normalizedManifest !== null ? contentBytes(normalizedManifest.manifestRaw) : 0) +
        supporting.reduce((sum, [, content]) => sum + contentBytes(content), 0);
      const projectedFolderBytes = Math.max(0, folderAlready - replacedBytes) + incomingBytes;
      const quota = globalMcpQuotaProblem(
        { folders: 0, bytes: Math.max(0, usage.bytes - folderAlready) },
        { folders: 0, bytes: projectedFolderBytes },
        effectiveMcpsLimits(limits),
      );
      if (quota !== null) throw new McpStoreError("quota_exceeded", quota);

      const writtenFiles: string[] = [];
      if (normalizedManifest !== null) {
        await Bun.write(path.join(folder, MCP_MANIFEST_FILE), normalizedManifest.manifestRaw);
        writtenFiles.push(MCP_MANIFEST_FILE);
      }
      for (const write of writes) {
        await mkdir(path.dirname(write.file), { recursive: true });
        await Bun.write(write.file, write.content);
        writtenFiles.push(write.rel);
      }
      for (const removal of deleted) {
        await rm(removal.file, { force: true });
      }
      return {
        mcp: (await loadMcp(userDir, slug)).summary,
        writtenFiles,
        deletedFiles: deleted.map((removal) => removal.rel),
      };
    }),
  );
}

export async function removeGlobalMcp(
  ownerUserId: string,
  name: string,
  rootDir?: string,
): Promise<{ name: string; path: string }> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
      const slug = mcpName(name);
      const folder = await mcpFolder(userDir, slug);
      if ((await lstatOrNull(folder)) === null) throw notFound(slug);
      await rm(folder, { recursive: true, force: true });
      return { name: slug, path: slug };
    }),
  );
}

/**
 * Recursively collects every regular file in an MCP bundle while strictly rejecting any symlink
 * or special filesystem entry so a poisoned folder can never exfiltrate relay host files.
 */
async function walkBundleFiles(
  userDir: string,
  folder: string,
  prefix: string,
  out: Array<{ rel: string; fullPath: string }>,
): Promise<void> {
  const dirPath = prefix === "" ? folder : scoped(userDir, folder, prefix);
  for (const entry of await readdir(dirPath, { withFileTypes: true })) {
    const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isSymbolicLink()) {
      throw new McpStoreError("path_out_of_scope", `MCP bundle entry ${JSON.stringify(rel)} is a symbolic link`);
    }
    if (entry.isDirectory()) {
      await walkBundleFiles(userDir, folder, rel, out);
      continue;
    }
    if (!entry.isFile()) {
      throw new McpStoreError("invalid_path", `MCP bundle entry ${JSON.stringify(rel)} is not a regular file`);
    }
    if (isMcpManifestPath(rel)) continue;
    const validRel = mcpFilePath(rel);
    const fullPath = scoped(userDir, folder, validRel);
    out.push({ rel: validRel, fullPath });
  }
}

/**
 * Packages a stored Global MCP folder into a deterministic `McpBundle` for streaming over WSS to
 * the target PC-Agent. Serialized via `withWriteLock` so bundles are never torn during concurrent
 * updates/deletes (AUD-V20-L09). NEVER spawns, evals, imports, or connects to the MCP server (Invariant 15).
 */
export async function loadGlobalMcpBundle(
  ownerUserId: string,
  name: string,
  rootDir?: string,
): Promise<McpBundle> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
      const slug = mcpName(name);
      const { folder, manifestRaw, manifest } = await loadMcp(userDir, slug);

      const discovered: Array<{ rel: string; fullPath: string }> = [];
      await walkBundleFiles(userDir, folder, "", discovered);
      discovered.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
      checkCount(1 + discovered.length);

      // Null-prototype map prevents prototype-key collisions (AUD-V20-L09).
      const files = Object.create(null) as McpFileMap;
      for (const item of discovered) {
        const text = await readRegularText(item.fullPath);
        if (text === null) {
          throw new McpStoreError("path_out_of_scope", `MCP bundle file ${JSON.stringify(item.rel)} is unreadable or a link`);
        }
        checkBytes(item.rel, text);
        files[item.rel] = text;
      }

      return {
        name: slug,
        scope: "global",
        contentHash: computeMcpContentHash(manifestRaw, files),
        manifestRaw,
        manifest,
        files,
      };
    }),
  );
}

/**
 * Deletes an entire tenant's global MCP namespace (`<root>/<ownerUserId>`) when the user is
 * permanently removed. Guarded by UUID validation + non-symlink + strict containment checks.
 */
export async function purgeUserGlobalMcps(ownerUserId: string, rootDir?: string): Promise<boolean> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userMcpsRoot(ownerUserId, rootDir);
      const info = await lstatOrNull(userDir);
      if (info === null) return false;
      if (info.isSymbolicLink() || !info.isDirectory()) {
        throw new McpStoreError("path_out_of_scope", "user MCPs namespace is not a regular directory");
      }
      await rm(userDir, { recursive: true, force: true });
      return true;
    }),
  );
}
