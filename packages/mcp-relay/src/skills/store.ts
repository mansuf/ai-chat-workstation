/**
 * Per-user global skills on the relay host: one namespace directory per tenant UUID under
 * GLOBAL_SKILLS_DIR (`<GLOBAL_SKILLS_DIR>/<ownerUserId>/<slug>`), each holding SKILL.md plus
 * optional supporting files. Slugs, owner ids and relative paths arrive from callers, so every
 * path is resolved through the shared scope guard rooted at the store (invariant 3, relay side)
 * and every summary reports the folder relative to the user's namespace: callers never learn
 * this host's layout or another user's skills (invariant 14).
 */
import type { Stats } from "node:fs";
import { lstat, mkdir, readdir, rename, rm, stat } from "node:fs/promises";
import path from "node:path";
import {
  PathScopeError,
  SKILL_NAME_PATTERN,
  UUID_PATTERN,
  assertSkillFileBudget,
  assertSkillFileCount,
  isPathInside,
  isSkillManifestPath,
  parseSkillFrontmatter,
  resolveScopedPath,
  validateOwnerUserId,
  validateSkillName,
  validateSkillRelativePath,
  type GlobalStoreLimits,
  type SkillDetail,
  type SkillFileMap,
  type SkillSummary,
} from "@ai-chat-workstation/shared";
import { GLOBAL_SKILLS_DIR, getStorageLimitsHostCaps } from "../env.ts";

const SKILL_FILE = "SKILL.md";

/**
 * Absolute once, at import: the guard resolves a relative target against its own scope root, not the
 * process cwd, so a relative store root would be looked for inside itself (data/skills/data/skills).
 */
const SKILLS_ROOT = path.resolve(GLOBAL_SKILLS_DIR);

/**
 * AUD-V15-M08: serialises every mutation (add/update/remove/purge/migrate) of the global store
 * in-process so concurrent requests cannot race past MAX_GLOBAL_SKILLS / MAX_GLOBAL_SKILLS_TOTAL_BYTES
 * or collide on the same skill folder. Each queued promise always resolves on release, so one failed
 * call never poisons later writes.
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

export type SkillStoreErrorCode =
  | "invalid_name"
  | "invalid_path"
  | "invalid_request"
  | "file_too_large"
  | "too_many_files"
  | "not_found"
  | "conflict"
  | "path_out_of_scope"
  | "quota_exceeded"
  | "io_error";

/** Everything a caller can trigger, as a code: the MCP layer answers with it and never parses text. */
export class SkillStoreError extends Error {
  readonly code: SkillStoreErrorCode;
  constructor(code: SkillStoreErrorCode, message: string) {
    super(message);
    this.name = "SkillStoreError";
    this.code = code;
  }
}

const notFound = (slug: string): SkillStoreError =>
  new SkillStoreError("not_found", `skill ${JSON.stringify(slug)} does not exist`);

function resolveRoot(rootDir?: string): string {
  return path.resolve(rootDir ?? SKILLS_ROOT);
}

/**
 * The containment primitive: `target` is canonicalised and proven to sit inside `scopeRoot` before
 * any fs call. PathScopeError embeds the absolute path it rejected, so only its code travels out.
 */
function guardAgainst(target: string, scopeRoot: string): string {
  try {
    return resolveScopedPath(target, { activeFolder: scopeRoot, allowedDirectories: [scopeRoot] });
  } catch (err) {
    if (err instanceof PathScopeError) {
      throw new SkillStoreError("path_out_of_scope", `skill path rejected by the path guard (${err.code})`);
    }
    throw err;
  }
}

/** Shared validation throws plain Errors; the store hands out codes. */
function asStoreError<T>(code: SkillStoreErrorCode, run: () => T): T {
  try {
    return run();
  } catch (err) {
    throw new SkillStoreError(code, err instanceof Error ? err.message : String(err));
  }
}

function ownerId(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new SkillStoreError("invalid_request", "ownerUserId must be a UUID string");
  }
  return asStoreError("invalid_request", () => validateOwnerUserId(raw));
}

function skillName(raw: unknown): string {
  if (typeof raw !== "string") throw new SkillStoreError("invalid_name", "skill name must be a string");
  return asStoreError("invalid_name", () => validateSkillName(raw));
}

function skillFilePath(raw: unknown): string {
  if (typeof raw !== "string") throw new SkillStoreError("invalid_path", "skill file path must be a string");
  return asStoreError("invalid_path", () => {
    const rel = validateSkillRelativePath(raw);
    // "." normalises to the folder itself, which is not a file and must never be a write or delete target.
    if (rel === ".") throw new Error(`skill file path must name a file: ${JSON.stringify(raw)}`);
    return rel;
  });
}

/** Rejects an over-budget file before it is written, so the folder never holds what the cap forbids. */
const checkBytes = (rel: string, content: string): void =>
  asStoreError("file_too_large", () => assertSkillFileBudget(rel, content));
const checkCount = (count: number): void => asStoreError("too_many_files", () => assertSkillFileCount(count));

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
 * Resolves one tenant's namespace directory (`<root>/<ownerUserId>`) behind the same 3-check
 * non-symlink + UUID basename + strict containment guard used for individual skill folders.
 */
async function userSkillsRoot(rawOwnerId: string, rootDir?: string): Promise<{ root: string; userDir: string; userId: string }> {
  const root = resolveRoot(rootDir);
  const canonicalRoot = guardAgainst(root, root);
  const userId = ownerId(rawOwnerId);
  const addressed = path.join(canonicalRoot, userId);
  if ((await lstatOrNull(addressed))?.isSymbolicLink() === true) {
    throw new SkillStoreError("path_out_of_scope", "user skills namespace is a link");
  }
  const userDir = guardAgainst(addressed, canonicalRoot);
  if (userDir === canonicalRoot || !isPathInside(userDir, canonicalRoot) || path.basename(userDir) !== userId) {
    throw new SkillStoreError("path_out_of_scope", "user skills namespace resolves outside store root");
  }
  return { root: canonicalRoot, userDir, userId };
}

/**
 * Resolves `segments` under `base` and proves the result stays strictly inside it. The guard alone
 * accepts equality and sibling folders, which would let a symlink planted in one skill carry a write
 * or a delete into another skill (or onto the folder itself).
 */
function scoped(userDir: string, base: string, ...segments: string[]): string {
  const folder = guardAgainst(base, userDir);
  const canonical = guardAgainst(path.join(folder, ...segments), userDir);
  if (canonical === folder || !isPathInside(canonical, folder)) {
    throw new SkillStoreError("path_out_of_scope", "skill path resolves to its own folder or to another skill");
  }
  return canonical;
}

/**
 * A skill folder that provably is the folder the caller named - not merely a path inside the store.
 * Containment is not identity: `<root>/sibling -> <root>/alpha` passes the guard and isPathInside, so a
 * write "to sibling" would land in alpha and a remove would delete it. Three assertions close it, and they
 * are the three the agent's local store applies, so the relay and the agent agree on the rule:
 * the addressed leaf is not a link, canonicalisation keeps its name, and it is neither the root nor outside.
 */
async function skillFolder(userDir: string, slug: string): Promise<string> {
  const addressed = path.join(userDir, slug);
  if ((await lstatOrNull(addressed))?.isSymbolicLink() === true) {
    throw new SkillStoreError("path_out_of_scope", `skill folder ${JSON.stringify(slug)} is a link`);
  }
  const folder = guardAgainst(addressed, userDir);
  if (folder === userDir || !isPathInside(folder, userDir)) {
    throw new SkillStoreError("path_out_of_scope", `skill folder ${JSON.stringify(slug)} resolves to the store root`);
  }
  if (path.basename(folder) !== slug) {
    throw new SkillStoreError("path_out_of_scope", `skill folder ${JSON.stringify(slug)} resolves to another folder`);
  }
  return folder;
}

/** A folder without a readable regular SKILL.md is not a skill, so absence is null and never an error. */
async function readText(target: string): Promise<string | null> {
  const info = await lstatOrNull(target);
  if (!info || info.isSymbolicLink() || !info.isFile()) return null;
  return Bun.file(target).text();
}

/**
 * Every regular file in the skill folder, root-relative and POSIX-shaped. Dirents are lstat-shaped, so a
 * linked directory is never entered; a link is not a regular file and is left out of the listing.
 */
async function collectFiles(folder: string, prefix = ""): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(path.join(folder, prefix), { withFileTypes: true })) {
    const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) files.push(...(await collectFiles(folder, rel)));
    else if (entry.isFile()) files.push(rel);
  }
  return files.sort();
}

/** The summed size of one skill folder. A vanished entry mid-walk counts as zero bytes, never as an error. */
async function folderBytes(folder: string): Promise<number> {
  let entries;
  try {
    // Dirents are lstat-shaped: a linked directory is reported as a link, so it is neither entered nor
    // counted and the quota cannot be inflated by pointing a skill at something outside the store.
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

export interface GlobalStoreUsage {
  folders: number;
  bytes: number;
}

async function usageInDir(userDir: string): Promise<GlobalStoreUsage> {
  const root = await statOrNull(userDir);
  if (!root?.isDirectory()) return { folders: 0, bytes: 0 };
  let folders = 0;
  let bytes = 0;
  for (const entry of await readdir(userDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || !SKILL_NAME_PATTERN.test(entry.name)) continue;
    folders += 1;
    bytes += await folderBytes(path.join(userDir, entry.name));
  }
  return { folders, bytes };
}

/**
 * What one user's namespace already holds. A folder that is not a serveable skill (wrong name shape,
 * a link) does not consume the library quota - listGlobalSkills would never show it, so charging for
 * it would refuse an add for a folder the operator cannot even see.
 */
export async function storeUsage(ownerUserId: string, rootDir?: string): Promise<GlobalStoreUsage> {
  return io(async () => {
    const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
    return usageInDir(userDir);
  });
}

function effectiveSkillsLimits(limits?: GlobalStoreLimits): GlobalStoreLimits {
  const hostCap = getStorageLimitsHostCaps().globalSkills;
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

/**
 * AUD-NEW-M05: the store is a curated per-user library on a read-only container with one bind mount,
 * not an upload target. Pure so the arithmetic is testable without writing 64 MiB; the message names
 * the limit and the way out, because "quota exceeded" alone leaves the caller with nothing to do.
 */
export function globalQuotaProblem(
  existing: GlobalStoreUsage,
  incoming: GlobalStoreUsage,
  limits?: GlobalStoreLimits,
): string | null {
  const fallback = getStorageLimitsHostCaps().globalSkills;
  const maxFolders =
    typeof limits?.maxFolders === "number" && Number.isFinite(limits.maxFolders) && limits.maxFolders >= 1
      ? Math.floor(limits.maxFolders)
      : fallback.maxFolders;
  const maxBytes =
    typeof limits?.maxBytes === "number" && Number.isFinite(limits.maxBytes) && limits.maxBytes >= 1
      ? Math.floor(limits.maxBytes)
      : fallback.maxBytes;
  if (existing.folders + incoming.folders > maxFolders) {
    return `global skills quota reached: ${existing.folders}/${maxFolders} folders (remove a skill before adding another)`;
  }
  const total = existing.bytes + incoming.bytes;
  if (total > maxBytes) {
    return `global skills storage quota reached: ${existing.bytes}/${maxBytes} bytes; this skill needs ${total - maxBytes} more bytes`;
  }
  return null;
}

/** UTF-8 bytes, not string length: one emoji-bearing reference is four bytes per character. */
function contentBytes(content: string): number {
  return Buffer.byteLength(content, "utf8");
}

async function summaryOf(slug: string, folder: string, skillFile: string, markdown: string): Promise<SkillSummary> {
  const meta = parseSkillFrontmatter(markdown);
  const info = await statOrNull(skillFile);
  return {
    name: slug,
    scope: "global",
    description: meta.description ?? null,
    tags: meta.tags ?? [],
    version: meta.version ?? null,
    // The slug, not the absolute folder: an MCP client must not learn the relay's filesystem layout.
    path: slug,
    files: await collectFiles(folder),
    workstationId: null,
    updatedAt: info ? info.mtime.toISOString() : null,
  };
}

/** The one loader behind list/read/add/update; callers get the summary and SKILL.md in one pass. */
async function loadSkill(
  userDir: string,
  slug: string,
): Promise<{ folder: string; markdown: string; summary: SkillSummary }> {
  const folder = await skillFolder(userDir, slug);
  const skillFile = scoped(userDir, folder, SKILL_FILE);
  const markdown = await readText(skillFile);
  if (markdown === null) throw notFound(slug);
  return { folder, markdown, summary: await summaryOf(slug, folder, skillFile, markdown) };
}

/**
 * AUD-V15-M08: rejects duplicate normalised paths and file/directory prefix collisions within the same
 * write (e.g. writing both `foo` and `foo/bar`), before any filesystem mutation occurs.
 */
function assertNoPathCollisions(rels: ReadonlyArray<string>): void {
  // Case-insensitive collision detection (AUD-V20-L09) so Linux relay and Windows/macOS PC-Agent agree.
  const files = new Set<string>();
  const dirs = new Set<string>();
  for (const rel of rels) {
    const key = rel.toLowerCase();
    if (files.has(key)) {
      throw new SkillStoreError("invalid_path", `duplicate skill file path: ${JSON.stringify(rel)}`);
    }
    files.add(key);
    const parts = key.split("/");
    for (let i = 1; i < parts.length; i += 1) {
      dirs.add(parts.slice(0, i).join("/"));
    }
  }
  for (const rel of rels) {
    if (dirs.has(rel.toLowerCase())) {
      throw new SkillStoreError(
        "invalid_path",
        `skill path collision: ${JSON.stringify(rel)} cannot be both a file and a directory`,
      );
    }
  }
}

/**
 * AUD-V15-M08: rejects supporting writes that collide with an existing entry of the opposite kind
 * (writing `foo/bar` when `foo` is an existing file, or writing `foo` when `foo` is an existing
 * directory) or target/traverse a symlink inside the skill folder. Runs before the first byte is
 * written so a refused update leaves the folder byte-identical.
 */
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
        throw new SkillStoreError("path_out_of_scope", `skill directory ${JSON.stringify(ancestorRel)} is a link`);
      }
      if (!info.isDirectory()) {
        throw new SkillStoreError(
          "invalid_path",
          `skill path collision: ${JSON.stringify(ancestorRel)} already exists as a file`,
        );
      }
    }
    const leafInfo = await lstatOrNull(path.join(folder, ...parts));
    if (leafInfo === null) continue;
    if (leafInfo.isSymbolicLink()) {
      throw new SkillStoreError("path_out_of_scope", `skill file ${JSON.stringify(write.rel)} is a link`);
    }
    if (leafInfo.isDirectory()) {
      throw new SkillStoreError(
        "invalid_path",
        `skill path collision: ${JSON.stringify(write.rel)} already exists as a directory`,
      );
    }
    if (!leafInfo.isFile()) {
      throw new SkillStoreError("invalid_path", `skill file target is not a regular file: ${JSON.stringify(write.rel)}`);
    }
  }
}

/**
 * Validates every caller path and every byte count before a write happens, so a rejected request leaves
 * no half-built folder behind.
 */
function supportingFiles(files: SkillFileMap | undefined): Array<[string, string]> {
  const raw: unknown = files;
  if (raw === undefined || raw === null) return [];
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new SkillStoreError("invalid_request", "files must map relative paths to file content");
  }
  const entries = Object.entries(raw as Record<string, unknown>).map(([rawPath, value]): [string, string] => {
    const rel = skillFilePath(rawPath);
    // AUD-NEW-M05: the predicate runs on the already-normalised rel, so skill.md, SKILL.MD and
    // .\skill.md all collide with the manifest on a case-insensitive host and are refused alike.
    if (isSkillManifestPath(rel)) {
      throw new SkillStoreError("invalid_path", "SKILL.md is written from content, not from files");
    }
    if (typeof value !== "string") {
      throw new SkillStoreError("invalid_request", `files[${JSON.stringify(rawPath)}] must be a string`);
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
  if (!Array.isArray(value)) throw new SkillStoreError("invalid_request", "deleteFiles must be an array of paths");
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of value) {
    const rel = skillFilePath(entry);
    if (isSkillManifestPath(rel)) throw new SkillStoreError("invalid_path", "SKILL.md cannot be deleted");
    const key = rel.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(rel);
  }
  return out;
}

/** Anything the filesystem throws that we did not classify is one code with no path in it. */
async function io<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof SkillStoreError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    throw new SkillStoreError("io_error", `skills store filesystem error${code ? ` (${code})` : ""}`);
  }
}

/** A user namespace that was never written is empty; a missing root must not create anything or throw. */
export async function listGlobalSkills(ownerUserId: string, rootDir?: string): Promise<SkillSummary[]> {
  return io(async () => {
    const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
    const root = await statOrNull(userDir);
    if (!root?.isDirectory()) return [];
    const found: SkillSummary[] = [];
    for (const entry of await readdir(userDir, { withFileTypes: true })) {
      // Anything else is not a skill folder we could serve, including an entry the guard refuses:
      // one planted link must cost its own row, not the whole listing.
      if (!entry.isDirectory() || !SKILL_NAME_PATTERN.test(entry.name)) continue;
      try {
        found.push((await loadSkill(userDir, entry.name)).summary);
      } catch (err) {
        if (!(err instanceof SkillStoreError || missing(err))) throw err;
      }
    }
    return found.sort((a, b) => a.name.localeCompare(b.name));
  });
}

export async function readGlobalSkill(
  ownerUserId: string,
  name: string,
  filePath?: string,
  rootDir?: string,
): Promise<SkillDetail> {
  return io(async () => {
    const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
    const slug = skillName(name);
    const wanted = skillFilePath(filePath ?? SKILL_FILE);
    const { folder, markdown, summary } = await loadSkill(userDir, slug);
    const detail: SkillDetail = { ...summary, content: markdown };
    if (!isSkillManifestPath(wanted)) {
      const text = await readText(scoped(userDir, folder, wanted));
      if (text === null) {
        throw new SkillStoreError("not_found", `skill ${JSON.stringify(slug)} has no file ${JSON.stringify(wanted)}`);
      }
      detail.filePath = wanted;
      detail.fileContent = text;
    }
    return detail;
  });
}

export async function addGlobalSkill(
  ownerUserId: string,
  params: { name: string; content: string; files?: SkillFileMap },
  rootDir?: string,
  limits?: GlobalStoreLimits,
): Promise<SkillSummary> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
      const slug = skillName(params.name);
      if (typeof params.content !== "string") throw new SkillStoreError("invalid_request", "content must be a string");
      checkBytes(SKILL_FILE, params.content);
      const supporting = supportingFiles(params.files);
      checkCount(1 + supporting.length);
      const folder = await skillFolder(userDir, slug);
      const writes = supporting.map(([rel, content]) => ({ file: scoped(userDir, folder, rel), content }));
      if ((await lstatOrNull(folder)) !== null) {
        throw new SkillStoreError("conflict", `skill ${JSON.stringify(slug)} already exists`);
      }
      // AUD-NEW-M05: measured and refused before the first mkdir, so a rejected add leaves nothing on
      // disk. updateGlobalSkill runs the same byte check for the same reason (AUD-NEW-F1).
      const quota = globalQuotaProblem(
        await usageInDir(userDir),
        {
          folders: 1,
          bytes: contentBytes(params.content) + supporting.reduce((sum, [, content]) => sum + contentBytes(content), 0),
        },
        effectiveSkillsLimits(limits),
      );
      if (quota !== null) throw new SkillStoreError("quota_exceeded", quota);
      await mkdir(userDir, { recursive: true }); // the namespace exists from the first write on, never from a read
      // AUD-V15-M08: create the leaf folder without `{ recursive: true }` so EEXIST maps atomically to
      // `conflict` and we never overwrite or clean up a folder we did not create.
      try {
        await mkdir(folder);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          throw new SkillStoreError("conflict", `skill ${JSON.stringify(slug)} already exists`);
        }
        throw err;
      }
      try {
        await Bun.write(scoped(userDir, folder, SKILL_FILE), params.content);
        for (const write of writes) {
          await mkdir(path.dirname(write.file), { recursive: true });
          await Bun.write(write.file, write.content);
        }
        return (await loadSkill(userDir, slug)).summary;
      } catch (err) {
        // Clean up the newly created partial folder behind the same 3-stage gate before rethrowing.
        try {
          const verified = await skillFolder(userDir, slug);
          await rm(verified, { recursive: true, force: true });
        } catch {
          // Best effort: preserve the original write failure.
        }
        throw err;
      }
    }),
  );
}

export async function updateGlobalSkill(
  ownerUserId: string,
  params: {
    name: string;
    content?: string;
    files?: SkillFileMap;
    deleteFiles?: string[];
  },
  rootDir?: string,
  limits?: GlobalStoreLimits,
): Promise<{ skill: SkillSummary; writtenFiles: string[]; deletedFiles: string[] }> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
      const slug = skillName(params.name);
      if (params.content !== undefined && typeof params.content !== "string") {
        throw new SkillStoreError("invalid_request", "content must be a string");
      }
      if (params.content !== undefined) checkBytes(SKILL_FILE, params.content);
      const supporting = supportingFiles(params.files);
      const removals = deletePaths(params.deleteFiles);
      if (params.content === undefined && supporting.length === 0 && removals.length === 0) {
        throw new SkillStoreError("invalid_request", "provide content, files or deleteFiles");
      }

      const { folder } = await loadSkill(userDir, slug);
      const existing = await collectFiles(folder);
      const writes = supporting.map(([rel, content]) => ({ rel, content, file: scoped(userDir, folder, rel) }));
      if (params.content !== undefined && (await lstatOrNull(path.join(folder, SKILL_FILE)))?.isSymbolicLink() === true) {
        throw new SkillStoreError("path_out_of_scope", "SKILL.md is a link");
      }
      await assertNoDiskCollisions(folder, writes);
      // Existence and regularity are decided before the first byte is written: a rejected delete must not
      // leave an applied write behind. Missing targets are skipped, not failed. Paths also written in
      // this update are excluded from deletion so write-then-delete cannot erase a re-added file (AUD-V15-L02).
      const writtenRelSet = new Set(writes.map((write) => write.rel.toLowerCase()));
      const deleted: Array<{ rel: string; file: string; existingBytes: number }> = [];
      for (const rel of removals) {
        if (writtenRelSet.has(rel.toLowerCase())) continue;
        const file = scoped(userDir, folder, rel);
        const info = await lstatOrNull(file);
        if (info === null) continue;
        if (!info.isFile()) {
          throw new SkillStoreError("invalid_path", `only a regular file can be deleted: ${JSON.stringify(rel)}`);
        }
        deleted.push({ rel, file, existingBytes: info.size });
      }
      // Counted before writing for the same reason: the cap is a property of the folder, not of a request.
      const next = new Set(existing);
      if (params.content !== undefined) next.add(SKILL_FILE);
      for (const write of writes) next.add(write.rel);
      for (const removal of deleted) next.delete(removal.rel);
      checkCount(next.size);

      // AUD-NEW-F1 + AUD-V20-L09: subtract replaced/deleted file sizes before adding incomingBytes
      // so in-place updates near the 64 MiB cap do not double-count old + new bytes.
      const folderAlready = await folderBytes(folder);
      const usage = await usageInDir(userDir);
      let replacedBytes = deleted.reduce((sum, removal) => sum + removal.existingBytes, 0);
      if (params.content !== undefined) {
        const info = await lstatOrNull(path.join(folder, SKILL_FILE));
        if (info?.isFile()) replacedBytes += info.size;
      }
      for (const write of writes) {
        const info = await lstatOrNull(write.file);
        if (info?.isFile()) replacedBytes += info.size;
      }
      const incomingBytes =
        (params.content !== undefined ? contentBytes(params.content) : 0) +
        supporting.reduce((sum, [, content]) => sum + contentBytes(content), 0);
      const projectedFolderBytes = Math.max(0, folderAlready - replacedBytes) + incomingBytes;
      const quota = globalQuotaProblem(
        { folders: 0, bytes: Math.max(0, usage.bytes - folderAlready) },
        { folders: 0, bytes: projectedFolderBytes },
        effectiveSkillsLimits(limits),
      );
      if (quota !== null) throw new SkillStoreError("quota_exceeded", quota);

      const writtenFiles: string[] = [];
      if (params.content !== undefined) {
        await Bun.write(path.join(folder, SKILL_FILE), params.content);
        writtenFiles.push(SKILL_FILE);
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
        skill: (await loadSkill(userDir, slug)).summary,
        writtenFiles,
        deletedFiles: deleted.map((removal) => removal.rel),
      };
    }),
  );
}

export async function removeGlobalSkill(
  ownerUserId: string,
  name: string,
  rootDir?: string,
): Promise<{ name: string; path: string }> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
      const slug = skillName(name);
      const folder = await skillFolder(userDir, slug);
      if ((await lstatOrNull(folder)) === null) throw notFound(slug);
      // Only the skill folder itself, after containment: the user namespace root is one segment up.
      await rm(folder, { recursive: true, force: true });
      return { name: slug, path: slug };
    }),
  );
}

/**
 * Deletes an entire tenant's global skills namespace (`<root>/<ownerUserId>`) when the user is
 * permanently removed. Guarded by UUID validation + non-symlink + strict containment checks.
 */
export async function purgeUserGlobalSkills(ownerUserId: string, rootDir?: string): Promise<boolean> {
  return withWriteLock(() =>
    io(async () => {
      const { userDir } = await userSkillsRoot(ownerUserId, rootDir);
      const info = await lstatOrNull(userDir);
      if (info === null) return false;
      if (info.isSymbolicLink() || !info.isDirectory()) {
        throw new SkillStoreError("path_out_of_scope", "user skills namespace is not a regular directory");
      }
      await rm(userDir, { recursive: true, force: true });
      return true;
    }),
  );
}

/**
 * Idempotent v1.x -> v2.0.0 migration: moves root-level legacy skill folders (`<root>/<slug>`
 * holding a regular `SKILL.md`, excluding symlinks and existing UUID user namespaces) into
 * `<root>/<primaryAdminUserId>/<slug>` if the destination does not already exist.
 */
export async function migrateLegacyGlobalSkills(
  primaryAdminUserId: string,
  rootDir?: string,
): Promise<{ migrated: string[]; skipped: string[] }> {
  return withWriteLock(() =>
    io(async () => {
      const { root, userDir } = await userSkillsRoot(primaryAdminUserId, rootDir);
      const rootStat = await statOrNull(root);
      if (!rootStat?.isDirectory()) return { migrated: [], skipped: [] };

      const candidates: string[] = [];
      for (const entry of await readdir(root, { withFileTypes: true })) {
        if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
        if (UUID_PATTERN.test(entry.name)) continue;
        if (!SKILL_NAME_PATTERN.test(entry.name)) continue;
        const srcAddressed = path.join(root, entry.name);
        const dirInfo = await lstatOrNull(srcAddressed);
        if (!dirInfo || dirInfo.isSymbolicLink() || !dirInfo.isDirectory()) continue;
        const manifestInfo = await lstatOrNull(path.join(srcAddressed, SKILL_FILE));
        if (!manifestInfo || manifestInfo.isSymbolicLink() || !manifestInfo.isFile()) continue;
        candidates.push(entry.name);
      }

      if (candidates.length === 0) return { migrated: [], skipped: [] };
      await mkdir(userDir, { recursive: true });

      const migrated: string[] = [];
      const skipped: string[] = [];
      for (const slug of candidates.sort()) {
        const src = guardAgainst(path.join(root, slug), root);
        if (src === root || !isPathInside(src, root) || path.basename(src) !== slug) {
          skipped.push(slug);
          continue;
        }
        const dest = await skillFolder(userDir, slug);
        if ((await lstatOrNull(dest)) !== null) {
          skipped.push(slug);
          continue;
        }
        await rename(src, dest);
        migrated.push(slug);
      }
      return { migrated, skipped };
    }),
  );
}
