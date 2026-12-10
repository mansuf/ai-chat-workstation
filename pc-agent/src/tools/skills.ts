/**
 * Local skill store behind the relay's skills.* RPC methods: one folder per skill, root in a
 * directory the workstation's scope already allows.
 *
 * Every path a caller can influence is resolved by the shared guard before node:fs sees it
 * (Invariant 3). The roots and everything below them go through resolveAllowedPath - the same
 * defences as resolveScopedPath, contained by allowedDirectories instead of activeFolder, because a
 * local skills root is a workstation setting and not a child of the active folder. On top of that,
 * the skill folder plus each child file are proven to stay inside the root the folder was found in:
 * containment in an allowed directory is not the question here, so a link that lands in a
 * *different* allowed directory would otherwise pass.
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
import path from "node:path";
import {
  MAX_SKILL_FILE_BYTES,
  MAX_SKILL_FILES,
  PathScopeError,
  SKILL_NAME_PATTERN,
  assertSkillFileBudget,
  assertSkillFileCount,
  isPathInside,
  isSkillManifestPath,
  parseSkillFrontmatter,
  resolveAllowedPath,
  validateSkillName,
  validateSkillRelativePath,
  type AgentConfig,
  type SkillDetail,
  type SkillFileMap,
  type SkillSummary,
  type SkillsAddParams,
  type SkillsListParams,
  type SkillsReadParams,
  type SkillsRemoveParams,
  type SkillsUpdateParams,
} from "@ai-chat-workstation/shared";
import type { Scope } from "./scope.ts";

const SKILL_FILE = "SKILL.md";
const SKILLS_DIR = ".skills";
/** Walk budget for a listing: well past the 50-file cap, small enough that a pathological tree
 *  (thousands of sibling dirs) cannot turn one list call into a stall. */
const MAX_LISTED_FILES = MAX_SKILL_FILES * 4;
/** Heavy dependency/VCS directories excluded when walking local skill folders (AUD-V20-L13). */
const IGNORED_SKILL_DIRS = new Set(["node_modules", ".git", ".venv", "__pycache__"]);

/** One skill folder, with its SKILL.md already proven inside it. */
interface SkillFolder {
  path: string;
  skillFile: string;
}

/**
 * params.config is deliberately ignored: the config argument is the single source of truth, so a
 * frame cannot be validated against one scope and then written against another. Only the array-ness
 * of the wire values is trusted; containment is proven later by the path guard.
 */
function scopeOf(config: AgentConfig): Scope {
  return {
    activeFolder: config.activeFolder,
    allowedDirectories: Array.isArray(config.allowedDirectories) ? config.allowedDirectories : [],
    directoryScopeEnabled: config.directoryScopeEnabled !== false,
    symlinkGuardEnabled: config.symlinkGuardEnabled !== false,
  };
}

/**
 * The list every local skills path is contained by. A local skills root is a workstation setting, so
 * allowedDirectories decides it and activeFolder does not get a say (Invariant 3's documented
 * exception) - resolveAllowedPath is still the guard, never a bare path.resolve.
 *
 * An empty allowedDirectories list falls back to the active folder, mirroring resolveScopedPath's own
 * fallback, so the guard can never be relaxed into "anything goes".
 */
function allowedRootsOf(scope: Scope): string[] {
  const configured = scope.allowedDirectories.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  if (configured.length > 0) return configured;
  return typeof scope.activeFolder === "string" && scope.activeFolder.trim() !== "" ? [scope.activeFolder] : [];
}

/**
 * Every root one call may look in (plan section 3, phase 2.3). An explicit directory is the only
 * root, and it goes through the guard, so a bad one fails loudly instead of falling back somewhere
 * else. Without it, localSkillsDirs is read in order and <activeFolder>/.skills comes last.
 *
 * An entry the guard refuses - revoked in the console, outside every allowed directory - is skipped:
 * revoking a directory must hide its skills, never fail the whole listing. A root that is in scope but
 * not on disk yet is kept: the read paths already treat an unreadable folder as empty, and refusing it
 * would report an error for a perfectly legal workstation that simply has no skills yet. Only a call
 * with no resolvable candidate at all fails, so a scope error is never swallowed into an empty list.
 *
 * "scan" keeps every root (list/read); "write" keeps the first resolvable one (add), even before it
 * exists, because add creates it.
 */
function resolveSkillRoots(scope: Scope, config: AgentConfig, mode: "scan" | "write", directory?: string): string[] {
  const allowed = allowedRootsOf(scope);
  const pathOpts = {
    directoryScopeEnabled: scope.directoryScopeEnabled,
    symlinkGuardEnabled: scope.symlinkGuardEnabled,
  };
  // An explicit directory stays fail-closed: the guard's PathScopeError propagates, never a fallback.
  if (directory !== undefined) return [resolveAllowedPath(directory, allowed, pathOpts)];

  const configured = Array.isArray(config.localSkillsDirs) ? config.localSkillsDirs : [];
  const candidates = configured.filter((dir) => typeof dir === "string" && dir.trim() !== "");
  if (typeof config.activeFolder === "string" && config.activeFolder.trim() !== "") {
    candidates.push(path.join(config.activeFolder, SKILLS_DIR));
  }

  const roots: string[] = [];
  for (const candidate of candidates) {
    let root: string;
    try {
      root = resolveAllowedPath(candidate, allowed, pathOpts);
    } catch {
      continue;
    }
    if (mode === "write") return [root];
    if (roots.includes(root)) continue;
    roots.push(root);
  }
  if (roots.length > 0) return roots;
  throw new Error(
    "no usable skills directory: localSkillsDirs and <activeFolder>/.skills are unset or outside allowedDirectories [" +
      (allowed.join(", ") || "none configured") +
      "]",
  );
}

/**
 * The one gate between a caller-supplied skill name and node:fs, used by every read, write and
 * recursive delete. resolveAllowedPath only answers "is this inside allowedDirectories", which is not
 * the question here, so three assertions run in this order:
 *
 *  1. the leaf may not be a link at all. A junction at <root>/evil pointing at <root> resolves to the
 *     root itself, and remove_skill would delete every skill in it;
 *  2. the leaf must still be the requested slug. A junction to a sibling (another skill, or a .git
 *     that the slug pattern keeps out of reach) resolves to a real directory inside the root and
 *     passes both other checks while pointing somewhere nobody asked for;
 *  3. the folder must be strictly inside the root: isPathInside(root, root) is true, and the root is
 *     never a skill.
 *
 * Only "is a directory" is required beyond that: a half-created skill (no SKILL.md) must stay
 * removable, or an operator is left with a folder the tool refuses to touch.
 */
function resolveSkillFolder(root: string, name: string, scope: Scope): SkillFolder {
  const leaf = path.join(root, name);
  let leafIsLink: boolean;
  try {
    leafIsLink = lstatSync(leaf).isSymbolicLink();
  } catch {
    leafIsLink = false; // a missing leaf is legal: add creates the folder just below
  }
  if (leafIsLink) throw new PathScopeError("symlink_escape", "skill folder must not be a link: " + name);

  const folder = resolveAllowedPath(leaf, allowedRootsOf(scope));
  if (path.basename(folder) !== name) {
    throw new PathScopeError("symlink_escape", "skill folder resolves to a different name: " + name);
  }
  if (folder === root || !isPathInside(folder, root)) {
    throw new PathScopeError("symlink_escape", "skill folder resolves outside its skills root: " + name);
  }
  return { path: folder, skillFile: resolveSkillFile(folder, SKILL_FILE, scope) };
}

function resolveSkillFile(folder: string, relPath: string, scope: Scope): string {
  const rel = validateSkillRelativePath(relPath);
  const file = resolveAllowedPath(path.join(folder, ...rel.split("/")), allowedRootsOf(scope));
  if (!isPathInside(file, folder)) {
    throw new PathScopeError("symlink_escape", "skill file resolves outside its skill folder: " + relPath);
  }
  return file;
}

/**
 * Refuses any pre-existing symlink along `rel` inside `folder` (both intermediate directories and
 * the leaf file itself). Without this, a planted supporting-file symlink (e.g. `ref.md -> SKILL.md`
 * or `dir -> .`) resolves inside `folder` and lets a supporting-file write or delete clobber
 * `SKILL.md` or another file (AUD-V15-L11).
 */
function assertNoSymlinkInSkillPath(folder: string, rel: string): void {
  const segments = rel.split("/");
  let current = folder;
  for (const segment of segments) {
    current = path.join(current, segment);
    let isLink: boolean;
    try {
      isLink = lstatSync(current).isSymbolicLink();
    } catch {
      // Missing segment: nothing at or below this path exists on disk yet.
      return;
    }
    if (isLink) {
      throw new PathScopeError("symlink_escape", "skill file path must not target or traverse a symlink: " + rel);
    }
  }
}

/**
 * Resolves a supporting file for mutation (write or delete): forbids symlinks along the path and
 * guarantees the canonical target cannot alias `SKILL.md` or escape `folder`.
 */
function resolveMutableSupportingFile(folder: string, relPath: string, scope: Scope): string {
  const rel = validateSkillRelativePath(relPath);
  assertNoSymlinkInSkillPath(folder, rel);
  const file = resolveSkillFile(folder, rel, scope);
  if (path.relative(folder, file).toLowerCase() === SKILL_FILE.toLowerCase()) {
    throw new PathScopeError("symlink_escape", "supporting file resolves to SKILL.md: " + relPath);
  }
  return file;
}

/**
 * The one root that really holds the slug, so update and remove see exactly what list and read see
 * instead of assuming the first "write" root. A folder that fails the delete gate - a link, another
 * slug, a containment escape - throws out of here and is never skipped: that is a finding, not a
 * reason to try the next root.
 *
 * Two matches are refused rather than guessed, or an update would silently rewrite one copy of a skill
 * that the operator can see twice.
 */
function locateSkillFolder(scope: Scope, config: AgentConfig, name: string, directory?: string): SkillFolder {
  const matches: SkillFolder[] = [];
  for (const root of resolveSkillRoots(scope, config, "scan", directory)) {
    const folder = resolveSkillFolder(root, name, scope);
    if (isDirectory(folder.path)) matches.push(folder);
  }
  if (matches.length === 1) return matches[0];
  if (matches.length === 0) throw new Error("skill not found: " + name);
  throw new Error(
    "skill " +
      name +
      " exists in more than one skills directory: " +
      matches.map((match) => match.path).join(", ") +
      "; pass an explicit directory",
  );
}

/** Sorted, '/'-separated regular files, SKILL.md first; symlinks and dependency/VCS dirs are skipped. */
function listSkillFiles(folder: string): string[] {
  const files: string[] = [];
  let visited = 0;
  const walk = (dir: string, prefix: string): void => {
    for (const entry of readEntries(dir)) {
      if (visited >= MAX_LISTED_FILES) return;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (IGNORED_SKILL_DIRS.has(entry.name.toLowerCase())) continue;
        visited += 1;
        const rel = prefix === "" ? entry.name : prefix + "/" + entry.name;
        // Only a real directory is descended: a link (a planted "loop -> ." as much as one pointing
        // outside) would either recurse until the stack blows or list files that are not in this skill.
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
    if (file.toLowerCase() === SKILL_FILE.toLowerCase()) {
      manifestEntry ??= file;
    } else {
      rest.push(file);
    }
  }
  rest.sort((a, b) => a.localeCompare(b));
  return manifestEntry !== null ? [manifestEntry, ...rest] : rest;
}

function toSummary(folder: SkillFolder, files: string[], config: AgentConfig): SkillSummary {
  const meta = skillMetadata(folder.skillFile);
  return {
    // The folder slug wins: read/update/remove join the requested name to the root, so a frontmatter
    // name would list a skill that none of those three calls could ever resolve again.
    name: path.basename(folder.path),
    scope: "local",
    description: meta.description ?? null,
    tags: meta.tags ?? [],
    version: meta.version ?? null,
    path: folder.path,
    files,
    workstationId: config.id,
    updatedAt: mtimeIso(folder.skillFile) ?? mtimeIso(folder.path),
  };
}

/**
 * Frontmatter only, through the shared parser: it owns the format and never throws, so a header
 * nobody understands keeps the skill readable. Verifies lstat isFile() before reading so a FIFO
 * cannot hang the event loop and an oversized SKILL.md cannot stall a listing (AUD-V20-L13).
 */
function skillMetadata(skillFile: string): ReturnType<typeof parseSkillFrontmatter> {
  try {
    const info = lstatOrNull(skillFile);
    if (!info || info.isSymbolicLink() || !info.isFile() || info.size > MAX_SKILL_FILE_BYTES) return { body: "" };
    return parseSkillFrontmatter(readFileSync(skillFile, "utf8"));
  } catch {
    return { body: "" };
  }
}

/**
 * files arrives off the wire: copy into a null-prototype map first so Object.prototype keys cannot
 * confuse lookups, and treat anything other than a plain object as "no files" (AUD-V20-L13).
 */
function skillFileEntries(files: SkillFileMap | undefined): Array<[string, string]> {
  if (!files || typeof files !== "object" || Array.isArray(files)) return [];
  const safeMap: Record<string, string> = Object.create(null);
  for (const [key, value] of Object.entries(files)) {
    safeMap[key] = value;
  }
  return Object.entries(safeMap);
}

/** All writes validated before anything is written: a rejected path must not leave half a skill behind. */
function plannedWrites(files: SkillFileMap | undefined): Array<[string, string]> {
  const writes: Array<[string, string]> = [];
  for (const [relPath, content] of skillFileEntries(files)) {
    const rel = validateSkillRelativePath(relPath);
    // The manifest is written from "content", so a caller-supplied SKILL.md in files would replace the
    // editor's own text behind its back - and on Windows "skill.md" is the very same file.
    if (isSkillManifestPath(rel)) throw new Error("SKILL.md cannot be supplied through files; use content");
    if (typeof content !== "string") throw new Error("skill file content must be a string: " + rel);
    assertSkillFileBudget(rel, content);
    writes.push([rel, content]);
  }
  // Reject file/directory prefix collisions (e.g. "a" and "a/b") before touching disk.
  const lowerPaths = writes.map(([rel]) => rel.toLowerCase());
  for (let i = 0; i < lowerPaths.length; i += 1) {
    for (let j = i + 1; j < lowerPaths.length; j += 1) {
      const a = lowerPaths[i];
      const b = lowerPaths[j];
      if (a === b || a.startsWith(b + "/") || b.startsWith(a + "/")) {
        throw new Error("conflicting skill file paths: " + writes[i][0] + " and " + writes[j][0]);
      }
    }
  }
  return writes;
}

/**
 * Checked case-insensitively: on Windows "skill.md" removes SKILL.md and would leave a skill folder
 * that can no longer be read.
 */
function plannedDeletions(deleteFiles: string[] | undefined): string[] {
  const paths = Array.isArray(deleteFiles) ? deleteFiles : [];
  return paths.map((relPath) => {
    const rel = validateSkillRelativePath(relPath);
    if (isSkillManifestPath(rel)) throw new Error("SKILL.md cannot be deleted");
    return rel;
  });
}

/** Rejects writes that collide with an existing entry of the opposite kind (file vs directory, AUD-V20-L13). */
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
        throw new PathScopeError("symlink_escape", "skill directory is a link: " + ancestorRel);
      }
      if (!info.isDirectory()) {
        throw new Error(`skill path collision: ${ancestorRel} already exists as a file`);
      }
    }
    const leafInfo = lstatOrNull(path.join(folder, ...parts));
    if (leafInfo !== null) {
      if (leafInfo.isSymbolicLink()) {
        throw new PathScopeError("symlink_escape", "skill file is a link: " + rel);
      }
      if (leafInfo.isDirectory()) {
        throw new Error(`skill path collision: ${rel} already exists as a directory`);
      }
    }
  }
}

/** Bun.write is async and this surface is sync, so writes go through node:fs like the other sync tools. */
function writeSkillFile(file: string, content: string): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content, "utf8");
}

function readEntries(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return []; // an unreadable folder lists as empty; it is not a reason to fail the whole call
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

/** lstat, not existsSync: a dangling link must count as "already exists", or add would write through it. */
function pathExists(target: string): boolean {
  try {
    lstatSync(target);
    return true;
  } catch {
    return false;
  }
}

function mtimeIso(target: string): string | null {
  try {
    return new Date(statSync(target).mtimeMs).toISOString();
  } catch {
    return null;
  }
}

export function listLocalSkills(config: AgentConfig, params: SkillsListParams): SkillSummary[] {
  const scope = scopeOf(config);
  const found = new Map<string, SkillSummary>();
  for (const root of resolveSkillRoots(scope, config, "scan", params.directory)) {
    for (const entry of readEntries(root)) {
      if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
      if (!SKILL_NAME_PATTERN.test(entry.name)) continue;
      let folder: SkillFolder;
      try {
        folder = resolveSkillFolder(root, entry.name, scope);
      } catch {
        continue; // a folder that escapes its root is not a skill of this root, and must not fail the list
      }
      if (!isDirectory(folder.path) || !isFile(folder.skillFile)) continue;
      const summary = toSummary(folder, listSkillFiles(folder.path), config);
      if (!found.has(summary.name)) found.set(summary.name, summary); // earlier localSkillsDirs entries win
    }
  }
  return [...found.values()].sort((a, b) => a.name.localeCompare(b.name));
}

export function readLocalSkill(config: AgentConfig, params: SkillsReadParams): SkillDetail {
  const scope = scopeOf(config);
  const name = validateSkillName(params.name);
  const requested =
    typeof params.filePath === "string" && params.filePath.trim() !== ""
      ? validateSkillRelativePath(params.filePath)
      : SKILL_FILE;
  if (requested.toLowerCase() !== SKILL_FILE.toLowerCase() && isSkillManifestPath(requested)) {
    throw new Error("invalid skill file path: " + requested);
  }

  for (const root of resolveSkillRoots(scope, config, "scan", params.directory)) {
    const folder = resolveSkillFolder(root, name, scope);
    if (!isDirectory(folder.path)) continue;
    assertNoSymlinkInSkillPath(folder.path, SKILL_FILE);
    const skillInfo = lstatOrNull(folder.skillFile);
    if (!skillInfo || skillInfo.isSymbolicLink() || !skillInfo.isFile()) continue;
    if (skillInfo.size > MAX_SKILL_FILE_BYTES) {
      throw new Error(SKILL_FILE + " is " + skillInfo.size + " bytes; the limit is " + MAX_SKILL_FILE_BYTES + " bytes");
    }
    const detail: SkillDetail = {
      ...toSummary(folder, listSkillFiles(folder.path), config),
      content: readFileSync(folder.skillFile, "utf8"),
    };
    if (requested.toLowerCase() !== SKILL_FILE.toLowerCase()) {
      assertNoSymlinkInSkillPath(folder.path, requested);
      const file = resolveSkillFile(folder.path, requested, scope);
      const fileInfo = lstatOrNull(file);
      if (!fileInfo || fileInfo.isSymbolicLink() || !fileInfo.isFile()) {
        throw new Error("skill file not found: " + requested);
      }
      // Bounded like SKILL.md above: a 200 MiB supporting file would OOM the agent on the read or blow
      // the relay's 16 MiB frame limit on the way back, long before a caller could do anything with it.
      if (fileInfo.size > MAX_SKILL_FILE_BYTES) {
        throw new Error(requested + " is " + fileInfo.size + " bytes; the limit is " + MAX_SKILL_FILE_BYTES + " bytes");
      }
      // Both fields travel together: the relay shows the SKILL.md body and quotes the asked-for file.
      detail.filePath = requested;
      detail.fileContent = readFileSync(file, "utf8");
    }
    return detail;
  }
  throw new Error("skill not found: " + name);
}

export function addLocalSkill(config: AgentConfig, params: SkillsAddParams): { created: true; skill: SkillSummary } {
  const scope = scopeOf(config);
  const name = validateSkillName(params.name);
  const content = typeof params.content === "string" ? params.content : "";
  if (content.trim() === "") throw new Error("skill content must not be empty");
  assertSkillFileBudget(SKILL_FILE, content);
  const writes = plannedWrites(params.files);
  assertSkillFileCount(1 + writes.length);

  const root = resolveSkillRoots(scope, config, "write", params.directory)[0];
  const folder = resolveSkillFolder(root, name, scope);
  if (pathExists(folder.path)) throw new Error("skill already exists: " + name);

  // Create the parent root first, then create the leaf slug folder WITHOUT recursive: true so
  // concurrent creates fail atomically with EEXIST instead of merging (AUD-V15-L11).
  mkdirSync(root, { recursive: true });
  try {
    mkdirSync(folder.path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      throw new Error("skill already exists: " + name);
    }
    throw err;
  }

  try {
    assertNoSymlinkInSkillPath(folder.path, SKILL_FILE);
    writeSkillFile(folder.skillFile, content);
    for (const [rel, text] of writes) {
      const target = resolveMutableSupportingFile(folder.path, rel, scope);
      writeSkillFile(target, text);
    }
  } catch (err) {
    try {
      rmSync(folder.path, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup of the newly created partial folder; preserve the original error.
    }
    throw err;
  }
  return { created: true, skill: toSummary(folder, listSkillFiles(folder.path), config) };
}

export function updateLocalSkill(
  config: AgentConfig,
  params: SkillsUpdateParams,
): { updated: true; skill: SkillSummary; writtenFiles: string[]; deletedFiles: string[] } {
  const scope = scopeOf(config);
  const name = validateSkillName(params.name);
  const writes = plannedWrites(params.files);
  const deletions = plannedDeletions(params.deleteFiles);
  if (params.content === undefined && writes.length === 0 && deletions.length === 0) {
    throw new Error("nothing to update: provide content, files or deleteFiles");
  }
  if (typeof params.content === "string" && params.content.trim() === "") {
    throw new Error("skill content must not be empty");
  }
  if (typeof params.content === "string") assertSkillFileBudget(SKILL_FILE, params.content);

  const folder = locateSkillFolder(scope, config, name, params.directory);

  // Exclude any path also written in this update from deletions (case-insensitive for Windows parity, AUD-V20-L13).
  const writtenLower = new Set(writes.map(([rel]) => rel.toLowerCase()));
  const effectiveDeletions = deletions.filter((rel) => !writtenLower.has(rel.toLowerCase()));

  // Counted on the result, not the submission: a skill already at the cap could otherwise be pushed
  // past it one update at a time. Deletions are applied last, so a file removed in this same call
  // frees its slot again instead of making a legal replace-at-the-cap fail.
  const after = new Set(listSkillFiles(folder.path).map((file) => file.toLowerCase()));
  if (typeof params.content === "string") after.add(SKILL_FILE.toLowerCase());
  for (const [rel] of writes) after.add(rel.toLowerCase());
  for (const rel of effectiveDeletions) after.delete(rel.toLowerCase());
  assertSkillFileCount(after.size);

  // Pre-validate every target path against symlinks, containment, and disk collisions before mutating
  // any file on disk so a rejected supporting file never leaves a partial update behind (AUD-V15-L11, AUD-V20-L13).
  if (typeof params.content === "string") {
    assertNoSymlinkInSkillPath(folder.path, SKILL_FILE);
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

  const writtenFiles: string[] = [];
  if (typeof params.content === "string") {
    writeSkillFile(folder.skillFile, params.content);
    writtenFiles.push(SKILL_FILE);
  }
  for (const [rel, file, text] of resolvedWrites) {
    writeSkillFile(file, text);
    writtenFiles.push(rel);
  }
  const deletedFiles: string[] = [];
  for (const [rel, file] of resolvedDeletions) {
    if (!isFile(file)) continue; // a missing file is an ignored no-op, not an error
    rmSync(file, { force: false });
    deletedFiles.push(rel);
  }
  return {
    updated: true,
    skill: toSummary(folder, listSkillFiles(folder.path), config),
    writtenFiles,
    deletedFiles,
  };
}

export function removeLocalSkill(config: AgentConfig, params: SkillsRemoveParams): {
  removed: true;
  scope: "local";
  name: string;
  workstationId: string;
  path: string;
} {
  const scope = scopeOf(config);
  const name = validateSkillName(params.name);
  // The recursive delete below is handed only what resolveSkillFolder proved: a real, non-link folder
  // whose name is the requested slug and which sits strictly inside the root that listed it.
  const folder = locateSkillFolder(scope, config, name, params.directory);
  const info = lstatOrNull(folder.path);
  if (!info || info.isSymbolicLink() || !info.isDirectory()) {
    throw new PathScopeError("symlink_escape", "skill folder cannot be removed safely: " + name);
  }
  rmSync(folder.path, { recursive: true, force: false });
  return { removed: true, scope: "local", name, workstationId: config.id, path: folder.path };
}
