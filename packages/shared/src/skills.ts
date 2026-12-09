/**
 * Skill slug, relative-path, frontmatter and size-cap rules shared by the relay's global skill store
 * and the agent's local skill store. Pure string work only: each caller owns its own filesystem, scope
 * guard and error mapping, so both sides enforce identical limits without importing either one's deps.
 */

/** A skill is a folder, so the slug is also a path segment: no dots, no separators, nothing to escape with. */
export const SKILL_NAME_PATTERN = /^[a-z0-9][a-z0-9-_]{0,63}$/;
/** 256 KiB per file: room for real references, small enough that a skill cannot become a payload drop. */
export const MAX_SKILL_FILE_BYTES = 262144;
export const MAX_SKILL_FILES = 50;
/** 200 skill folders on the relay host: a curated shared library, not an unbounded upload target. */
export const MAX_GLOBAL_SKILLS = 200;
/** 64 MiB of summed content: a full library still fits one ordinary backup and one disk budget. */
export const MAX_GLOBAL_SKILLS_TOTAL_BYTES = 64 * 1024 * 1024;
/** Upper bounds for frontmatter tags parsed from SKILL.md (AUD-V20-L16). */
export const MAX_SKILL_TAGS = 32;
export const MAX_SKILL_TAG_CHARS = 64;

const WIN32_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const WIN32_NAMESPACE_SLASHED_RE = /^(?:\/\/[?.](?:\/|$)|\/\?\?(?:\/|$))/;

export function validateSkillName(name: string): string {
  const slug = typeof name === "string" ? name.trim() : "";
  if (!SKILL_NAME_PATTERN.test(slug)) {
    throw new Error(
      `invalid skill name: expected 1-64 chars of a-z, 0-9, "-" or "_" starting with a letter or digit, got ${JSON.stringify(name)}`,
    );
  }
  return slug;
}

export function validateSkillRelativePath(relPath: string): string {
  if (typeof relPath !== "string" || relPath.trim() === "") throw new Error("skill file path is empty");
  // C0 controls plus DEL: a NUL truncates the path at the syscall boundary, the rest never belong in a name.
  if (/[\u0000-\u001f\u007f]/.test(relPath)) throw new Error("skill file path contains a control character");
  // Both separators reach this function (Windows agent, Linux relay), so normalize before the traversal
  // check: "..\\..\\etc" and "a//../b" have to hit the same guard as "../../etc" and "a/../b".
  const normalized = relPath.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized)) {
    throw new Error(`skill file path must be relative: ${relPath}`);
  }
  // A colon opens an NTFS alternate data stream: "SKILL.md:hidden" writes bytes no folder listing and no
  // size check will show, so a reviewer sees a clean skill while the payload rides along. Nothing we
  // accept names a stream, so the rule is the character, not the shape.
  if (normalized.includes(":")) {
    throw new Error(`skill file path must not contain ":": ${relPath}`);
  }
  const segments = normalized.split("/");
  if (segments.includes("..")) {
    throw new Error(`skill file path must not traverse upward: ${relPath}`);
  }
  // ".", "a/./b" and trailing-separator paths ("notes/", "notes\\") name a directory, which callers
  // only discover as a raw EISDIR after creating the skill folder; reject them here so the agent and
  // the relay agree on one rule (AUD-V15-L11).
  if (normalized === "" || normalized === "." || normalized.endsWith("/") || segments.includes(".")) {
    throw new Error(`skill file path must name a file: ${relPath}`);
  }
  if (segments.includes("__proto__")) {
    throw new Error(`skill file path must not contain "__proto__": ${relPath}`);
  }
  for (const segment of segments) {
    if (segment.endsWith(".") || segment.endsWith(" ")) {
      throw new Error(`skill file path segment must not end with a dot or space: ${relPath}`);
    }
    if (WIN32_RESERVED_DEVICE_RE.test(segment)) {
      throw new Error(`skill file path must not use a reserved Windows device name: ${relPath}`);
    }
  }
  return normalized;
}

/**
 * True when a caller-supplied `files` key would shadow the manifest: `SKILL.md` at the skill root, in
 * whatever spelling (case, separator style) reaches the store. A predicate, not a validator - the store
 * that refuses the key owns the error message, this only answers the question.
 */
export function isSkillManifestPath(relPath: string): boolean {
  if (typeof relPath !== "string") return false;
  // The characters validateSkillRelativePath refuses. A NUL in particular would read as SKILL.md to the
  // syscall layer while comparing unequal here, which is exactly the shadowing this predicate prevents.
  if (/[\u0000-\u001f\u007f]/.test(relPath)) return false;
  const normalized = relPath.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  return normalized.split("/")[0].toLowerCase() === "skill.md";
}

/** A leading `---` block only: a stray `---` further down is body text, not a delimiter. */
const FRONTMATTER_BLOCK = /^---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/;

/**
 * Reads the optional frontmatter a SKILL.md may carry. Deliberately not a YAML parser: flat `key: value`
 * lines plus `tags` as an inline list or a `- item` block, nothing else. It never throws - a header we do
 * not understand must not make a skill unreadable - and the returned body never contains the block.
 */
export function parseSkillFrontmatter(markdown: string): {
  name?: string;
  description?: string;
  tags?: string[];
  version?: string;
  body: string;
} {
  const text = typeof markdown === "string" ? markdown : "";
  const block = FRONTMATTER_BLOCK.exec(text);
  if (!block) return { body: text };
  const body = text.slice(block[0].length);
  const fields: { name?: string; description?: string; tags?: string[]; version?: string } = {};
  const tags: string[] = [];
  let inTagList = false;
  const pushTag = (raw: string): void => {
    if (tags.length >= MAX_SKILL_TAGS) return;
    const clean = unquote(raw).slice(0, MAX_SKILL_TAG_CHARS).trim();
    if (clean !== "") tags.push(clean);
  };
  for (const line of block[1].split(/\r?\n/)) {
    const item = /^\s*-\s+(.+?)\s*$/.exec(line);
    if (item && inTagList) {
      pushTag(item[1]);
      continue;
    }
    const pair = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(line);
    if (!pair) continue;
    inTagList = false;
    const key = pair[1].toLowerCase();
    const value = pair[2].trim();
    if (key === "tags") {
      if (value === "") {
        inTagList = true;
        continue;
      }
      for (const tag of value.replace(/^\[/, "").replace(/\]$/, "").split(",")) {
        pushTag(tag);
      }
      continue;
    }
    if (value === "") continue;
    if (key === "name") fields.name = unquote(value);
    else if (key === "description") fields.description = unquote(value);
    else if (key === "version") fields.version = unquote(value);
  }
  if (tags.length > 0) fields.tags = tags;
  return { ...fields, body };
}

/** Byte length, not string length: one Cyrillic or emoji reference is up to four bytes per character. */
export function assertSkillFileBudget(filePath: string, content: string): void {
  const bytes = new TextEncoder().encode(content).byteLength;
  if (bytes > MAX_SKILL_FILE_BYTES) {
    throw new Error(
      `skill file ${JSON.stringify(filePath)} is ${bytes} bytes; the limit is ${MAX_SKILL_FILE_BYTES} bytes per file`,
    );
  }
}

export function assertSkillFileCount(count: number): void {
  if (!Number.isInteger(count) || count < 0 || count > MAX_SKILL_FILES) {
    throw new Error(`a skill may hold at most ${MAX_SKILL_FILES} files, got ${count}`);
  }
}

/** Local skills roots are a workstation setting, capped like the file list so one row cannot bloat a config push. */
export const MAX_SKILL_DIRECTORIES = 50;
export const MAX_SKILL_DIRECTORY_CHARS = 1024;

/**
 * The one rule both writers of `localSkillsDirs` must apply: the relay MCP path and the admin console.
 * Two validators drifted apart once already - a relative value saved through MCP made every later console
 * save fail 422 - so this checks shape and nothing else. No fs access, no existence check, no containment
 * decision: the agent still resolves every entry through resolveScopedPath (invariant 3).
 */
export function validateSkillsDirectory(directory: string): string {
  const trimmed = typeof directory === "string" ? directory.trim() : "";
  if (trimmed === "") {
    throw new Error(`invalid skills directory: expected an absolute path, got ${JSON.stringify(directory)}`);
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error("invalid skills directory: it contains a control character");
  }
  if (trimmed.length > MAX_SKILL_DIRECTORY_CHARS) {
    throw new Error(
      `invalid skills directory: it is ${trimmed.length} characters, the limit is ${MAX_SKILL_DIRECTORY_CHARS}`,
    );
  }
  // Reject Win32 device and NT namespace prefixes (\\?\, \??\, \\.\ and any mixed/forward-slash forms)
  // before the absolute-path check: they bypass ordinary scoping and never name a skills directory.
  const slashed = trimmed.replace(/\\/g, "/");
  if (WIN32_NAMESPACE_SLASHED_RE.test(slashed)) {
    throw new Error(
      `invalid skills directory: Win32 device or namespace paths are not allowed, got ${JSON.stringify(trimmed)}`,
    );
  }
  // POSIX root, drive path or UNC share. "C:" alone is drive-relative, not absolute, so it fails here.
  if (!/^(\/|[a-zA-Z]:[\\/]|\\\\[^\\/])/.test(trimmed)) {
    throw new Error(
      `invalid skills directory: expected an absolute path such as /data/skills, C:\\skills or \\\\srv\\share, got ${JSON.stringify(trimmed)}`,
    );
  }
  // A colon outside a Windows drive anchor (`C:\...`) opens an NTFS alternate data stream, and the
  // Linux relay validates Windows workstation paths too; reject any other colon upfront (AUD-V15-L11).
  const afterDrive = /^[a-zA-Z]:[\\/]/.test(trimmed) ? trimmed.slice(2) : trimmed;
  if (afterDrive.includes(":")) {
    throw new Error(
      `invalid skills directory: it must not contain ":" outside a Windows drive prefix, got ${JSON.stringify(trimmed)}`,
    );
  }
  // A bare root would turn every skill on the host into a local skill, and "." segments (Win32 device
  // paths such as \\.\\C:) do not name a directory we can scope-check.
  if (/^(\/+|[a-zA-Z]:\/+)$/.test(slashed)) {
    throw new Error(`invalid skills directory: a filesystem root is not a skills directory, got ${JSON.stringify(trimmed)}`);
  }
  if (slashed.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new Error(`invalid skills directory: it contains "." or ".." segments, got ${JSON.stringify(trimmed)}`);
  }
  return trimmed;
}

export function assertSkillsDirectoryCount(count: number): void {
  if (!Number.isInteger(count) || count < 0 || count > MAX_SKILL_DIRECTORIES) {
    throw new Error(`a workstation may configure at most ${MAX_SKILL_DIRECTORIES} skills directories, got ${count}`);
  }
}

function unquote(value: string): string {
  const trimmed = value.trim();
  const quote = trimmed[0];
  if ((quote === '"' || quote === "'") && trimmed.length >= 2 && trimmed.endsWith(quote)) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}
