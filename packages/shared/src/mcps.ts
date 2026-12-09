/**
 * MCP slug, relative-path, manifest, directory and size-cap rules shared by the relay's global MCP
 * store and the agent's local MCP store/runtime. Pure string/JSON validation only: each caller owns
 * its own filesystem, scope guard and error mapping, so both sides enforce identical limits without
 * importing either one's dependencies.
 */
import { createHash } from "node:crypto";
import type { McpFileMap, McpManifest, McpTransport } from "./types.ts";

/** Sentinel placed into every `env` and `headers` value by `redactMcpManifest` (AUD-V20-H01). */
export const REDACTED_MCP_SECRET = "[REDACTED]";

/** An MCP entry is a folder, so the slug is also a path segment: no dots, no separators, nothing to escape with. */
export const MCP_NAME_PATTERN = /^[a-z0-9][a-z0-9-_]{0,63}$/;
export const MCP_MANIFEST_FILE = "mcp.json";
export const DEFAULT_LOCAL_MCPS_DIR_NAME = ".mcps";

/** 256 KiB per file: room for local server scripts/configs, small enough to bound storage and WSS bundles. */
export const MAX_MCP_FILE_BYTES = 262_144;
export const MAX_MCP_FILES = 50;
/** 100 global MCP folders per user on the relay host. */
export const MAX_GLOBAL_MCPS = 100;
/** 64 MiB of summed global MCP content per user. */
export const MAX_GLOBAL_MCPS_TOTAL_BYTES = 64 * 1024 * 1024;

/** Local MCP roots are a workstation setting, capped like localSkillsDirs so one row cannot bloat config pushes. */
export const MAX_MCP_DIRECTORIES = 50;
export const MAX_MCP_DIRECTORY_CHARS = 1024;

export const MAX_MCP_ARGS = 64;
export const MAX_MCP_ARG_CHARS = 1024;
export const MAX_MCP_HEADERS = 32;
export const MAX_MCP_HEADER_VALUE_CHARS = 4096;
export const MAX_MCP_ENV_VARS = 64;
export const MAX_MCP_ENV_VALUE_CHARS = 4096;
export const MAX_MCP_TAGS = 20;
export const MAX_MCP_TAG_CHARS = 64;

export const MCP_TIMEOUT_LIMITS = {
  min: 1_000,
  max: 120_000,
  default: 30_000,
} as const;

/** Maximum byte size for one MCP JSON-RPC response payload read by PC-Agent (1 MiB). */
export const MAX_MCP_RESPONSE_BYTES = 1_048_576;

const MAX_MCP_NAME_FIELD_CHARS = 128;
const MAX_MCP_DESCRIPTION_CHARS = 1000;
const MAX_MCP_VERSION_CHARS = 64;
const MAX_MCP_COMMAND_CHARS = 512;
const MAX_MCP_CWD_CHARS = 1024;
const MAX_MCP_URL_CHARS = 2048;
const MAX_MCP_KEY_CHARS = 256;

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const DESCRIPTION_CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const FORBIDDEN_MAP_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const WIN32_RESERVED_DEVICE_RE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
const WIN32_NAMESPACE_SLASHED_RE = /^(?:\/\/[?.](?:\/|$)|\/\?\?(?:\/|$))/;

/**
 * Framing, hop-by-hop, and MCP Streamable HTTP protocol headers that an untrusted `mcp.json`
 * manifest must never control (AUD-V20-L11). Case-insensitive; `proxy-*` is also refused.
 */
const FORBIDDEN_MCP_HTTP_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "content-type",
  "accept",
  "mcp-session-id",
]);

const BLOCKED_METADATA_HOSTNAMES = new Set([
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);

export type McpValidationErrorCode =
  | "invalid_name"
  | "invalid_path"
  | "invalid_directory"
  | "invalid_manifest"
  | "file_too_large"
  | "too_many_files"
  | "too_many_directories";

export class McpValidationError extends Error {
  readonly code: McpValidationErrorCode;
  constructor(code: McpValidationErrorCode, message: string) {
    super(message);
    this.name = "McpValidationError";
    this.code = code;
  }
}

export function validateMcpName(name: string): string {
  const slug = typeof name === "string" ? name.trim() : "";
  if (!MCP_NAME_PATTERN.test(slug)) {
    throw new McpValidationError(
      "invalid_name",
      `invalid MCP name: expected 1-64 chars of a-z, 0-9, "-" or "_" starting with a letter or digit, got ${JSON.stringify(name)}`,
    );
  }
  return slug;
}

export function validateMcpRelativePath(relPath: string): string {
  if (typeof relPath !== "string" || relPath.trim() === "") {
    throw new McpValidationError("invalid_path", "MCP file path is empty");
  }
  // C0 controls plus DEL: a NUL truncates the path at the syscall boundary, the rest never belong in a name.
  if (CONTROL_CHARS_RE.test(relPath)) {
    throw new McpValidationError("invalid_path", "MCP file path contains a control character");
  }
  // Both separators reach this function (Windows agent, Linux relay), so normalize before traversal checks.
  const normalized = relPath.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized)) {
    throw new McpValidationError("invalid_path", `MCP file path must be relative: ${relPath}`);
  }
  // A colon opens an NTFS alternate data stream; reject unconditionally so Linux relay and Windows agent agree.
  if (normalized.includes(":")) {
    throw new McpValidationError("invalid_path", `MCP file path must not contain ":": ${relPath}`);
  }
  const segments = normalized.split("/");
  if (segments.includes("..")) {
    throw new McpValidationError("invalid_path", `MCP file path must not traverse upward: ${relPath}`);
  }
  if (normalized === "" || normalized === "." || normalized.endsWith("/") || segments.includes(".")) {
    throw new McpValidationError("invalid_path", `MCP file path must name a file: ${relPath}`);
  }
  if (segments.includes("__proto__")) {
    throw new McpValidationError("invalid_path", `MCP file path must not contain "__proto__": ${relPath}`);
  }
  for (const segment of segments) {
    if (segment.endsWith(".") || segment.endsWith(" ")) {
      throw new McpValidationError(
        "invalid_path",
        `MCP file path segment must not end with a dot or space: ${relPath}`,
      );
    }
    if (WIN32_RESERVED_DEVICE_RE.test(segment)) {
      throw new McpValidationError(
        "invalid_path",
        `MCP file path must not use a reserved Windows device name: ${relPath}`,
      );
    }
  }
  return normalized;
}

/**
 * True when a caller-supplied `files` or `deleteFiles` key would shadow the manifest: `mcp.json` at
 * the MCP root, in any casing or separator style (including nested `mcp.json/x`).
 */
export function isMcpManifestPath(relPath: string): boolean {
  if (typeof relPath !== "string") return false;
  if (CONTROL_CHARS_RE.test(relPath)) return false;
  const normalized = relPath.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  return normalized.split("/")[0].toLowerCase() === MCP_MANIFEST_FILE;
}

/**
 * Shape-only validator shared by the relay MCP path, admin server and PC agent for `localMcpsDirs`.
 * Containment against `allowedDirectories` is still enforced by the admin API and PC agent's
 * `resolveAllowedPath` (invariant 3).
 */
export function validateMcpDirectory(dir: string): string {
  const trimmed = typeof dir === "string" ? dir.trim() : "";
  if (trimmed === "") {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: expected an absolute path, got ${JSON.stringify(dir)}`,
    );
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    throw new McpValidationError("invalid_directory", "invalid MCP directory: it contains a control character");
  }
  if (trimmed.length > MAX_MCP_DIRECTORY_CHARS) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: it is ${trimmed.length} characters, the limit is ${MAX_MCP_DIRECTORY_CHARS}`,
    );
  }
  // Reject Win32 device and NT namespace prefixes (\\?\, \??\, \\.\ and any mixed/forward-slash forms).
  const slashed = trimmed.replace(/\\/g, "/");
  if (WIN32_NAMESPACE_SLASHED_RE.test(slashed)) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: Win32 device or namespace paths are not allowed, got ${JSON.stringify(trimmed)}`,
    );
  }
  // POSIX root, drive path or UNC share. "C:" alone is drive-relative, not absolute.
  if (!/^(\/|[a-zA-Z]:[\\/]|\\\\[^\\/])/.test(trimmed)) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: expected an absolute path such as /data/mcps, C:\\mcps or \\\\srv\\share, got ${JSON.stringify(trimmed)}`,
    );
  }
  // Reject colons outside a Windows drive prefix to block NTFS alternate data streams.
  const afterDrive = /^[a-zA-Z]:[\\/]/.test(trimmed) ? trimmed.slice(2) : trimmed;
  if (afterDrive.includes(":")) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: it must not contain ":" outside a Windows drive prefix, got ${JSON.stringify(trimmed)}`,
    );
  }
  if (/^(\/+|[a-zA-Z]:\/+)$/.test(slashed)) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: a filesystem root is not an MCP directory, got ${JSON.stringify(trimmed)}`,
    );
  }
  if (slashed.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new McpValidationError(
      "invalid_directory",
      `invalid MCP directory: it contains "." or ".." segments, got ${JSON.stringify(trimmed)}`,
    );
  }
  return trimmed;
}

export function assertMcpDirectoryCount(count: number): void {
  if (!Number.isInteger(count) || count < 0 || count > MAX_MCP_DIRECTORIES) {
    throw new McpValidationError(
      "too_many_directories",
      `a workstation may configure at most ${MAX_MCP_DIRECTORIES} MCP directories, got ${count}`,
    );
  }
}

export function validateMcpDirectories(dirs: readonly string[]): string[] {
  if (!Array.isArray(dirs)) {
    throw new McpValidationError("invalid_directory", "localMcpsDirs must be an array of absolute paths");
  }
  assertMcpDirectoryCount(dirs.length);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const dir of dirs) {
    const validated = validateMcpDirectory(dir);
    if (!seen.has(validated)) {
      seen.add(validated);
      out.push(validated);
    }
  }
  return out;
}

/** Byte length, not string length: enforces the 256 KiB cap and returns the exact UTF-8 byte count. */
export function assertMcpFileBudget(content: string | Uint8Array, label: string = MCP_MANIFEST_FILE): number {
  const bytes = typeof content === "string" ? new TextEncoder().encode(content).byteLength : content.byteLength;
  if (bytes > MAX_MCP_FILE_BYTES) {
    throw new McpValidationError(
      "file_too_large",
      `MCP file ${JSON.stringify(label)} is ${bytes} bytes; the limit is ${MAX_MCP_FILE_BYTES} bytes per file`,
    );
  }
  return bytes;
}

export function assertMcpFileCount(count: number): void {
  if (!Number.isInteger(count) || count < 0 || count > MAX_MCP_FILES) {
    throw new McpValidationError("too_many_files", `an MCP folder may hold at most ${MAX_MCP_FILES} files, got ${count}`);
  }
}

function asPlainObject(raw: unknown, label: string): Record<string, unknown> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new McpValidationError("invalid_manifest", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

function validateOptionalText(
  value: unknown,
  field: string,
  maxChars: number,
  allowNewlines = false,
): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new McpValidationError("invalid_manifest", `mcp.json "${field}" must be a string`);
  }
  const controlRe = allowNewlines ? DESCRIPTION_CONTROL_CHARS_RE : CONTROL_CHARS_RE;
  if (controlRe.test(value)) {
    throw new McpValidationError("invalid_manifest", `mcp.json "${field}" contains disallowed control characters`);
  }
  const trimmed = value.trim();
  if (trimmed.length > maxChars) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "${field}" is ${trimmed.length} characters; the limit is ${maxChars}`,
    );
  }
  return trimmed === "" ? undefined : trimmed;
}

function validateTags(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new McpValidationError("invalid_manifest", 'mcp.json "tags" must be an array of strings');
  }
  if (raw.length > MAX_MCP_TAGS) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "tags" may contain at most ${MAX_MCP_TAGS} entries, got ${raw.length}`,
    );
  }
  const tags: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    if (typeof entry !== "string") {
      throw new McpValidationError("invalid_manifest", `mcp.json "tags[${i}]" must be a string`);
    }
    if (CONTROL_CHARS_RE.test(entry)) {
      throw new McpValidationError("invalid_manifest", `mcp.json "tags[${i}]" contains a control character`);
    }
    const trimmed = entry.trim();
    if (trimmed === "") {
      throw new McpValidationError("invalid_manifest", `mcp.json "tags[${i}]" must not be empty`);
    }
    if (trimmed.length > MAX_MCP_TAG_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "tags[${i}]" exceeds ${MAX_MCP_TAG_CHARS} characters`,
      );
    }
    tags.push(trimmed);
  }
  return tags;
}

function validateTimeoutMs(raw: unknown): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "number" || !Number.isFinite(raw) || !Number.isInteger(raw)) {
    throw new McpValidationError("invalid_manifest", 'mcp.json "timeoutMs" must be a finite integer');
  }
  if (raw < MCP_TIMEOUT_LIMITS.min || raw > MCP_TIMEOUT_LIMITS.max) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "timeoutMs" must be between ${MCP_TIMEOUT_LIMITS.min} and ${MCP_TIMEOUT_LIMITS.max}, got ${raw}`,
    );
  }
  return raw;
}

function validateArgs(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new McpValidationError("invalid_manifest", 'mcp.json "args" must be an array of strings');
  }
  if (raw.length > MAX_MCP_ARGS) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "args" may contain at most ${MAX_MCP_ARGS} entries, got ${raw.length}`,
    );
  }
  const out: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const arg = raw[i];
    if (typeof arg !== "string") {
      throw new McpValidationError("invalid_manifest", `mcp.json "args[${i}]" must be a string`);
    }
    if (CONTROL_CHARS_RE.test(arg)) {
      throw new McpValidationError("invalid_manifest", `mcp.json "args[${i}]" must not contain control characters`);
    }
    if (arg.length > MAX_MCP_ARG_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "args[${i}]" exceeds ${MAX_MCP_ARG_CHARS} characters`,
      );
    }
    out.push(arg);
  }
  return out;
}

function validateEnv(raw: unknown): Record<string, string> | undefined {
  if (raw === undefined) return undefined;
  const obj = asPlainObject(raw, 'mcp.json "env"');
  const entries = Object.entries(obj);
  if (entries.length > MAX_MCP_ENV_VARS) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "env" may contain at most ${MAX_MCP_ENV_VARS} entries, got ${entries.length}`,
    );
  }
  const out: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (key.length === 0 || key.length > MAX_MCP_KEY_CHARS) {
      throw new McpValidationError("invalid_manifest", `mcp.json "env" key must be 1-${MAX_MCP_KEY_CHARS} characters`);
    }
    if (FORBIDDEN_MAP_KEYS.has(key) || key.includes("=") || CONTROL_CHARS_RE.test(key)) {
      throw new McpValidationError("invalid_manifest", `mcp.json "env" contains an invalid variable name: ${JSON.stringify(key)}`);
    }
    if (typeof value !== "string") {
      throw new McpValidationError("invalid_manifest", `mcp.json "env[${JSON.stringify(key)}]" must be a string`);
    }
    if (CONTROL_CHARS_RE.test(value)) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "env[${JSON.stringify(key)}]" must not contain control characters`,
      );
    }
    if (value.length > MAX_MCP_ENV_VALUE_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "env[${JSON.stringify(key)}]" exceeds ${MAX_MCP_ENV_VALUE_CHARS} characters`,
      );
    }
    out[key] = value;
  }
  return out;
}

function validateHeaders(raw: unknown): Record<string, string> | undefined {
  if (raw === undefined) return undefined;
  const obj = asPlainObject(raw, 'mcp.json "headers"');
  const entries = Object.entries(obj);
  if (entries.length > MAX_MCP_HEADERS) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json "headers" may contain at most ${MAX_MCP_HEADERS} entries, got ${entries.length}`,
    );
  }
  const out: Record<string, string> = {};
  const seenLower = new Set<string>();
  for (const [key, value] of entries) {
    if (key.length === 0 || key.length > MAX_MCP_KEY_CHARS || FORBIDDEN_MAP_KEYS.has(key) || !HTTP_HEADER_NAME_RE.test(key)) {
      throw new McpValidationError("invalid_manifest", `mcp.json "headers" contains an invalid header name: ${JSON.stringify(key)}`);
    }
    const lowerKey = key.toLowerCase();
    if (FORBIDDEN_MCP_HTTP_HEADERS.has(lowerKey) || lowerKey.startsWith("proxy-")) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "headers" contains a forbidden protocol or framing header: ${JSON.stringify(key)}`,
      );
    }
    if (seenLower.has(lowerKey)) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "headers" contains case-insensitive duplicate header: ${JSON.stringify(key)}`,
      );
    }
    seenLower.add(lowerKey);
    if (typeof value !== "string") {
      throw new McpValidationError("invalid_manifest", `mcp.json "headers[${JSON.stringify(key)}]" must be a string`);
    }
    if (CONTROL_CHARS_RE.test(value)) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "headers[${JSON.stringify(key)}]" must not contain control characters`,
      );
    }
    if (value.length > MAX_MCP_HEADER_VALUE_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "headers[${JSON.stringify(key)}]" exceeds ${MAX_MCP_HEADER_VALUE_CHARS} characters`,
      );
    }
    out[key] = value;
  }
  return out;
}

function parseDottedIpv4(raw: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(raw);
  if (!match) return null;
  const parts = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  for (let i = 0; i < 4; i += 1) {
    if (!Number.isInteger(parts[i]) || parts[i] < 0 || parts[i] > 255) return null;
    if (String(parts[i]) !== match[i + 1]) return null;
  }
  return [parts[0], parts[1], parts[2], parts[3]];
}

function parseIpv6Groups(raw: string): number[] | null {
  let addr = raw.toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) addr = addr.slice(1, -1);
  if (addr === "" || addr.includes("%")) return null;
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4 = parseDottedIpv4(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parseGroup = (part: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/i.test(part)) return null;
    return Number.parseInt(part, 16);
  };
  if (halves.length === 2) {
    const leftRaw = halves[0] === "" ? [] : halves[0].split(":");
    const rightRaw = halves[1] === "" ? [] : halves[1].split(":");
    const missing = 8 - (leftRaw.length + rightRaw.length);
    if (missing < 1) return null;
    const groups: number[] = [];
    for (const part of leftRaw) {
      const val = parseGroup(part);
      if (val === null) return null;
      groups.push(val);
    }
    for (let i = 0; i < missing; i += 1) groups.push(0);
    for (const part of rightRaw) {
      const val = parseGroup(part);
      if (val === null) return null;
      groups.push(val);
    }
    return groups;
  }
  const parts = addr.split(":");
  if (parts.length !== 8) return null;
  const groups: number[] = [];
  for (const part of parts) {
    const val = parseGroup(part);
    if (val === null) return null;
    groups.push(val);
  }
  return groups;
}

function isLinkLocalIpv4(a: number, b: number): boolean {
  return a === 169 && b === 254;
}

/**
 * True when `hostname` targets a link-local address or cloud instance metadata service (IMDS)
 * such as `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`,
 * `metadata.goog`, `metadata`, or IPv4-mapped/embedded IPv6 variants of `169.254.0.0/16`
 * (AUD-V20-L11). Deliberately permits `localhost`, `127.0.0.1`, `::1`, and RFC1918 LAN IPs
 * because local developer HTTP MCP servers legitimately bind there.
 */
export function isBlockedMcpMetadataHost(hostname: string): boolean {
  const isBracketed = hostname.startsWith("[") && hostname.endsWith("]");
  const unwrapped = (isBracketed ? hostname.slice(1, -1) : hostname).trim().toLowerCase();
  const bare = unwrapped.replace(/\.+$/, "");
  if (bare === "") return true;
  if (BLOCKED_METADATA_HOSTNAMES.has(bare) || bare.endsWith(".metadata.google.internal")) return true;

  if (isBracketed || bare.includes(":")) {
    const g = parseIpv6Groups(bare);
    // Unparseable IPv6 literal or zone ID fails closed.
    if (g === null) return true;
    // fe80::/10 link-local
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    // fd00:ec2::254 (AWS IPv6 IMDS)
    if (
      g[0] === 0xfd00 &&
      g[1] === 0x0ec2 &&
      g[2] === 0 &&
      g[3] === 0 &&
      g[4] === 0 &&
      g[5] === 0 &&
      g[6] === 0 &&
      g[7] === 0x0254
    ) {
      return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped), ::ffff:0:0:0/96 (IPv4-translated), ::/96 (IPv4-compatible)
    if (
      g[0] === 0 &&
      g[1] === 0 &&
      g[2] === 0 &&
      g[3] === 0 &&
      ((g[4] === 0 && (g[5] === 0xffff || g[5] === 0)) || (g[4] === 0xffff && g[5] === 0))
    ) {
      if (isLinkLocalIpv4((g[6] >> 8) & 0xff, g[6] & 0xff)) return true;
    }
    // NAT64 64:ff9b::/96 carrying 169.254.0.0/16
    if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      if (isLinkLocalIpv4((g[6] >> 8) & 0xff, g[6] & 0xff)) return true;
    }
    // 6to4 2002::/16 carrying 169.254.0.0/16
    if (g[0] === 0x2002 && isLinkLocalIpv4((g[1] >> 8) & 0xff, g[1] & 0xff)) return true;
    // Teredo 2001:0000::/32 carrying inverted 169.254.0.0/16
    if (g[0] === 0x2001 && g[1] === 0x0000) {
      const hi = g[6] ^ 0xffff;
      if (isLinkLocalIpv4((hi >> 8) & 0xff, hi & 0xff)) return true;
    }
    return false;
  }

  const v4 = parseDottedIpv4(bare);
  if (v4) return isLinkLocalIpv4(v4[0], v4[1]);
  return false;
}

/**
 * Strictly validates an untrusted manifest object and returns a freshly constructed, clean
 * `McpManifest`. Rejects transport-mismatched fields so configuration errors fail fast.
 */
export function validateMcpManifest(raw: unknown): McpManifest {
  const obj = asPlainObject(raw, "mcp.json");
  const transport = obj.transport;
  if (transport !== "stdio" && transport !== "http") {
    throw new McpValidationError("invalid_manifest", 'mcp.json "transport" must be "stdio" or "http"');
  }

  const name = validateOptionalText(obj.name, "name", MAX_MCP_NAME_FIELD_CHARS);
  const description = validateOptionalText(obj.description, "description", MAX_MCP_DESCRIPTION_CHARS, true);
  const version = validateOptionalText(obj.version, "version", MAX_MCP_VERSION_CHARS);
  const tags = validateTags(obj.tags);
  const timeoutMs = validateTimeoutMs(obj.timeoutMs);

  const manifest: McpManifest = {
    transport: transport as McpTransport,
    ...(name !== undefined ? { name } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(version !== undefined ? { version } : {}),
    ...(tags !== undefined ? { tags } : {}),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  };

  if (transport === "stdio") {
    if (obj.url !== undefined || obj.headers !== undefined) {
      throw new McpValidationError("invalid_manifest", 'stdio MCP manifest must not specify "url" or "headers"');
    }
    if (typeof obj.command !== "string") {
      throw new McpValidationError("invalid_manifest", 'stdio MCP manifest requires a non-empty "command" string');
    }
    if (CONTROL_CHARS_RE.test(obj.command)) {
      throw new McpValidationError("invalid_manifest", 'mcp.json "command" contains a control character');
    }
    const command = obj.command.trim();
    if (command === "") {
      throw new McpValidationError("invalid_manifest", 'stdio MCP manifest requires a non-empty "command" string');
    }
    if (command.length > MAX_MCP_COMMAND_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "command" exceeds ${MAX_MCP_COMMAND_CHARS} characters`,
      );
    }
    manifest.command = command;

    const args = validateArgs(obj.args);
    if (args !== undefined) manifest.args = args;

    if (obj.cwd !== undefined) {
      if (typeof obj.cwd !== "string") {
        throw new McpValidationError("invalid_manifest", 'mcp.json "cwd" must be a non-empty string');
      }
      if (CONTROL_CHARS_RE.test(obj.cwd)) {
        throw new McpValidationError("invalid_manifest", 'mcp.json "cwd" contains a control character');
      }
      const cwd = obj.cwd.trim();
      if (cwd === "") {
        throw new McpValidationError("invalid_manifest", 'mcp.json "cwd" must not be empty');
      }
      if (cwd.length > MAX_MCP_CWD_CHARS) {
        throw new McpValidationError("invalid_manifest", `mcp.json "cwd" exceeds ${MAX_MCP_CWD_CHARS} characters`);
      }
      manifest.cwd = cwd;
    }

    const env = validateEnv(obj.env);
    if (env !== undefined) manifest.env = env;
  } else {
    if (obj.command !== undefined || obj.args !== undefined || obj.cwd !== undefined || obj.env !== undefined) {
      throw new McpValidationError(
        "invalid_manifest",
        'http MCP manifest must not specify "command", "args", "cwd" or "env"',
      );
    }
    if (typeof obj.url !== "string") {
      throw new McpValidationError("invalid_manifest", 'http MCP manifest requires a valid "url" string');
    }
    if (CONTROL_CHARS_RE.test(obj.url)) {
      throw new McpValidationError("invalid_manifest", 'mcp.json "url" contains a control character');
    }
    const url = obj.url.trim();
    if (url === "" || url.length > MAX_MCP_URL_CHARS) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "url" must be 1-${MAX_MCP_URL_CHARS} characters`,
      );
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url);
    } catch {
      throw new McpValidationError("invalid_manifest", `mcp.json "url" is not a valid URL: ${JSON.stringify(url)}`);
    }
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "url" protocol must be http: or https:, got ${JSON.stringify(parsedUrl.protocol)}`,
      );
    }
    if (parsedUrl.username !== "" || parsedUrl.password !== "") {
      throw new McpValidationError(
        "invalid_manifest",
        'mcp.json "url" must not contain embedded credentials (username/password)',
      );
    }
    if (isBlockedMcpMetadataHost(parsedUrl.hostname)) {
      throw new McpValidationError(
        "invalid_manifest",
        `mcp.json "url" must not target link-local or cloud metadata hosts: ${JSON.stringify(parsedUrl.hostname)}`,
      );
    }
    manifest.url = url;

    const headers = validateHeaders(obj.headers);
    if (headers !== undefined) manifest.headers = headers;
  }

  return manifest;
}

/** Parses and strictly validates raw `mcp.json` text (enforcing the per-file byte budget upfront). */
export function parseMcpManifest(raw: string): McpManifest {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new McpValidationError("invalid_manifest", "mcp.json content must be a non-empty JSON object");
  }
  assertMcpFileBudget(raw, MCP_MANIFEST_FILE);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new McpValidationError(
      "invalid_manifest",
      `mcp.json is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return validateMcpManifest(parsed);
}

/** Validates a manifest object and returns canonical formatted `mcp.json` text within the file budget. */
export function serializeMcpManifest(manifest: McpManifest): string {
  const validated = validateMcpManifest(manifest);
  const serialized = JSON.stringify(validated, null, 2) + "\n";
  assertMcpFileBudget(serialized, MCP_MANIFEST_FILE);
  return serialized;
}

function stripUrlUserinfo(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username !== "" || parsed.password !== "") {
      parsed.username = "";
      parsed.password = "";
      return parsed.toString();
    }
    return rawUrl;
  } catch {
    return rawUrl.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, "$1");
  }
}

function redactStringMap(map: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(map)) {
    if (FORBIDDEN_MAP_KEYS.has(key)) continue;
    out[key] = REDACTED_MCP_SECRET;
  }
  return out;
}

/**
 * Returns a deep-cloned `McpManifest` with every `env` and `headers` value replaced by
 * `REDACTED_MCP_SECRET` (`"[REDACTED]"`) while preserving key names, and defensively strips any
 * URL userinfo (`username`/`password`) on `manifest.url` (AUD-V20-H01).
 */
export function redactMcpManifest(manifest: McpManifest): McpManifest {
  const cloned: McpManifest = {
    transport: manifest.transport,
    ...(manifest.name !== undefined ? { name: manifest.name } : {}),
    ...(manifest.description !== undefined ? { description: manifest.description } : {}),
    ...(manifest.version !== undefined ? { version: manifest.version } : {}),
    ...(manifest.tags !== undefined ? { tags: [...manifest.tags] } : {}),
    ...(manifest.timeoutMs !== undefined ? { timeoutMs: manifest.timeoutMs } : {}),
    ...(manifest.command !== undefined ? { command: manifest.command } : {}),
    ...(manifest.args !== undefined ? { args: [...manifest.args] } : {}),
    ...(manifest.cwd !== undefined ? { cwd: manifest.cwd } : {}),
    ...(manifest.env !== undefined ? { env: redactStringMap(manifest.env) } : {}),
    ...(manifest.url !== undefined ? { url: stripUrlUserinfo(manifest.url) } : {}),
    ...(manifest.headers !== undefined ? { headers: redactStringMap(manifest.headers) } : {}),
  };
  return cloned;
}

/**
 * Redacts raw `mcp.json` text for MCP tool responses (`read_mcp`) and review payloads (AUD-V20-H01).
 * Valid manifests are redacted through `redactMcpManifest` and pretty-printed; partially malformed
 * JSON objects still have `env`/`headers` values masked and URL userinfo stripped; unparseable text
 * fails closed to a redacted JSON placeholder so plaintext secrets never leak.
 */
export function redactMcpManifestRaw(raw: string): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return JSON.stringify({ redacted: true, error: "Unparseable mcp.json redacted" }, null, 2) + "\n";
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return JSON.stringify({ redacted: true, error: "Non-object mcp.json redacted" }, null, 2) + "\n";
  }
  try {
    const validated = validateMcpManifest(parsed);
    return JSON.stringify(redactMcpManifest(validated), null, 2) + "\n";
  } catch {
    const safeObj: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (FORBIDDEN_MAP_KEYS.has(key)) continue;
      if ((key === "env" || key === "headers") && typeof value === "object" && value !== null && !Array.isArray(value)) {
        const masked: Record<string, string> = {};
        for (const innerKey of Object.keys(value as Record<string, unknown>)) {
          if (FORBIDDEN_MAP_KEYS.has(innerKey)) continue;
          masked[innerKey] = REDACTED_MCP_SECRET;
        }
        safeObj[key] = masked;
      } else if (key === "url" && typeof value === "string") {
        safeObj[key] = stripUrlUserinfo(value);
      } else {
        safeObj[key] = value;
      }
    }
    return JSON.stringify(safeObj, null, 2) + "\n";
  }
}

export interface McpHashFileEntry {
  path: string;
  content: string | Uint8Array;
}

/**
 * Single canonical length-prefixed SHA-256 content hash shared by the relay global MCP store and
 * the PC-Agent local MCP store & runtime (AUD-V20-L09, AUD-V20-M01).
 *
 * Uses strict UTF-16 code-unit sorting (never OS-locale-dependent `localeCompare`) and explicit
 * byte-length framing (`kind:pathByteLen\0path\0contentByteLen\0content\0`) so both Linux relay
 * and Windows/macOS/Linux PC-Agent produce the exact same hex digest without delimiter collisions.
 */
export function computeMcpContentHash(
  manifestRaw: string,
  files: McpFileMap | ReadonlyArray<McpHashFileEntry> = [],
): string {
  const hash = createHash("sha256");
  const updateFramed = (kind: "manifest" | "file", entryPath: string, content: string | Uint8Array): void => {
    const pathBytes = Buffer.from(entryPath, "utf8");
    const contentBytes = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    hash.update(`${kind}:${pathBytes.byteLength}\0`);
    hash.update(pathBytes);
    hash.update(`\0${contentBytes.byteLength}\0`);
    hash.update(contentBytes);
    hash.update("\0");
  };

  hash.update("acw-mcp-bundle-v2\0");
  updateFramed("manifest", MCP_MANIFEST_FILE, manifestRaw);

  const normalizedEntries: Array<{ path: string; content: string | Uint8Array }> = [];
  if (Array.isArray(files)) {
    for (const entry of files) {
      const normPath = entry.path.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
      if (isMcpManifestPath(normPath)) continue;
      normalizedEntries.push({ path: normPath, content: entry.content });
    }
  } else if (files && typeof files === "object") {
    for (const [rawPath, content] of Object.entries(files)) {
      const normPath = rawPath.replace(/\\/g, "/").replace(/\/{2,}/g, "/");
      if (isMcpManifestPath(normPath)) continue;
      normalizedEntries.push({ path: normPath, content });
    }
  }

  normalizedEntries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const entry of normalizedEntries) {
    updateFramed("file", entry.path, entry.content);
  }

  return hash.digest("hex");
}
