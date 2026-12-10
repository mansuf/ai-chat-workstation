/**
 * PC-Agent-only MCP execution engine (Invariant 15).
 *
 * The relay NEVER spawns, imports, evaluates, or dials any configured MCP server. All MCP runtime
 * execution (`mcp.tools.list`, `mcp.tools.call`) happens exclusively here on the user's PC-Agent:
 *  - Local MCPs are resolved from allowedDirectories via resolveLocalMcpFolder().
 *  - Global MCPs arrive as relay-packaged bundles and are materialized into an isolated per-agent
 *    temp cache (0700 on POSIX), validated through @ai-chat-workstation/shared before a single byte hits disk.
 *  - Stdio servers run under childEnv(manifest.env), assertCommandAllowed (when enabled, Inv 4),
 *    strict command/cwd scoping (Inv 3), Bun.spawn (Inv 10), bounded response size (1 MiB), a
 *    bounded pool (MAX_ACTIVE_MCP_SERVERS = 8), idle reaper (5 min), and full tree kill on
 *    timeout/error/disconnect/shutdown (Inv 2).
 *  - HTTP servers are dialed directly from PC-Agent via fetch (http:/https: only, redirect: "error",
 *    timeout cap, streaming 1 MiB response cap, application/json + text/event-stream support).
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { readFile as readFileAsync } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  MAX_MCP_FILE_BYTES,
  MAX_MCP_FILES,
  MAX_MCP_RESPONSE_BYTES,
  MCP_MANIFEST_FILE,
  MCP_TIMEOUT_LIMITS,
  McpValidationError,
  PathScopeError,
  assertMcpFileBudget,
  assertMcpFileCount,
  computeMcpContentHash,
  isBlockedMcpMetadataHost,
  isCommandBlocked,
  isMcpManifestPath,
  isPathInside,
  parseMcpManifest,
  resolveAllowedPath,
  resolveRealPath,
  validateMcpName,
  validateMcpRelativePath,
  type AgentConfig,
  type McpBundle,
  type McpManifest,
  type McpScope,
  type McpToolCallResult,
  type McpToolInfo,
  type McpToolsCallParams,
  type McpToolsListParams,
  type McpToolsListResult,
} from "@ai-chat-workstation/shared";
import pkg from "../../package.json";
import { assertCommandAllowed, effectiveBlockedPatterns } from "../security/shell.ts";
import { childEnv } from "./env.ts";
import { allowedRootsOf, resolveLocalMcpFolder } from "./mcps.ts";
import { killTree } from "./proc.ts";
import type { Scope } from "./scope.ts";

export const MAX_ACTIVE_MCP_SERVERS = 8;
export const MCP_IDLE_TIMEOUT_MS = 5 * 60 * 1000;
export const MCP_PROTOCOL_VERSION = "2024-11-05";

const STDERR_RING_MAX_BYTES = 16 * 1024;
const IDLE_SWEEP_INTERVAL_MS = 30_000;
const BUNDLE_HASH_MARKER = ".acw-bundle-hash";
const CACHE_TEMP_PREFIX = "acw-mcp-";
const CLIENT_INFO = { name: "acw-agent", version: typeof pkg.version === "string" ? pkg.version : "1.0.0" };
const MCP_SESSION_ID_RE = /^[\x21-\x7e]{1,256}$/;

const FORBIDDEN_HTTP_HEADERS = new Set([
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

interface JsonRpcErrorObject {
  code?: number;
  message?: string;
  data?: unknown;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

interface PendingRpc {
  resolve: (result: unknown) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  method: string;
}

interface ResolvedExecutionTarget {
  folderPath: string;
  manifest: McpManifest;
  contentHash: string;
}

class BoundedTextBuffer {
  private readonly maxBytes: number;
  private buf: Buffer = Buffer.alloc(0);

  constructor(maxBytes: number = STDERR_RING_MAX_BYTES) {
    this.maxBytes = maxBytes;
  }

  append(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    if (chunk.byteLength >= this.maxBytes) {
      this.buf = Buffer.from(chunk.subarray(chunk.byteLength - this.maxBytes));
      return;
    }
    const combined = Buffer.concat([this.buf, chunk]);
    this.buf =
      combined.byteLength > this.maxBytes ? combined.subarray(combined.byteLength - this.maxBytes) : combined;
  }

  snapshot(): string {
    if (this.buf.byteLength === 0) return "";
    return this.buf.toString("utf8").replace(/^\uFFFD+/, "").trim();
  }
}

/** True once Bun has reaped the child, preventing killTree from signalling a recycled PID. */
function isReaped(proc: { exitCode: number | null; signalCode: number | NodeJS.Signals | null }): boolean {
  return proc.exitCode !== null || proc.signalCode !== null;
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

function scopeOf(config: AgentConfig): Scope {
  return {
    activeFolder: config.activeFolder,
    allowedDirectories: Array.isArray(config.allowedDirectories) ? config.allowedDirectories : [],
  };
}

function resolveTimeoutMs(requested: number | undefined, manifestTimeout: number | undefined): number {
  const raw =
    typeof requested === "number" && Number.isFinite(requested)
      ? requested
      : typeof manifestTimeout === "number" && Number.isFinite(manifestTimeout)
        ? manifestTimeout
        : MCP_TIMEOUT_LIMITS.default;
  return Math.min(Math.max(Math.floor(raw), MCP_TIMEOUT_LIMITS.min), MCP_TIMEOUT_LIMITS.max);
}

function requireOwnerId(raw: unknown): string {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (value === "") throw new Error("MCP execution requires a non-empty ownerId");
  return value;
}

function requireScope(raw: unknown): McpScope {
  if (raw !== "local" && raw !== "global") {
    throw new Error(`invalid MCP scope: expected "local" or "global", got ${JSON.stringify(raw)}`);
  }
  return raw;
}

function requireConfig(raw: unknown): AgentConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("MCP execution requires a workstation AgentConfig");
  }
  return raw as AgentConfig;
}

function sanitizeCacheSegment(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64);
  return cleaned === "" ? "default" : cleaned;
}

/**
 * Private per-process temp cache root created lazily via mkdtempSync (O_EXCL + 0700) so another
 * local user on a shared POSIX host cannot pre-create or hijack a predictable /tmp directory
 * (AUD-V20-M11). Wiped completely on killAllMcpServers().
 */
let processCacheRoot: string | null = null;
const materializationLocks = new Map<string, Promise<void>>();

/** Diagnostics/test accessor for the current per-process temp cache root (null until materialized). */
export function currentMcpCacheRoot(): string | null {
  return processCacheRoot;
}

function ensureProcessCacheRoot(): string {
  if (processCacheRoot !== null) {
    const info = lstatOrNull(processCacheRoot);
    if (info && info.isDirectory() && !info.isSymbolicLink()) {
      if (typeof process.getuid === "function" && info.uid !== process.getuid()) {
        throw new PathScopeError("symlink_escape", "MCP cache root ownership changed unexpectedly");
      }
      return processCacheRoot;
    }
    processCacheRoot = null;
  }
  const created = mkdtempSync(path.join(os.tmpdir(), CACHE_TEMP_PREFIX));
  try {
    chmodSync(created, 0o700);
  } catch {
    // Best-effort on Windows where POSIX permission bits do not apply.
  }
  const canonical = resolveRealPath(created);
  processCacheRoot = canonical;
  return canonical;
}

function withTargetLock<T>(key: string, run: () => Promise<T>): Promise<T> {
  const previous = materializationLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = previous.then(() => gate);
  materializationLocks.set(key, chained);
  return previous
    .then(run)
    .finally(() => {
      release();
      if (materializationLocks.get(key) === chained) {
        materializationLocks.delete(key);
      }
    });
}

function assertNoSymlinkSegments(base: string, rel: string): void {
  let current = base;
  for (const segment of rel.split("/")) {
    current = path.join(current, segment);
    const info = lstatOrNull(current);
    if (info === null) return;
    if (info.isSymbolicLink()) {
      throw new PathScopeError("symlink_escape", `bundle path must not target or traverse a symlink: ${rel}`);
    }
  }
}

function ensureSafeCacheRoot(workstationId: string): string {
  const canonicalParent = ensureProcessCacheRoot();
  const segment = sanitizeCacheSegment(workstationId);
  const candidateRoot = path.join(canonicalParent, segment);
  const rootInfo = lstatOrNull(candidateRoot);
  if (rootInfo?.isSymbolicLink()) {
    throw new PathScopeError("symlink_escape", "MCP cache root must not be a symlink");
  }
  if (rootInfo === null) {
    mkdirSync(candidateRoot, { mode: 0o700 });
  } else if (!rootInfo.isDirectory()) {
    throw new PathScopeError("invalid_path", "MCP cache root is not a directory");
  } else if (typeof process.getuid === "function" && rootInfo.uid !== process.getuid()) {
    throw new PathScopeError("symlink_escape", "MCP cache root is not owned by the current user");
  }
  const canonicalRoot = resolveAllowedPath(candidateRoot, [canonicalParent]);
  if (canonicalRoot === canonicalParent || !isPathInside(canonicalRoot, canonicalParent)) {
    throw new PathScopeError("symlink_escape", "MCP cache root resolves outside its parent directory");
  }
  return canonicalRoot;
}

function validateAndHashBundle(
  expectedSlug: string,
  bundle: McpBundle,
  expectedContentHash?: string,
): { slug: string; manifest: McpManifest; manifestRaw: string; files: Array<[string, string]>; contentHash: string } {
  if (typeof bundle !== "object" || bundle === null || Array.isArray(bundle)) {
    throw new McpValidationError("invalid_manifest", "global MCP bundle must be an object");
  }
  const slug = validateMcpName(bundle.name);
  if (slug !== expectedSlug) {
    throw new McpValidationError("invalid_name", `MCP bundle name ${JSON.stringify(slug)} does not match ${JSON.stringify(expectedSlug)}`);
  }
  const manifestRaw = typeof bundle.manifestRaw === "string" ? bundle.manifestRaw : "";
  const manifest = parseMcpManifest(manifestRaw);

  const rawFiles =
    bundle.files && typeof bundle.files === "object" && !Array.isArray(bundle.files)
      ? Object.entries(bundle.files)
      : [];
  assertMcpFileCount(1 + rawFiles.length);

  const files: Array<[string, string]> = [];
  for (const [rawPath, content] of rawFiles) {
    const rel = validateMcpRelativePath(rawPath);
    if (isMcpManifestPath(rel)) {
      throw new McpValidationError("invalid_path", "bundle files must not contain mcp.json");
    }
    if (rel.split("/")[0] === BUNDLE_HASH_MARKER) {
      throw new McpValidationError("invalid_path", `bundle files must not collide with ${BUNDLE_HASH_MARKER}`);
    }
    if (typeof content !== "string") {
      throw new McpValidationError("invalid_path", `bundle file content must be a string: ${rel}`);
    }
    assertMcpFileBudget(content, rel);
    files.push([rel, content]);
  }

  // Reject case-insensitive duplicates and file/directory prefix collisions before touching disk.
  const lowerPaths = files.map(([rel]) => rel.toLowerCase());
  for (let i = 0; i < lowerPaths.length; i += 1) {
    for (let j = i + 1; j < lowerPaths.length; j += 1) {
      const a = lowerPaths[i];
      const b = lowerPaths[j];
      if (a === b || a.startsWith(b + "/") || b.startsWith(a + "/")) {
        throw new McpValidationError("invalid_path", `conflicting bundle file paths: ${files[i][0]} and ${files[j][0]}`);
      }
    }
  }

  files.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const computedHash = computeMcpContentHash(
    manifestRaw,
    files.map(([rel, content]) => ({ path: rel, content })),
  );
  if (typeof bundle.contentHash !== "string" || bundle.contentHash.trim() !== computedHash) {
    throw new McpValidationError(
      "invalid_manifest",
      `global MCP bundle "${slug}" contentHash verification failed: expected ${computedHash}, got ${JSON.stringify(bundle.contentHash)}`,
    );
  }
  if (expectedContentHash !== undefined && computedHash !== expectedContentHash) {
    throw new Error(
      `content_hash_mismatch: global MCP "${slug}" changed after review (expected ${expectedContentHash}, actual ${computedHash})`,
    );
  }
  return { slug, manifest, manifestRaw, files, contentHash: computedHash };
}

/**
 * Re-verifies an already materialized cache folder directly from disk via `computeMcpContentHash`
 * so tampered/modified files on disk can never slip past a cached marker (AUD-V20-M11, AUD-V20-L09).
 */
async function verifyMaterializedFolderHash(targetDir: string, expectedHash: string): Promise<boolean> {
  try {
    const manifestPath = path.join(targetDir, MCP_MANIFEST_FILE);
    const manifestInfo = lstatOrNull(manifestPath);
    if (!manifestInfo || manifestInfo.isSymbolicLink() || !manifestInfo.isFile() || manifestInfo.size > MAX_MCP_FILE_BYTES) {
      return false;
    }
    const diskFiles: Array<{ path: string; content: Uint8Array }> = [];
    let fileCount = 0;

    const walk = async (dir: string, prefix: string): Promise<boolean> => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.isSymbolicLink()) return false;
        const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
        if (rel === BUNDLE_HASH_MARKER) continue;
        const full = path.join(dir, entry.name);
        const info = lstatOrNull(full);
        if (!info || info.isSymbolicLink()) return false;
        if (info.isDirectory()) {
          if (!(await walk(full, rel))) return false;
          continue;
        }
        if (!info.isFile()) return false;
        fileCount += 1;
        if (fileCount > MAX_MCP_FILES || info.size > MAX_MCP_FILE_BYTES) return false;
        if (isMcpManifestPath(rel)) {
          if (rel.toLowerCase() !== MCP_MANIFEST_FILE) return false;
          continue;
        }
        const bytes = await readFileAsync(full);
        if (bytes.byteLength > MAX_MCP_FILE_BYTES) return false;
        diskFiles.push({ path: rel, content: bytes });
      }
      return true;
    };

    if (!(await walk(targetDir, ""))) return false;
    const diskManifestRaw = await readFileAsync(manifestPath, "utf8");
    if (Buffer.byteLength(diskManifestRaw, "utf8") > MAX_MCP_FILE_BYTES) return false;
    const recomputed = computeMcpContentHash(diskManifestRaw, diskFiles);
    return recomputed === expectedHash;
  } catch {
    return false;
  }
}

async function materializeGlobalBundle(
  workstationId: string,
  expectedSlug: string,
  bundle: McpBundle,
  expectedContentHash?: string,
): Promise<ResolvedExecutionTarget> {
  const validated = validateAndHashBundle(expectedSlug, bundle, expectedContentHash);
  const cacheRoot = ensureSafeCacheRoot(workstationId);
  const rawTarget = path.join(cacheRoot, validated.slug);

  return withTargetLock(rawTarget, async () => {
    const existingInfo = lstatOrNull(rawTarget);
    if (existingInfo?.isSymbolicLink()) {
      throw new PathScopeError("symlink_escape", `MCP cache folder must not be a symlink: ${validated.slug}`);
    }
    const targetDir = resolveAllowedPath(rawTarget, [cacheRoot]);
    if (path.basename(targetDir) !== validated.slug || targetDir === cacheRoot || !isPathInside(targetDir, cacheRoot)) {
      throw new PathScopeError("symlink_escape", `MCP cache folder resolves outside cache root: ${validated.slug}`);
    }

    const markerPath = path.join(targetDir, BUNDLE_HASH_MARKER);
    const manifestPath = path.join(targetDir, MCP_MANIFEST_FILE);
    if (existingInfo?.isDirectory() && (await verifyMaterializedFolderHash(targetDir, validated.contentHash))) {
      return {
        folderPath: targetDir,
        manifest: validated.manifest,
        contentHash: validated.contentHash,
      };
    }

    // Terminate any pooled stdio servers currently rooted at targetDir before wiping it so Windows
    // releases open directory/file handles cleanly.
    const terminated = terminateClientsUsingFolder(targetDir);
    if (terminated > 0 && process.platform === "win32") {
      await Bun.sleep(50);
    }

    if (lstatOrNull(targetDir) !== null) {
      rmSync(targetDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
    mkdirSync(targetDir, { mode: 0o700 });

    try {
      assertNoSymlinkSegments(targetDir, MCP_MANIFEST_FILE);
      writeFileSync(manifestPath, validated.manifestRaw, "utf8");
      for (const [rel, content] of validated.files) {
        assertNoSymlinkSegments(targetDir, rel);
        const dest = resolveAllowedPath(path.join(targetDir, ...rel.split("/")), [targetDir]);
        if (dest === targetDir || !isPathInside(dest, targetDir)) {
          throw new PathScopeError("symlink_escape", `bundle file resolves outside target dir: ${rel}`);
        }
        mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
        writeFileSync(dest, content, "utf8");
      }
      assertNoSymlinkSegments(targetDir, BUNDLE_HASH_MARKER);
      writeFileSync(markerPath, validated.contentHash, "utf8");
    } catch (err) {
      try {
        rmSync(targetDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Best-effort cleanup; preserve original error.
      }
      throw err;
    }

    return {
      folderPath: targetDir,
      manifest: validated.manifest,
      contentHash: validated.contentHash,
    };
  });
}

async function resolveExecutionTarget(params: {
  config: AgentConfig;
  scope: McpScope;
  name: string;
  directory?: string;
  bundle?: McpBundle;
  expectedContentHash?: string;
}): Promise<ResolvedExecutionTarget> {
  const slug = validateMcpName(params.name);
  const expectedHash =
    params.expectedContentHash !== undefined
      ? typeof params.expectedContentHash === "string" && params.expectedContentHash.trim() !== ""
        ? params.expectedContentHash.trim()
        : ""
      : undefined;
  if (params.scope === "global") {
    if (!params.bundle) {
      throw new Error(`global MCP "${slug}" execution requires a bundle packaged by the relay`);
    }
    return materializeGlobalBundle(params.config.id || "default", slug, params.bundle, expectedHash);
  }
  const local = await resolveLocalMcpFolder(params.config, slug, params.directory);
  if (expectedHash !== undefined && local.contentHash !== expectedHash) {
    throw new Error(
      `content_hash_mismatch: local MCP "${slug}" changed after review (expected ${expectedHash || "(empty)"}, actual ${local.contentHash})`,
    );
  }
  return {
    folderPath: local.folderPath,
    manifest: local.manifest,
    contentHash: local.contentHash,
  };
}

/**
 * Quotes one argv token so shell.ts's tokenizer inspects it as a single word without failing on
 * spaces, JSON arguments, or trailing Windows backslashes, while still unwrapping shell/interpreter
 * payloads such as `bash -c 'rm -rf /'` or `bun -e '...'`.
 */
function quoteTokenForPolicy(token: string): string {
  if (token === "") return "''";
  if (!/[\s'"`\\$(){}|;&<>]/.test(token)) return token;
  return "'" + token.replace(/'/g, "'\\''") + "'";
}

/**
 * Invariant 4: enforces blockedCommands (presets + custom patterns + structural shape checks)
 * before every stdio MCP spawn when blockedCommandsEnabled !== false.
 */
function assertStdioCommandAllowed(config: AgentConfig, command: string, args: string[]): void {
  if (config.blockedCommandsEnabled === false) return;
  const patterns = effectiveBlockedPatterns(config.blockedCommands);
  const rawLine = [command, ...args].join(" ");
  const rawMatch = isCommandBlocked(rawLine, patterns);
  if (rawMatch.blocked) {
    throw new Error("command blocked by workstation policy (pattern: " + (rawMatch.pattern ?? "unknown") + ")");
  }
  const quotedLine = [quoteTokenForPolicy(command), ...args.map(quoteTokenForPolicy)].join(" ");
  assertCommandAllowed(quotedLine, patterns);
}

/**
 * Resolves `manifest.command`:
 *  - Bare executable names (`bun`, `npx`, `python3`, `node`, `uvx`, ...) pass straight to Bun.spawn
 *    for PATH lookup.
 *  - Explicit relative or absolute paths (containing `/`, `\`, `:`, or leading `.`) are resolved
 *    against the MCP folder and proven to stay inside the bundle dir (global) or allowedDirectories
 *    (local), rejecting `..` escapes and symlinks outside allowed roots.
 */
function resolveStdioCommand(command: string, scope: McpScope, mcpFolder: string, config: AgentConfig): string {
  const trimmed = command.trim();
  if (trimmed === "" || trimmed.includes("\u0000")) {
    throw new McpValidationError("invalid_manifest", "stdio MCP command must be a non-empty string without NUL bytes");
  }
  const isBareExecutable = !/[\\/:]/.test(trimmed) && !trimmed.startsWith(".");
  if (isBareExecutable) return trimmed;

  const candidate = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(mcpFolder, trimmed);
  if (scope === "global") {
    const resolved = resolveAllowedPath(candidate, [mcpFolder]);
    if (resolved === mcpFolder || !isPathInside(resolved, mcpFolder)) {
      throw new PathScopeError("outside_scope", `global MCP command must stay inside the MCP bundle folder: ${command}`);
    }
    if (isDirectory(resolved)) {
      throw new Error(`MCP command points to a directory: ${command}`);
    }
    return resolved;
  }

  const allowed = allowedRootsOf(scopeOf(config));
  const resolved = resolveAllowedPath(candidate, allowed);
  if (isDirectory(resolved)) {
    throw new Error(`MCP command points to a directory: ${command}`);
  }
  return resolved;
}

/**
 * Resolves `manifest.cwd`:
 *  - Omitted or "." -> MCP folder (local folder or materialized bundle dir).
 *  - "active_folder" -> config.activeFolder (validated through resolveAllowedPath).
 *  - Any other path -> relative paths inside a global bundle stay strictly inside the bundle dir;
 *    absolute paths and local relative paths must resolve inside allowedDirectories.
 */
function resolveStdioCwd(cwdSpec: string | undefined, scope: McpScope, mcpFolder: string, config: AgentConfig): string {
  if (cwdSpec === undefined || cwdSpec === ".") {
    if (!isDirectory(mcpFolder)) throw new Error(`MCP working directory does not exist: ${mcpFolder}`);
    return mcpFolder;
  }
  const allowed = allowedRootsOf(scopeOf(config));
  const pathOpts = {
    directoryScopeEnabled: config.directoryScopeEnabled !== false,
    symlinkGuardEnabled: config.symlinkGuardEnabled !== false,
  };
  if (cwdSpec === "active_folder") {
    if (typeof config.activeFolder !== "string" || config.activeFolder.trim() === "") {
      throw new PathScopeError("no_active_folder", "workstation has no active folder configured");
    }
    const resolved = resolveAllowedPath(config.activeFolder, allowed, pathOpts);
    if (!isDirectory(resolved)) throw new Error(`active folder is not a directory: ${config.activeFolder}`);
    return resolved;
  }

  if (path.isAbsolute(cwdSpec)) {
    const resolved = resolveAllowedPath(cwdSpec, allowed, pathOpts);
    if (!isDirectory(resolved)) throw new Error(`MCP cwd is not a directory: ${cwdSpec}`);
    return resolved;
  }

  const candidate = path.resolve(mcpFolder, cwdSpec);
  if (scope === "global") {
    const resolved = resolveAllowedPath(candidate, [mcpFolder]);
    if (!isPathInside(resolved, mcpFolder)) {
      throw new PathScopeError("outside_scope", `global MCP cwd escapes the MCP bundle folder: ${cwdSpec}`);
    }
    if (!isDirectory(resolved)) throw new Error(`MCP cwd is not a directory: ${cwdSpec}`);
    return resolved;
  }

  const resolved = resolveAllowedPath(candidate, allowed);
  if (!isDirectory(resolved)) throw new Error(`MCP cwd is not a directory: ${cwdSpec}`);
  return resolved;
}

class StdioMcpClient {
  readonly poolKey: string;
  readonly identityKey: string;
  readonly mcpFolder: string;
  readonly proc: Bun.Subprocess<"pipe", "pipe", "pipe">;

  lastUsedAt = Date.now();
  inFlightCount = 0;

  private closed = false;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRpc>();
  private readonly stderrRing = new BoundedTextBuffer(STDERR_RING_MAX_BYTES);
  private readonly activeStderrCollectors = new Set<BoundedTextBuffer>();
  private stdoutReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private stderrReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private initPromise: Promise<void> | null = null;
  private readonly onDispose: (client: StdioMcpClient) => void;

  constructor(opts: {
    poolKey: string;
    identityKey: string;
    mcpFolder: string;
    command: string;
    args: string[];
    cwd: string;
    env: Record<string, string>;
    onDispose: (client: StdioMcpClient) => void;
  }) {
    this.poolKey = opts.poolKey;
    this.identityKey = opts.identityKey;
    this.mcpFolder = opts.mcpFolder;
    this.onDispose = opts.onDispose;

    this.proc = Bun.spawn([opts.command, ...opts.args], {
      cwd: opts.cwd,
      env: opts.env,
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
      detached: process.platform !== "win32",
    });

    void this.pumpStdout();
    void this.pumpStderr();
    void this.proc.exited.then((code) => {
      const stderrTail = this.stderrRing.snapshot();
      const suffix = stderrTail ? ` (stderr: ${stderrTail.slice(0, 500)})` : "";
      this.handleShutdown(new Error(`MCP server exited unexpectedly with code ${String(code)}${suffix}`), false);
    });
  }

  isClosed(): boolean {
    return this.closed || isReaped(this.proc);
  }

  async ensureInitialized(timeoutMs: number, deadline: number): Promise<void> {
    if (this.closed) throw new Error("MCP stdio client is closed");
    if (!this.initPromise) {
      const remaining = Math.max(1, deadline - Date.now());
      this.initPromise = (async () => {
        try {
          await this.sendRequest(
            "initialize",
            {
              protocolVersion: MCP_PROTOCOL_VERSION,
              capabilities: {},
              clientInfo: CLIENT_INFO,
            },
            remaining,
            timeoutMs,
          );
          await this.sendNotification("notifications/initialized");
        } catch (err) {
          this.terminate();
          throw err;
        }
      })();
    }
    // Bound even concurrent waiters sharing this.initPromise to their own call deadline (AUD-V20-L13).
    const waitMs = deadline - Date.now();
    if (waitMs <= 0) {
      throw new Error(`MCP request "initialize" timed out after ${timeoutMs}ms`);
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        this.initPromise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => reject(new Error(`MCP request "initialize" timed out after ${timeoutMs}ms`)), waitMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  async call(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<{ result: unknown; stderr: string }> {
    if (signal?.aborted) {
      throw new Error("MCP request aborted: connection closed");
    }
    // Single shared deadline covering both initialize and the actual RPC call (AUD-V20-L13).
    const deadline = Date.now() + timeoutMs;
    this.inFlightCount += 1;
    this.lastUsedAt = Date.now();
    const callStderr = new BoundedTextBuffer(STDERR_RING_MAX_BYTES);
    this.activeStderrCollectors.add(callStderr);
    const onAbort = (): void => {
      this.handleShutdown(new Error("MCP request aborted: connection closed"), true);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      await this.ensureInitialized(timeoutMs, deadline);
      if (signal?.aborted) {
        throw new Error("MCP request aborted: connection closed");
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        const err = new Error(`MCP request "${method}" timed out after ${timeoutMs}ms`);
        this.handleShutdown(err, true);
        throw err;
      }
      const result = await this.sendRequest(method, params, remaining, timeoutMs);
      this.lastUsedAt = Date.now();
      return { result, stderr: callStderr.snapshot() };
    } finally {
      signal?.removeEventListener("abort", onAbort);
      this.activeStderrCollectors.delete(callStderr);
      this.inFlightCount = Math.max(0, this.inFlightCount - 1);
      this.lastUsedAt = Date.now();
    }
  }

  terminate(): void {
    this.handleShutdown(new Error("MCP server terminated"), true);
  }

  private writeFrame(payload: Record<string, unknown>): void {
    if (this.closed) throw new Error("MCP server stdin is closed");
    const line = JSON.stringify(payload) + "\n";
    this.proc.stdin.write(line);
    try {
      const flushed = this.proc.stdin.flush();
      if (flushed && typeof (flushed as Promise<unknown>).catch === "function") {
        void (flushed as Promise<unknown>).catch(() => {});
      }
    } catch {
      // Broken pipe during teardown is handled by proc.exited / handleShutdown.
    }
  }

  private async sendNotification(method: string, params?: Record<string, unknown>): Promise<void> {
    if (this.closed) throw new Error("MCP server is closed");
    const frame: Record<string, unknown> = {
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {}),
    };
    this.writeFrame(frame);
  }

  private sendRequest(
    method: string,
    params: Record<string, unknown>,
    remainingMs: number,
    budgetTimeoutMs: number,
  ): Promise<unknown> {
    if (this.closed || isReaped(this.proc)) {
      return Promise.reject(new Error("MCP server is not running"));
    }
    const id = this.nextId++;
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        const entry = this.pending.get(id);
        if (!entry) return;
        this.pending.delete(id);
        const err = new Error(`MCP request "${method}" timed out after ${budgetTimeoutMs}ms`);
        // Terminate a hung stdio server so no stuck child or partial stream lingers in the pool.
        this.handleShutdown(err, true);
        reject(err);
      }, Math.max(1, remainingMs));

      this.pending.set(id, { resolve, reject, timer, method });
      try {
        this.writeFrame({ jsonrpc: "2.0", id, method, params });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        const failure = err instanceof Error ? err : new Error(String(err));
        this.handleShutdown(failure, true);
        reject(failure);
      }
    });
  }

  private handleStdoutLine(line: string): void {
    let msg: JsonRpcMessage;
    try {
      const parsed = JSON.parse(line);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return;
      msg = parsed as JsonRpcMessage;
    } catch {
      // Ignore stray non-JSON diagnostic lines printed to stdout by an MCP server.
      return;
    }

    // Server-initiated request (has both id and method): answer ping cleanly so server never stalls.
    if (msg.id !== undefined && msg.id !== null && typeof msg.method === "string") {
      try {
        if (msg.method === "ping") {
          this.writeFrame({ jsonrpc: "2.0", id: msg.id, result: {} });
        } else {
          this.writeFrame({
            jsonrpc: "2.0",
            id: msg.id,
            error: { code: -32601, message: `method not supported by pc-agent client: ${msg.method}` },
          });
        }
      } catch {
        // Ignore write error if closing.
      }
      return;
    }

    if (typeof msg.id !== "number") return;
    const entry = this.pending.get(msg.id);
    if (!entry) return;
    this.pending.delete(msg.id);
    clearTimeout(entry.timer);

    if (msg.error !== undefined) {
      const code = typeof msg.error.code === "number" ? msg.error.code : -32000;
      const message = typeof msg.error.message === "string" ? msg.error.message : "unknown MCP error";
      entry.reject(new Error(`MCP ${entry.method} failed (code ${code}): ${message}`));
      return;
    }
    entry.resolve(msg.result);
  }

  private async pumpStdout(): Promise<void> {
    const reader = this.proc.stdout.getReader();
    this.stdoutReader = reader;
    let lineChunks: Uint8Array[] = [];
    let lineBytes = 0;

    const flushLine = (): void => {
      if (lineBytes === 0) return;
      const buf = lineChunks.length === 1 ? lineChunks[0] : Buffer.concat(lineChunks, lineBytes);
      lineChunks = [];
      lineBytes = 0;
      const end = buf.byteLength > 0 && buf[buf.byteLength - 1] === 0x0d ? buf.byteLength - 1 : buf.byteLength;
      const text = Buffer.from(buf.buffer, buf.byteOffset, end).toString("utf8").trim();
      if (text !== "") this.handleStdoutLine(text);
    };

    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          flushLine();
          break;
        }
        if (!value || value.byteLength === 0) continue;
        let offset = 0;
        while (offset < value.byteLength) {
          const nl = value.indexOf(0x0a, offset);
          if (nl === -1) {
            const slice = value.subarray(offset);
            lineBytes += slice.byteLength;
            if (lineBytes > MAX_MCP_RESPONSE_BYTES) {
              this.handleShutdown(
                new Error(`MCP stdio response exceeded maximum size of ${MAX_MCP_RESPONSE_BYTES} bytes`),
                true,
              );
              return;
            }
            lineChunks.push(slice);
            break;
          }
          const slice = value.subarray(offset, nl);
          lineBytes += slice.byteLength;
          if (lineBytes > MAX_MCP_RESPONSE_BYTES) {
            this.handleShutdown(
              new Error(`MCP stdio response exceeded maximum size of ${MAX_MCP_RESPONSE_BYTES} bytes`),
              true,
            );
            return;
          }
          if (slice.byteLength > 0) lineChunks.push(slice);
          flushLine();
          offset = nl + 1;
        }
      }
    } catch {
      // Stream closed during process termination.
    }
  }

  private async pumpStderr(): Promise<void> {
    const reader = this.proc.stderr.getReader();
    this.stderrReader = reader;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        this.stderrRing.append(value);
        for (const collector of this.activeStderrCollectors) {
          collector.append(value);
        }
      }
    } catch {
      // Stream closed during process termination.
    }
  }

  private handleShutdown(reason: Error, forceKill: boolean): void {
    if (this.closed) return;
    this.closed = true;
    this.onDispose(this);

    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(reason);
    }

    try {
      const ended = this.proc.stdin.end();
      if (ended && typeof (ended as Promise<unknown>).catch === "function") {
        void (ended as Promise<unknown>).catch(() => {});
      }
    } catch {
      // Already closed.
    }
    try {
      void this.stdoutReader?.cancel().catch(() => {});
    } catch {
      // Already cancelled.
    }
    try {
      void this.stderrReader?.cancel().catch(() => {});
    } catch {
      // Already cancelled.
    }

    // Reaped-PID guard (same contract as proc.ts): never signal a PID after Bun has reaped it.
    if (forceKill && !isReaped(this.proc)) {
      try {
        killTree(this.proc.pid, "SIGKILL");
      } catch {
        // Already exited.
      }
    }
  }
}

const stdioPool = new Map<string, StdioMcpClient>();
const allTrackedClients = new Set<StdioMcpClient>();
let idleReaperTimer: ReturnType<typeof setInterval> | null = null;

function stopIdleReaperIfEmpty(): void {
  if (stdioPool.size === 0 && idleReaperTimer !== null) {
    clearInterval(idleReaperTimer);
    idleReaperTimer = null;
  }
}

function sweepIdleClients(now: number = Date.now()): void {
  for (const client of [...stdioPool.values()]) {
    if (client.isClosed()) {
      stdioPool.delete(client.poolKey);
      allTrackedClients.delete(client);
      continue;
    }
    if (client.inFlightCount === 0 && now - client.lastUsedAt > MCP_IDLE_TIMEOUT_MS) {
      client.terminate();
    }
  }
  stopIdleReaperIfEmpty();
}

function ensureIdleReaper(): void {
  if (idleReaperTimer !== null) return;
  idleReaperTimer = setInterval(() => sweepIdleClients(), IDLE_SWEEP_INTERVAL_MS);
  if (typeof idleReaperTimer.unref === "function") idleReaperTimer.unref();
}

function normalizeFolderCompare(folderPath: string): string {
  let resolved = path.resolve(folderPath);
  try {
    resolved = resolveRealPath(resolved);
  } catch {
    // Keep lexical path when the folder has already been removed.
  }
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/**
 * Terminates every tracked stdio MCP server whose root folder matches `folderPath`. Exported so
 * local MCP update/remove (mcps.ts) can release child handles before mutating or deleting files on
 * disk (AUD-V20-M12).
 */
export function terminateClientsUsingFolder(folderPath: string): number {
  const target = normalizeFolderCompare(folderPath);
  let count = 0;
  for (const client of [...allTrackedClients]) {
    if (client.mcpFolder === folderPath || normalizeFolderCompare(client.mcpFolder) === target) {
      client.terminate();
      count += 1;
    }
  }
  return count;
}

/**
 * Evicts and terminates every tracked stdio MCP server without removing per-process cache roots
 * (used when security-sensitive workstation configuration changes via config.apply / config.sync,
 * AUD-V20-M12).
 */
export async function evictAllMcpServers(): Promise<void> {
  if (idleReaperTimer !== null) {
    clearInterval(idleReaperTimer);
    idleReaperTimer = null;
  }
  const clients = [...allTrackedClients];
  stdioPool.clear();
  allTrackedClients.clear();
  for (const client of clients) {
    try {
      client.terminate();
    } catch {
      // Best-effort shutdown across every tracked client.
    }
  }
  if (clients.length > 0 && process.platform === "win32") {
    await Bun.sleep(50);
  }
}

function acquireStdioClient(opts: {
  ownerId: string;
  scope: McpScope;
  slug: string;
  target: ResolvedExecutionTarget;
  config: AgentConfig;
  signal?: AbortSignal;
}): StdioMcpClient {
  if (opts.signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }
  sweepIdleClients();

  const { manifest, folderPath, contentHash } = opts.target;
  const rawCommand = manifest.command ?? "";
  const args = Array.isArray(manifest.args) ? manifest.args : [];

  // Invariant 4: check raw manifest command first before resolving paths or spawning.
  assertStdioCommandAllowed(opts.config, rawCommand, args);
  const resolvedCommand = resolveStdioCommand(rawCommand, opts.scope, folderPath, opts.config);
  if (resolvedCommand !== rawCommand) {
    assertStdioCommandAllowed(opts.config, resolvedCommand, args);
  }
  const cwd = resolveStdioCwd(manifest.cwd, opts.scope, folderPath, opts.config);
  const env = childEnv(manifest.env, { sanitize: opts.config.childEnvSanitizationEnabled !== false });

  // Include folderPath in identityKey and configDigest so two local MCPs with the same slug in
  // different directories never collide in the pool (AUD-V20-L13).
  const normalizedFolder = normalizeFolderCompare(folderPath);
  const identityKey = `${opts.ownerId}:${opts.scope}:${opts.slug}:${normalizedFolder}`;
  const configDigest = createHash("sha256")
    .update(JSON.stringify({ folderPath: normalizedFolder, resolvedCommand, args, cwd, env: manifest.env ?? null }))
    .digest("hex")
    .slice(0, 16);
  const poolKey = `${identityKey}:${contentHash}:${configDigest}`;

  const existing = stdioPool.get(poolKey);
  if (existing && !existing.isClosed()) {
    existing.lastUsedAt = Date.now();
    return existing;
  }
  if (existing) {
    stdioPool.delete(poolKey);
    allTrackedClients.delete(existing);
  }

  // Evict stale versions of the same owner+scope+slug+folder whose manifest/files/cwd changed.
  for (const candidate of [...stdioPool.values()]) {
    if (candidate.identityKey === identityKey && candidate.poolKey !== poolKey && candidate.inFlightCount === 0) {
      candidate.terminate();
    }
  }

  if (stdioPool.size >= MAX_ACTIVE_MCP_SERVERS) {
    const idleOldestFirst = [...stdioPool.values()]
      .filter((client) => client.inFlightCount === 0)
      .sort((a, b) => a.lastUsedAt - b.lastUsedAt);
    for (const victim of idleOldestFirst) {
      if (stdioPool.size < MAX_ACTIVE_MCP_SERVERS) break;
      victim.terminate();
    }
  }
  if (stdioPool.size >= MAX_ACTIVE_MCP_SERVERS) {
    throw new Error(
      `too many active MCP servers running (limit ${MAX_ACTIVE_MCP_SERVERS}); wait for an active MCP call to finish`,
    );
  }
  if (opts.signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }

  const client = new StdioMcpClient({
    poolKey,
    identityKey,
    mcpFolder: folderPath,
    command: resolvedCommand,
    args,
    cwd,
    env,
    onDispose: (disposed) => {
      if (stdioPool.get(disposed.poolKey) === disposed) {
        stdioPool.delete(disposed.poolKey);
      }
      allTrackedClients.delete(disposed);
      stopIdleReaperIfEmpty();
    },
  });
  stdioPool.set(poolKey, client);
  allTrackedClients.add(client);
  ensureIdleReaper();
  return client;
}

function validateHttpEndpoint(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new McpValidationError("invalid_manifest", `invalid MCP HTTP url: ${JSON.stringify(rawUrl)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new McpValidationError(
      "invalid_manifest",
      `MCP HTTP url must use http: or https:, got ${JSON.stringify(parsed.protocol)}`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new McpValidationError("invalid_manifest", "MCP HTTP url must not contain embedded credentials");
  }
  if (isBlockedMcpMetadataHost(parsed.hostname)) {
    throw new McpValidationError(
      "invalid_manifest",
      `MCP HTTP url must not target link-local or cloud metadata hosts: ${JSON.stringify(parsed.hostname)}`,
    );
  }
  return parsed;
}

function sanitizeMcpSessionId(raw: string | null): string | null {
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (trimmed === "" || !MCP_SESSION_ID_RE.test(trimmed)) return null;
  return trimmed;
}

/**
 * Builds outbound HTTP headers using `Headers` (never a plain object where lowercase
 * `content-type` or `mcp-session-id` could shadow or comma-join protocol headers, AUD-V20-L11).
 * Protocol headers are set authoritatively after caller headers.
 */
function buildHttpHeaders(customHeaders: Record<string, string> | undefined, sessionId: string | null): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(customHeaders ?? {})) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_HTTP_HEADERS.has(lower) || lower.startsWith("proxy-")) continue;
    headers.set(key, value);
  }
  headers.set("Content-Type", "application/json");
  headers.set("Accept", "application/json, text/event-stream");
  if (sessionId) headers.set("Mcp-Session-Id", sessionId);
  return headers;
}

/** Races one `reader.read()` against the shared AbortSignal and deadline so stalled bodies cannot hang (AUD-V20-M10). */
async function readChunkWithSignal(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  signal: AbortSignal,
  deadline: number,
  abortError: () => Error,
): Promise<Awaited<ReturnType<ReadableStreamDefaultReader<Uint8Array>["read"]>>> {
  if (signal.aborted || Date.now() >= deadline) {
    void reader.cancel().catch(() => {});
    throw abortError();
  }
  let onAbort: (() => void) | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const abortPromise = new Promise<never>((_resolve, reject) => {
    onAbort = () => {
      reject(abortError());
      void reader.cancel().catch(() => {});
    };
    signal.addEventListener("abort", onAbort, { once: true });
    timer = setTimeout(() => {
      reject(abortError());
      void reader.cancel().catch(() => {});
    }, Math.max(1, deadline - Date.now()));
  });
  try {
    const result = await Promise.race([reader.read(), abortPromise]);
    if (result.done && (signal.aborted || Date.now() >= deadline)) {
      throw abortError();
    }
    return result;
  } catch (err) {
    if (signal.aborted || Date.now() >= deadline) {
      throw abortError();
    }
    throw err;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

async function readBoundedResponseText(
  res: Response,
  limitBytes: number,
  signal: AbortSignal,
  deadline: number,
  abortError: () => Error,
): Promise<string> {
  const lengthHeader = res.headers.get("content-length");
  if (lengthHeader !== null) {
    const declared = Number(lengthHeader);
    if (Number.isFinite(declared) && declared > limitBytes) {
      try {
        await res.body?.cancel();
      } catch {
        // Ignore cancel errors.
      }
      throw new Error(`MCP HTTP response exceeded maximum size of ${limitBytes} bytes`);
    }
  }
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await readChunkWithSignal(reader, signal, deadline, abortError);
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > limitBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancel errors.
        }
        throw new Error(`MCP HTTP response exceeded maximum size of ${limitBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Already released.
    }
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

function extractMatchingJsonRpc(parsed: unknown, expectedId: number): JsonRpcMessage | null {
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (typeof item === "object" && item !== null && (item as JsonRpcMessage).id === expectedId) {
        return item as JsonRpcMessage;
      }
    }
    return null;
  }
  if (typeof parsed === "object" && parsed !== null) {
    const msg = parsed as JsonRpcMessage;
    if (msg.id === expectedId) return msg;
  }
  return null;
}

function parseSseEventBlock(block: string, expectedId: number): JsonRpcMessage | null {
  const dataLines: string[] = [];
  for (const rawLine of block.split("\n")) {
    if (rawLine.startsWith("data:")) {
      const payload = rawLine.startsWith("data: ") ? rawLine.slice(6) : rawLine.slice(5);
      dataLines.push(payload);
    }
  }
  if (dataLines.length === 0) return null;
  const joined = dataLines.join("\n").trim();
  if (joined === "" || joined === "[DONE]") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(joined);
  } catch {
    return null;
  }
  return extractMatchingJsonRpc(parsed, expectedId);
}

/**
 * Incrementally parses a Streamable HTTP `text/event-stream` response chunk-by-chunk under the
 * unified deadline/signal and cancels the reader the instant the JSON-RPC response matching
 * `expectedId` arrives, never buffering an open SSE stream until EOF (AUD-V20-M10).
 */
async function readIncrementalSseJsonRpc(
  res: Response,
  expectedId: number,
  limitBytes: number,
  signal: AbortSignal,
  deadline: number,
  abortError: () => Error,
): Promise<JsonRpcMessage> {
  if (!res.body) {
    throw new Error("MCP HTTP SSE response body was empty");
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let total = 0;
  let buffer = "";
  let pendingCR = false;

  const appendNormalized = (chunk: string): void => {
    let text = chunk;
    if (pendingCR) {
      pendingCR = false;
      text = text.startsWith("\n") ? "\n" + text.slice(1) : "\n" + text;
    }
    if (text.endsWith("\r")) {
      pendingCR = true;
      text = text.slice(0, -1);
    }
    buffer += text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  };

  try {
    for (;;) {
      const { done, value } = await readChunkWithSignal(reader, signal, deadline, abortError);
      if (done) {
        appendNormalized(decoder.decode());
        if (pendingCR) {
          buffer += "\n";
          pendingCR = false;
        }
        break;
      }
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > limitBytes) {
        try {
          await reader.cancel();
        } catch {
          // Ignore cancel errors.
        }
        throw new Error(`MCP HTTP response exceeded maximum size of ${limitBytes} bytes`);
      }
      appendNormalized(decoder.decode(value, { stream: true }));

      let boundary: number;
      while ((boundary = buffer.indexOf("\n\n")) !== -1) {
        const block = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        const match = parseSseEventBlock(block, expectedId);
        if (match) {
          try {
            await reader.cancel();
          } catch {
            // Ignore cancel errors once response is already parsed.
          }
          return match;
        }
      }
    }

    if (buffer.trim() !== "") {
      const trailing = parseSseEventBlock(buffer, expectedId);
      if (trailing) return trailing;
    }
    throw new Error("MCP HTTP SSE response did not contain a matching JSON-RPC message");
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Already released.
    }
  }
}

async function readHttpJsonRpcResponse(
  res: Response,
  expectedId: number,
  limitBytes: number,
  signal: AbortSignal,
  deadline: number,
  abortError: () => Error,
): Promise<JsonRpcMessage> {
  const ct = (res.headers.get("content-type") ?? "").toLowerCase();
  if (ct.includes("text/event-stream")) {
    return readIncrementalSseJsonRpc(res, expectedId, limitBytes, signal, deadline, abortError);
  }
  const bodyText = await readBoundedResponseText(res, limitBytes, signal, deadline, abortError);
  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyText);
  } catch (err) {
    throw new Error(`MCP HTTP response is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  const match = extractMatchingJsonRpc(parsed, expectedId);
  if (match) return match;
  if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
    const msg = parsed as JsonRpcMessage;
    if (msg.result !== undefined || msg.error !== undefined) return msg;
  }
  throw new Error("MCP HTTP response did not contain a valid JSON-RPC message");
}

async function fetchWithSharedSignal(
  url: string,
  init: RequestInit,
  signal: AbortSignal,
  deadline: number,
  abortError: () => Error,
): Promise<Response> {
  if (signal.aborted || Date.now() >= deadline) {
    throw abortError();
  }
  try {
    return await fetch(url, {
      ...init,
      redirect: "error",
      signal,
    });
  } catch (err) {
    if (signal.aborted || Date.now() >= deadline) {
      throw abortError();
    }
    throw err;
  }
}

async function runHttpMcpCall(
  manifest: McpManifest,
  method: "tools/list" | "tools/call",
  params: Record<string, unknown>,
  timeoutMs: number,
  externalSignal?: AbortSignal,
): Promise<unknown> {
  const endpoint = validateHttpEndpoint(manifest.url ?? "");
  const url = endpoint.toString();
  const deadline = Date.now() + timeoutMs;
  let sessionId: string | null = null;

  // One shared AbortController + deadline timer covering BOTH fetch headers AND body reading
  // across the whole Streamable HTTP call lifecycle; cleared only in finally (AUD-V20-M10).
  const controller = new AbortController();
  let timedOut = false;
  let externallyAborted = false;
  const onExternalAbort = (): void => {
    externallyAborted = true;
    controller.abort();
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      throw new Error("MCP HTTP request aborted: connection closed");
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, Math.max(1, timeoutMs));
  const abortError = (): Error =>
    externallyAborted && !timedOut
      ? new Error("MCP HTTP request aborted: connection closed")
      : new Error("MCP HTTP request timed out");

  try {
    // 1. Initialize Streamable HTTP session.
    const initRes = await fetchWithSharedSignal(
      url,
      {
        method: "POST",
        headers: buildHttpHeaders(manifest.headers, null),
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: CLIENT_INFO,
          },
        }),
      },
      controller.signal,
      deadline,
      abortError,
    );
    if (!initRes.ok) {
      const errText = await readBoundedResponseText(initRes, Math.min(MAX_MCP_RESPONSE_BYTES, 16 * 1024), controller.signal, deadline, abortError);
      throw new Error(`MCP HTTP initialize failed (HTTP ${initRes.status}): ${errText.slice(0, 300)}`);
    }
    sessionId = sanitizeMcpSessionId(initRes.headers.get("mcp-session-id"));
    const initRpc = await readHttpJsonRpcResponse(initRes, 1, MAX_MCP_RESPONSE_BYTES, controller.signal, deadline, abortError);
    if (initRpc.error !== undefined) {
      const code = typeof initRpc.error.code === "number" ? initRpc.error.code : -32000;
      const message = typeof initRpc.error.message === "string" ? initRpc.error.message : "unknown MCP error";
      throw new Error(`MCP HTTP initialize failed (code ${code}): ${message}`);
    }

    // 2. Best-effort notifications/initialized (202/204/empty body are all valid).
    try {
      const notifyRes = await fetchWithSharedSignal(
        url,
        {
          method: "POST",
          headers: buildHttpHeaders(manifest.headers, sessionId),
          body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        },
        controller.signal,
        deadline,
        abortError,
      );
      try {
        await notifyRes.body?.cancel();
      } catch {
        // Ignore cancel errors.
      }
    } catch (err) {
      if (controller.signal.aborted || Date.now() >= deadline) throw err;
      // Non-timeout notification failures are ignored so minimal stateless servers keep working.
    }

    // 3. Send actual tools/list or tools/call request.
    const callRes = await fetchWithSharedSignal(
      url,
      {
        method: "POST",
        headers: buildHttpHeaders(manifest.headers, sessionId),
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method, params }),
      },
      controller.signal,
      deadline,
      abortError,
    );
    if (!callRes.ok) {
      const errText = await readBoundedResponseText(callRes, Math.min(MAX_MCP_RESPONSE_BYTES, 16 * 1024), controller.signal, deadline, abortError);
      throw new Error(`MCP HTTP ${method} failed (HTTP ${callRes.status}): ${errText.slice(0, 300)}`);
    }
    const callRpc = await readHttpJsonRpcResponse(callRes, 2, MAX_MCP_RESPONSE_BYTES, controller.signal, deadline, abortError);
    if (callRpc.error !== undefined) {
      const code = typeof callRpc.error.code === "number" ? callRpc.error.code : -32000;
      const message = typeof callRpc.error.message === "string" ? callRpc.error.message : "unknown MCP error";
      throw new Error(`MCP ${method} failed (code ${code}): ${message}`);
    }
    return callRpc.result;
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onExternalAbort);
    // Politely close stateful HTTP sessions if the server issued a valid Mcp-Session-Id.
    if (sessionId && !externalSignal?.aborted) {
      const cleanupController = new AbortController();
      const cleanupMs = Math.min(500, Math.max(100, deadline - Date.now()));
      const cleanupTimer = setTimeout(() => cleanupController.abort(), cleanupMs);
      try {
        const delRes = await fetch(url, {
          method: "DELETE",
          headers: buildHttpHeaders(manifest.headers, sessionId),
          redirect: "error",
          signal: cleanupController.signal,
        });
        try {
          await delRes.body?.cancel();
        } catch {
          // Ignore cancel errors.
        }
      } catch {
        // Cleanup is strictly best-effort.
      } finally {
        clearTimeout(cleanupTimer);
      }
    }
  }
}

function parseToolsList(raw: unknown): McpToolInfo[] {
  const record = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const list = Array.isArray(record.tools) ? record.tools : [];
  const tools: McpToolInfo[] = [];
  for (const item of list) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const obj = item as Record<string, unknown>;
    if (typeof obj.name !== "string" || obj.name.trim() === "") continue;
    const info: McpToolInfo = { name: obj.name };
    if (typeof obj.description === "string") info.description = obj.description;
    if (typeof obj.inputSchema === "object" && obj.inputSchema !== null && !Array.isArray(obj.inputSchema)) {
      info.inputSchema = obj.inputSchema as Record<string, unknown>;
    }
    tools.push(info);
  }
  return tools;
}

function parseToolCallResult(raw: unknown, durationMs: number, stderr?: string): McpToolCallResult {
  const record = typeof raw === "object" && raw !== null && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const isError = record.isError === true;
  const content = Array.isArray(record.content) ? record.content : [];
  return {
    ok: !isError,
    ...(isError ? { isError: true } : {}),
    content,
    ...(record.structuredContent !== undefined ? { structuredContent: record.structuredContent } : {}),
    durationMs,
    ...(stderr ? { stderr } : {}),
  };
}

export async function listMcpTools(params: McpToolsListParams, signal?: AbortSignal): Promise<McpToolsListResult> {
  if (signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }
  const startedAt = performance.now();
  const config = requireConfig(params?.config);
  const ownerId = requireOwnerId(params?.ownerId);
  const scope = requireScope(params?.scope);
  const slug = validateMcpName(params?.name);

  const target = await resolveExecutionTarget({
    config,
    scope,
    name: slug,
    directory: params.directory,
    bundle: params.bundle,
    expectedContentHash: params.expectedContentHash,
  });
  if (signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }
  const timeoutMs = resolveTimeoutMs(params.timeoutMs, target.manifest.timeoutMs);

  let rawResult: unknown;
  if (target.manifest.transport === "http") {
    rawResult = await runHttpMcpCall(target.manifest, "tools/list", {}, timeoutMs, signal);
  } else {
    const client = acquireStdioClient({ ownerId, scope, slug, target, config, signal });
    const response = await client.call("tools/list", {}, timeoutMs, signal);
    rawResult = response.result;
  }

  return {
    tools: parseToolsList(rawResult),
    durationMs: Math.round(performance.now() - startedAt),
  };
}

export async function callMcpTool(params: McpToolsCallParams, signal?: AbortSignal): Promise<McpToolCallResult> {
  if (signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }
  const startedAt = performance.now();
  const config = requireConfig(params?.config);
  const ownerId = requireOwnerId(params?.ownerId);
  const scope = requireScope(params?.scope);
  const slug = validateMcpName(params?.name);
  const toolName = typeof params?.toolName === "string" ? params.toolName.trim() : "";
  if (toolName === "") throw new Error("mcp.tools.call requires a non-empty toolName");
  const toolArgs =
    params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
      ? params.arguments
      : {};

  const target = await resolveExecutionTarget({
    config,
    scope,
    name: slug,
    directory: params.directory,
    bundle: params.bundle,
    expectedContentHash: params.expectedContentHash,
  });
  if (signal?.aborted) {
    throw new Error("MCP execution aborted: connection closed");
  }
  const timeoutMs = resolveTimeoutMs(params.timeoutMs, target.manifest.timeoutMs);

  if (target.manifest.transport === "http") {
    const rawResult = await runHttpMcpCall(
      target.manifest,
      "tools/call",
      { name: toolName, arguments: toolArgs },
      timeoutMs,
      signal,
    );
    return parseToolCallResult(rawResult, Math.round(performance.now() - startedAt));
  }

  const client = acquireStdioClient({ ownerId, scope, slug, target, config, signal });
  const response = await client.call("tools/call", { name: toolName, arguments: toolArgs }, timeoutMs, signal);
  return parseToolCallResult(response.result, Math.round(performance.now() - startedAt), response.stderr);
}

/**
 * Kills every pooled or in-flight stdio MCP server via killTree (with reaped-PID guard), clears
 * the idle reaper timer, and wipes the entire per-process temp cache directory (Invariant 2,
 * AUD-V20-M11).
 */
export async function killAllMcpServers(): Promise<void> {
  await evictAllMcpServers();

  const rootToRemove = processCacheRoot;
  processCacheRoot = null;
  if (!rootToRemove) return;

  try {
    const canonicalTmp = resolveRealPath(os.tmpdir());
    const info = lstatOrNull(rootToRemove);
    if (!info || info.isSymbolicLink() || !info.isDirectory()) return;
    const canonicalRoot = resolveRealPath(rootToRemove);
    if (canonicalRoot === canonicalTmp || !isPathInside(canonicalRoot, canonicalTmp)) return;
    rmSync(canonicalRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch {
    // Best-effort cache cleanup on shutdown/disconnect.
  }
}

/** Number of currently pooled live stdio MCP servers (for diagnostics and tests). */
export function activeMcpServerCount(): number {
  sweepIdleClients();
  return stdioPool.size;
}
