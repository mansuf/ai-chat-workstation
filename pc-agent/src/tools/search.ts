/** Bun.Glob based file search, clamped to the active folder. */
import { existsSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isPathInside, resolveScopedPath } from "@ai-chat-workstation/shared";
import type { GrepMatch, GrepRequest } from "./grep-match.ts";
import type { Scope } from "./scope.ts";

const DEFAULT_MAX_RESULTS = 200;
const MAX_GLOB_RESULTS = 5000;
const MAX_GREP_FILE_BYTES = 2 * 1024 * 1024;
const MAX_SCANNED_FILES = 5000;
/** Wall-clock ceiling for one grep: a catastrophic pattern is cut off instead of hanging the agent. */
const GREP_TIME_BUDGET_MS = 5_000;
/** Per-file ceiling inside the worker, so one bad file cannot eat the whole budget. */
const GREP_FILE_BUDGET_MS = 250;
const SKIPPED_DIRS = new Set(["node_modules", ".git"]);
/** Globs walk everything except the repository metadata; node_modules stays visible to them. */
const GLOB_SKIPPED_DIRS = new Set([".git"]);
const DRIVE_ROOTED = /^[A-Za-z]:/;
const UNC_OR_SEPARATOR = /^[\\/]/;

/**
 * Dotfiles that are configuration stay visible (.gitignore, .github/**, .env.example); the ones that
 * hold a credential stay hidden (AUD-M18a).
 */
const SECRET_FILES = new Set([
  ".env",
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".git-credentials",
  ".dockercfg",
  ".htpasswd",
  "credentials.md",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
]);
const SECRET_DIRS = new Set([".ssh", ".aws", ".gnupg", ".docker"]);
const ENV_EXAMPLES = new Set([".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"]);

function isSecretName(name: string): boolean {
  const lower = name.toLowerCase();
  if (SECRET_FILES.has(lower) || SECRET_DIRS.has(lower)) return true;
  if (ENV_EXAMPLES.has(lower)) return false;
  return lower.startsWith(".env.");
}

/** A path segment that must not be walked: the repository metadata and (when enabled) credential files. */
function isSkippedSegment(
  segment: string,
  skipDirs: ReadonlySet<string>,
  secretFileFilterEnabled = true,
): boolean {
  const dirMatch = process.platform === "win32" ? skipDirs.has(segment.toLowerCase()) : skipDirs.has(segment);
  return dirMatch || (secretFileFilterEnabled && isSecretName(segment));
}

/**
 * True when any segment from baseRoot to `resolvedPath` is skipped (repo metadata or secret
 * dir/file). Checking `path.relative(baseRoot, resolvedPath)` closes both direct entry into a
 * secret directory (e.g. `cwd: ".aws"`, `path: ".ssh/config"`) and in-scope symlinks whose visible
 * name looks benign (`alias.txt -> .env`), because `resolvedPath` is canonicalised (AUD-V15-M13).
 *
 * When directoryScopeEnabled or symlinkGuardEnabled is disabled, `resolvedPath` may legitimately
 * live outside `baseRoot`; in that case only its path segments are checked against `isSkippedSegment`
 * instead of treating outside-baseRoot as skipped.
 */
function hasSkippedPathSegment(
  baseRoot: string | null,
  resolvedPath: string,
  skipDirs: ReadonlySet<string>,
  secretFileFilterEnabled = true,
  strictContainment = true,
): boolean {
  if (baseRoot !== null) {
    const rel = path.relative(baseRoot, resolvedPath);
    if (rel === "") return false;
    if (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) {
      return rel.split(/[\\/]/).some((segment) => segment !== "" && isSkippedSegment(segment, skipDirs, secretFileFilterEnabled));
    }
    if (strictContainment) return true;
  }
  return resolvedPath.split(/[\\/]/).some((segment) => segment !== "" && isSkippedSegment(segment, skipDirs, secretFileFilterEnabled));
}

function clampMaxResults(value: number | undefined, ceiling: number): number {
  if (value === undefined || !Number.isFinite(value) || value <= 0) return Math.min(DEFAULT_MAX_RESULTS, ceiling);
  return Math.min(Math.floor(value), ceiling);
}

/**
 * A pattern is only ever interpreted relative to the scoped cwd (GWA-M1): Bun.Glob honours
 * absolute patterns, so anything drive-rooted, UNC, separator-rooted or tilde-rooted is refused
 * before the scan rather than after it.
 */
function assertPatternInsideRoot(pattern: string): void {
  if (typeof pattern !== "string" || pattern.trim() === "") throw new Error("glob pattern must not be empty");
  if (pattern.includes("\u0000")) throw new Error("glob pattern must not contain a NUL byte");
  if (pattern.startsWith("~")) throw new Error("glob pattern must be relative to the scoped directory");
  if (path.isAbsolute(pattern) || DRIVE_ROOTED.test(pattern) || UNC_OR_SEPARATOR.test(pattern)) {
    throw new Error("glob pattern must be relative to the scoped directory");
  }
  if (pattern.split(/[\\/]/).includes("..")) throw new Error("glob pattern must not contain '..' segments");
}

/** Re-proves a scan result against the scope; a symlinked directory can otherwise leak a path. */
function scoped(absolute: string, scope: Scope): string | null {
  try {
    return resolveScopedPath(absolute, scope);
  } catch {
    return null;
  }
}

function isCompiledBunFsUrl(url: string): boolean {
  return url.includes("/$bunfs/") || url.includes("/~BUN/");
}

/**
 * Resolves the grep worker beside either the bundled standalone entrypoint (`./grep-worker.js`),
 * a compiled Bun standalone executable (`dirname(process.execPath)/grep-worker.js`), or the
 * monorepo TypeScript source (`./grep-worker.ts`). Fails closed when missing so a broken build
 * can never silently execute untrusted regexes on the main thread (AUD-V15-H08).
 */
export function resolveGrepWorkerUrl(baseUrl: string = import.meta.url): string {
  const preferJs = baseUrl.endsWith(".js") || baseUrl.endsWith(".mjs") || isCompiledBunFsUrl(baseUrl);
  const relativeCandidates = preferJs
    ? ["./grep-worker.js", "./grep-worker.ts"]
    : ["./grep-worker.ts", "./grep-worker.js"];
  for (const rel of relativeCandidates) {
    try {
      const candidate = new URL(rel, baseUrl);
      if (existsSync(fileURLToPath(candidate))) return candidate.href;
    } catch {
      // Try the next candidate.
    }
  }
  if (isCompiledBunFsUrl(baseUrl)) {
    const execSibling = path.join(path.dirname(process.execPath), "grep-worker.js");
    if (existsSync(execSibling)) return pathToFileURL(execSibling).href;
  }
  throw new Error("grep worker module not found next to " + baseUrl);
}

export function globFiles(opts: {
  scope: Scope;
  pattern: string;
  cwd?: string;
  maxResults?: number;
  secretFileFilterEnabled?: boolean;
}): {
  cwd: string;
  matches: string[];
} {
  assertPatternInsideRoot(opts.pattern);
  const secretFilter = opts.secretFileFilterEnabled !== false;
  const strictContainment = opts.scope.directoryScopeEnabled !== false && opts.scope.symlinkGuardEnabled !== false;
  const activeRoot =
    typeof opts.scope.activeFolder === "string" && opts.scope.activeFolder.trim() !== ""
      ? resolveScopedPath(".", opts.scope)
      : null;
  const cwd = resolveScopedPath(opts.cwd && opts.cwd.trim() !== "" ? opts.cwd : ".", opts.scope);
  if (hasSkippedPathSegment(activeRoot, cwd, GLOB_SKIPPED_DIRS, secretFilter, strictContainment)) {
    return { cwd, matches: [] };
  }
  if (!statSync(cwd).isDirectory()) throw new Error("not a directory: " + (opts.cwd ?? "."));
  const limit = clampMaxResults(opts.maxResults, MAX_GLOB_RESULTS);

  const matches: string[] = [];
  const glob = new Bun.Glob(opts.pattern);
  // dot: true is what makes .github/**, .gitignore and .env.example findable; the secret names are
  // filtered out one by one (when secretFileFilterEnabled is true) instead of hiding every dotfile.
  for (const relative of glob.scanSync({ cwd, onlyFiles: true, dot: true })) {
    if (matches.length >= limit) break;
    if (relative.split(/[\\/]/).some((segment) => isSkippedSegment(segment, GLOB_SKIPPED_DIRS, secretFilter))) continue;
    const proven = scoped(path.isAbsolute(relative) ? path.resolve(relative) : path.resolve(cwd, relative), opts.scope);
    if (proven === null) continue;
    if (hasSkippedPathSegment(activeRoot, proven, GLOB_SKIPPED_DIRS, secretFilter, strictContainment)) continue;
    const displayPath =
      strictContainment || isPathInside(proven, cwd)
        ? path.relative(cwd, proven).split(path.sep).join("/")
        : relative.split(/[\\/]/).join("/");
    matches.push(displayPath);
  }
  return { cwd, matches };
}

/**
 * Runs the match loop in an isolated worker so the deadline and sandbox abort signal can interrupt
 * a regex that backtracks catastrophically. Fails closed if the worker cannot start or crashes:
 * untrusted regexes must never fall back to the main thread (AUD-V15-H08).
 */
async function runMatch(request: GrepRequest, signal?: AbortSignal): Promise<GrepMatch[]> {
  if (signal?.aborted) throw new Error("grep aborted");
  if (request.files.length === 0) return [];

  const workerUrl = resolveGrepWorkerUrl();
  let worker: Worker;
  try {
    worker = new Worker(workerUrl);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error("grep worker failed to start: " + message);
  }

  return new Promise<GrepMatch[]>((resolve, reject) => {
    let best: GrepMatch[] = [];
    let settled = false;

    const cleanup = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      worker.terminate();
    };

    const finish = (): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(best);
    };

    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };

    const onAbort = (): void => {
      fail(new Error("grep aborted"));
    };

    const timer = setTimeout(finish, GREP_TIME_BUDGET_MS);
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) {
      onAbort();
      return;
    }

    worker.onmessage = (event: MessageEvent) => {
      const data = event.data as { matches?: GrepMatch[]; done?: boolean } | null;
      if (Array.isArray(data?.matches)) best = data.matches;
      if (data?.done === true) finish();
    };
    worker.onerror = (event: ErrorEvent) => {
      const detail = event?.message ? ": " + event.message : "";
      fail(new Error("grep worker failed" + detail));
    };
    worker.onmessageerror = () => {
      fail(new Error("grep worker message error"));
    };

    try {
      worker.postMessage(request);
    } catch (err) {
      fail(err instanceof Error ? err : new Error(String(err)));
    }
  });
}

export async function grepFiles(opts: {
  scope: Scope;
  pattern: string;
  path?: string;
  glob?: string;
  caseSensitive?: boolean;
  maxResults?: number;
  secretFileFilterEnabled?: boolean;
  signal?: AbortSignal;
}): Promise<{ matches: GrepMatch[] }> {
  if (opts.signal?.aborted) throw new Error("grep aborted");
  const secretFilter = opts.secretFileFilterEnabled !== false;
  const strictContainment = opts.scope.directoryScopeEnabled !== false && opts.scope.symlinkGuardEnabled !== false;
  const activeRoot =
    typeof opts.scope.activeFolder === "string" && opts.scope.activeFolder.trim() !== ""
      ? resolveScopedPath(".", opts.scope)
      : null;
  const searchPath = resolveScopedPath(opts.path && opts.path.trim() !== "" ? opts.path : ".", opts.scope);
  const limit = clampMaxResults(opts.maxResults, MAX_GLOB_RESULTS);
  // Constructing the RegExp is the validation: an unparsable pattern throws before any file is read.
  new RegExp(opts.pattern, opts.caseSensitive === true ? "" : "i");
  const globPattern = opts.glob && opts.glob.trim() !== "" ? opts.glob : "**/*";
  assertPatternInsideRoot(globPattern);

  if (hasSkippedPathSegment(activeRoot, searchPath, SKIPPED_DIRS, secretFilter, strictContainment)) {
    return { matches: [] };
  }

  const candidates: string[] = [];
  if (statSync(searchPath).isFile()) {
    candidates.push(searchPath);
  } else {
    const glob = new Bun.Glob(globPattern);
    for (const relative of glob.scanSync({ cwd: searchPath, onlyFiles: true, dot: true })) {
      if (candidates.length >= MAX_SCANNED_FILES) break;
      if (relative.split(/[\\/]/).some((segment) => isSkippedSegment(segment, SKIPPED_DIRS, secretFilter))) continue;
      candidates.push(path.isAbsolute(relative) ? path.resolve(relative) : path.resolve(searchPath, relative));
    }
  }

  const files: string[] = [];
  for (const candidate of candidates) {
    const file = scoped(candidate, opts.scope);
    if (file === null) continue;
    if (hasSkippedPathSegment(activeRoot, file, SKIPPED_DIRS, secretFilter, strictContainment)) continue;
    files.push(file);
  }

  const matches = await runMatch(
    {
      pattern: opts.pattern,
      caseSensitive: opts.caseSensitive === true,
      files,
      limit,
      maxFileBytes: MAX_GREP_FILE_BYTES,
      fileBudgetMs: GREP_FILE_BUDGET_MS,
    },
    opts.signal,
  );
  return { matches };
}
