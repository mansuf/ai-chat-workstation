/** Background process registry with capped per-stream buffers, soft stops and whole-tree hard kills. */
import { randomUUID } from "node:crypto";
import { statSync } from "node:fs";
import {
  resolveScopedPath,
  type AdminProcInfo,
  type AdminProcStatusResult,
  type ProcInfo,
  type ProcStatus,
  type ProcStatusResult,
} from "@ai-chat-workstation/shared";
import { assertCommandAllowed, shellCommand, type ResolvedShell } from "../security/shell.ts";
import { childEnv } from "./env.ts";
import type { Scope } from "./scope.ts";

const STREAM_CAP_CHARS = 256 * 1024;

/** Maximum number of tracked entries. Running jobs are never evicted to make room. */
export const MAX_TRACKED_PROCESSES = 32;
/** How long an exited/stopped/killed entry stays readable before pruning. */
export const EXITED_TTL_MS = 5 * 60_000;
/** Grace a soft stop gives SIGTERM before procStop reports the job as still running. Never escalated. */
export const STOP_GRACE_DEFAULT_MS = 3000;
export const STOP_GRACE_MAX_MS = 15_000;

/**
 * Termination signals permitted by `procKill` / `killTree` (AUD-V15-H07). Non-fatal signals like
 * SIGCONT, SIGCHLD or SIGWINCH cannot terminate a detached child and must never be accepted.
 */
export const ALLOWED_KILL_SIGNALS: ReadonlySet<NodeJS.Signals> = new Set<NodeJS.Signals>([
  "SIGKILL",
  "SIGTERM",
  "SIGINT",
  "SIGHUP",
  "SIGQUIT",
]);

/** Validates that a signal is on the strict uppercase termination allowlist; throws otherwise. */
export function assertAllowedKillSignal(signal: unknown): NodeJS.Signals {
  if (typeof signal !== "string" || !ALLOWED_KILL_SIGNALS.has(signal as NodeJS.Signals)) {
    throw new Error(`invalid signal: ${String(signal)} (allowed: ${[...ALLOWED_KILL_SIGNALS].join(", ")})`);
  }
  return signal as NodeJS.Signals;
}

class CappedBuffer {
  private readonly decoder = new TextDecoder();
  private text = "";
  truncated = false;

  append(chunk: Uint8Array): void {
    this.text += this.decoder.decode(chunk, { stream: true });
    if (this.text.length > STREAM_CAP_CHARS) {
      this.text = this.text.slice(this.text.length - STREAM_CAP_CHARS);
      this.truncated = true;
    }
  }

  value(): string {
    return this.text;
  }
}

interface ManagedProcess {
  procId: string;
  /** OAuth client id. Visibility boundary: only the same owner can resolve an id. */
  owner: string;
  pid: number;
  command: string;
  /** Absolute directory the spawn was scope-resolved to; it was allowed at start, not necessarily now. */
  cwd: string;
  startedAt: number;
  endedAt: number | null;
  status: ProcStatus;
  exitCode: number | null;
  /** Signal last sent to the child; "SIGTERM" while a soft stop is inside its grace window. */
  signal: string | null;
  /** Final status to apply in proc.exited if the child exits while status is "stopping". */
  pendingExitStatus: "stopped" | "killed" | null;
  proc: Bun.Subprocess<"pipe", "pipe", "pipe">;
  stdout: CappedBuffer;
  stderr: CappedBuffer;
}

/**
 * "stopping" is alive: the child is still running through its SIGTERM grace window. Evicting,
 * pruning or forgetting it would lose a job that can still be read, stopped or killed, so every
 * alive-vs-finished decision goes through this one predicate.
 */
function isAlive(status: ProcStatus): boolean {
  return status === "running" || status === "stopping";
}

/** True once Bun has reaped the child (exit code or terminating signal), even before proc.exited microtasks run. */
function isReaped(entry: ManagedProcess): boolean {
  return entry.proc.exitCode !== null || entry.proc.signalCode !== null;
}

function isProcessGoneError(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { code?: unknown }).code === "ESRCH";
}

const registry = new Map<string, ManagedProcess>();

async function pump(stream: ReadableStream<Uint8Array>, sink: CappedBuffer): Promise<void> {
  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      if (value) sink.append(value);
    }
  } catch {
    // Stream torn down when the process is killed.
  }
}

/**
 * Hard kill of the whole tree: children are spawned detached, so the Windows job (/T /F) or the
 * POSIX process group is what actually reaches grandchildren of the shell. Only ESRCH (already
 * exited) is ignored; invalid signals and unexpected errors propagate (AUD-V15-H07).
 */
export function killTree(pid: number, signal: NodeJS.Signals = "SIGKILL"): void {
  const validated = assertAllowedKillSignal(signal);
  if (process.platform === "win32") {
    // taskkill has no signal parameter; /F is the only hard kill it offers.
    const cmd = ["taskkill", "/pid", String(pid), "/T", "/F"];
    try {
      Bun.spawnSync({ cmd, env: childEnv(), stdout: "ignore", stderr: "ignore" });
    } catch {
      // Already gone.
    }
    return;
  }
  try {
    process.kill(-pid, validated);
  } catch (groupErr) {
    const code = typeof groupErr === "object" && groupErr !== null ? (groupErr as { code?: unknown }).code : undefined;
    if (code !== "ESRCH" && code !== "EPERM") throw groupErr;
    try {
      process.kill(pid, validated);
    } catch (pidErr) {
      if (!isProcessGoneError(pidErr)) throw pidErr;
    }
  }
}

/**
 * Soft stop: SIGTERM to the whole tree and nothing else. A cooperative child flushes its pipes and
 * cleans up; one that ignores SIGTERM keeps running, for the caller to end with procKill. This
 * helper never escalates — doing so would make procStop's grace window meaningless.
 */
export function softStopTree(pid: number): void {
  try {
    if (process.platform === "win32") {
      // No /F on purpose: /F terminates the tree outright.
      const cmd = ["taskkill", "/pid", String(pid), "/T"];
      Bun.spawnSync({ cmd, env: childEnv(), stdout: "ignore", stderr: "ignore" });
      return;
    }
    try {
      process.kill(-pid, "SIGTERM");
    } catch {
      process.kill(pid, "SIGTERM");
    }
  } catch {
    // Already gone.
  }
}

/**
 * Pure admission policy: who may be evicted, and whether a new spawn fits at all. Only finished
 * entries are ever evicted — silently killing an unrelated running or stopping job to make room is
 * worse than refusing the spawn — and `now` orders the list so entries the TTL prune would have
 * taken come first.
 */
export function planAdmission(
  entries: ReadonlyArray<{ procId: string; status: ProcStatus; startedAt: number }>,
  now: number,
): { evict: string[]; allowed: boolean } {
  if (entries.length < MAX_TRACKED_PROCESSES) return { evict: [], allowed: true };
  const evictable = entries
    .filter((entry) => !isAlive(entry.status))
    .sort((a, b) => {
      const expiredA = now - a.startedAt > EXITED_TTL_MS ? 0 : 1;
      const expiredB = now - b.startedAt > EXITED_TTL_MS ? 0 : 1;
      return expiredA - expiredB || a.startedAt - b.startedAt;
    });
  const evict = evictable.map((entry) => entry.procId);
  return { evict, allowed: entries.length - evict.length < MAX_TRACKED_PROCESSES };
}

/**
 * The single pruning point, called at the top of every registry operation. No setInterval: a timer
 * needs unref/clearInterval at shutdown and keeps the process alive, and lazy pruning plus the
 * spawn cap already bounds memory at 32 x 2 x 256 KB.
 */
export function pruneRegistry(now: number = Date.now()): number {
  let dropped = 0;
  for (const [procId, entry] of registry) {
    if (!isAlive(entry.status) && now - (entry.endedAt ?? entry.startedAt) > EXITED_TTL_MS) {
      registry.delete(procId);
      dropped += 1;
    }
  }
  if (registry.size > MAX_TRACKED_PROCESSES) {
    // Finished entries only: evicting a running or stopping job to enforce the cap would kill work
    // nobody asked to kill, and planAdmission refuses a spawn at the cap instead of doing exactly that.
    const finishedOldestFirst = [...registry.values()]
      .filter((entry) => !isAlive(entry.status))
      .sort((a, b) => a.startedAt - b.startedAt);
    for (const entry of finishedOldestFirst) {
      if (registry.size <= MAX_TRACKED_PROCESSES) break;
      registry.delete(entry.procId);
      dropped += 1;
    }
  }
  return dropped;
}

/** Test/reporting seam. */
export function registrySize(): number {
  return registry.size;
}

export function startBackground(opts: {
  scope: Scope;
  command: string;
  cwd?: string;
  env?: Record<string, string>;
  shell: ResolvedShell;
  blockedPatterns: string[];
  /** When false, blocked-command patterns and shape checks are skipped; defaults to true. */
  blockedCommandsEnabled?: boolean;
  /** When false, caller-supplied loader/toolchain env overrides are allowed (agent credentials stay protected); defaults to true. */
  childEnvSanitizationEnabled?: boolean;
  owner: string;
  /** Sandbox deadline: a job must not outlive the run that started it (GWA-L6). */
  signal?: AbortSignal;
}): { kind: "background"; procId: string; pid: number } {
  if (opts.signal?.aborted) throw new Error("command aborted: connection closed");
  // Same rejection as runBash: procStart must not spawn a bare shell for a blank command while
  // bash({ command: "   " }) refuses it.
  if (typeof opts.command !== "string" || opts.command.trim() === "") throw new Error("command must be a non-empty string");
  if (opts.command.includes("\u0000")) throw new Error("command must not contain a NUL byte");
  if (opts.blockedCommandsEnabled !== false) {
    assertCommandAllowed(opts.command, opts.blockedPatterns);
  }
  const cwd = resolveScopedPath(opts.cwd && opts.cwd.trim() !== "" ? opts.cwd : ".", opts.scope);
  if (!statSync(cwd).isDirectory()) throw new Error(`not a directory: ${opts.cwd}`);
  if (opts.signal?.aborted) throw new Error("command aborted: connection closed");

  pruneRegistry();
  const plan = planAdmission([...registry.values()], Date.now());
  for (const procId of plan.evict) registry.delete(procId);
  if (!plan.allowed) {
    throw new Error(`too many background processes are running (limit ${MAX_TRACKED_PROCESSES}); kill one with procKill first`);
  }

  const spawn = shellCommand(opts.shell, opts.command);
  const proc = Bun.spawn({
    cmd: spawn.cmd,
    windowsVerbatimArguments: spawn.verbatim,
    cwd,
    env: childEnv(opts.env, { sanitize: opts.childEnvSanitizationEnabled !== false }),
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
    detached: process.platform !== "win32",
  });

  const procId = randomUUID();
  const entry: ManagedProcess = {
    procId,
    owner: opts.owner,
    pid: proc.pid,
    command: opts.command,
    cwd,
    startedAt: Date.now(),
    endedAt: null,
    status: "running",
    exitCode: null,
    signal: null,
    pendingExitStatus: null,
    proc,
    stdout: new CappedBuffer(),
    stderr: new CappedBuffer(),
  };
  registry.set(procId, entry);

  const onAbort = (): void => killEntry(entry);
  opts.signal?.addEventListener("abort", onAbort, { once: true });
  if (opts.signal?.aborted) onAbort();

  void pump(proc.stdout, entry.stdout);
  void pump(proc.stderr, entry.stderr);
  void proc.exited.then((code) => {
    opts.signal?.removeEventListener("abort", onAbort);
    entry.exitCode = code;
    entry.endedAt ??= Date.now();
    // Only a natural end becomes "exited". A non-SIGKILL procKill on POSIX leaves the entry in
    // "stopping" with pendingExitStatus = "killed" so it stays alive (eviction-proof, admin-killable
    // and shutdown-cleaned) until the OS confirms exit (AUD-V15-H07); procStop uses "stopped".
    if (entry.status === "running") {
      entry.status = "exited";
    } else if (entry.status === "stopping" && entry.pendingExitStatus !== null) {
      entry.status = entry.pendingExitStatus;
      entry.pendingExitStatus = null;
    }
  });

  return { kind: "background", procId, pid: proc.pid };
}

function isoOf(ms: number | null): string | null {
  return ms === null ? null : new Date(ms).toISOString();
}

/** Milliseconds the child has been alive; frozen once endedAt is set. */
function uptimeOf(entry: ManagedProcess, now: number): number {
  return (entry.endedAt ?? now) - entry.startedAt;
}

function toInfo(entry: ManagedProcess, now: number): ProcInfo {
  return {
    procId: entry.procId,
    pid: entry.pid,
    command: entry.command,
    cwd: entry.cwd,
    status: entry.status,
    exitCode: entry.exitCode,
    signal: entry.signal,
    startedAt: new Date(entry.startedAt).toISOString(),
    endedAt: isoOf(entry.endedAt),
    uptimeMs: uptimeOf(entry, now),
  };
}

function toAdminInfo(entry: ManagedProcess, now: number): AdminProcInfo {
  return { ...toInfo(entry, now), ownerId: entry.owner };
}

/** One selection rule for both listings: no owner is the agent-level view, the sandbox always scopes. */
function visibleEntries(owner?: string): ManagedProcess[] {
  pruneRegistry();
  return [...registry.values()].filter((entry) => owner === undefined || entry.owner === owner);
}

/** No owner means the agent-level view (the relay's proc.list RPC); the sandbox always scopes. */
export function listProcesses(owner?: string): ProcInfo[] {
  const now = Date.now();
  return visibleEntries(owner).map((entry) => toInfo(entry, now));
}

/** Admin path: every owner, annotated. The relay's RPC calls this; no sandbox tool ever sees it. */
export function listProcessesWithOwner(owner?: string): AdminProcInfo[] {
  const now = Date.now();
  return visibleEntries(owner).map((entry) => toAdminInfo(entry, now));
}

function tailOf(text: string, tailLines: number | undefined): string {
  if (tailLines === undefined || !Number.isFinite(tailLines) || tailLines <= 0) return text;
  const lines = text.split("\n");
  return lines.slice(-Math.floor(tailLines)).join("\n");
}

/**
 * The only accessor. A foreign entry and a missing entry are indistinguishable on purpose: an id
 * from another connector must answer exactly like an id that never existed.
 */
function lookup(procId: string, owner: string): ManagedProcess {
  const entry = registry.get(procId);
  if (!entry || entry.owner !== owner) throw new Error(`unknown process: ${procId}`);
  return entry;
}

/** Admin path has no visibility boundary, so a missing id is the only failure — and it reads the same. */
function entryById(procId: string): ManagedProcess {
  const entry = registry.get(procId);
  if (!entry) throw new Error(`unknown process: ${procId}`);
  return entry;
}

export function readProcessOutput(opts: { procId: string; owner: string; tailLines?: number }): {
  procId: string;
  status: ProcStatus;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  endedAt: string | null;
  uptimeMs: number;
} {
  pruneRegistry();
  const entry = lookup(opts.procId, opts.owner);
  return {
    procId: entry.procId,
    status: entry.status,
    exitCode: entry.exitCode,
    stdout: tailOf(entry.stdout.value(), opts.tailLines),
    stderr: tailOf(entry.stderr.value(), opts.tailLines),
    stdoutTruncated: entry.stdout.truncated,
    stderrTruncated: entry.stderr.truncated,
    endedAt: isoOf(entry.endedAt),
    uptimeMs: uptimeOf(entry, Date.now()),
  };
}

function toStatusResult(entry: ManagedProcess, tailLines: number | undefined): ProcStatusResult {
  return {
    procId: entry.procId,
    pid: entry.pid,
    command: entry.command,
    cwd: entry.cwd,
    status: entry.status,
    exitCode: entry.exitCode,
    signal: entry.signal,
    startedAt: new Date(entry.startedAt).toISOString(),
    endedAt: isoOf(entry.endedAt),
    uptimeMs: uptimeOf(entry, Date.now()),
    stdout: tailOf(entry.stdout.value(), tailLines),
    stderr: tailOf(entry.stderr.value(), tailLines),
    stdoutTruncated: entry.stdout.truncated,
    stderrTruncated: entry.stderr.truncated,
  };
}

/** One call, every lifecycle fact: identity, state, exit metadata and the captured output tail. */
export function getProcessStatus(opts: { procId: string; owner: string; tailLines?: number }): ProcStatusResult {
  pruneRegistry();
  return toStatusResult(lookup(opts.procId, opts.owner), opts.tailLines);
}

/** Admin path: the same snapshot for an id with no owner filter, plus the owner it actually has. */
export function getProcessStatusAdmin(procId: string, tailLines?: number): AdminProcStatusResult {
  pruneRegistry();
  const entry = entryById(procId);
  return { ...toStatusResult(entry, tailLines), ownerId: entry.owner };
}

export async function writeProcessInput(opts: {
  procId: string;
  owner: string;
  input: string;
}): Promise<{ procId: string; written: number }> {
  pruneRegistry();
  const entry = lookup(opts.procId, opts.owner);
  const sink = entry.proc.stdin;
  if (!sink) throw new Error(`process is not accepting input: ${opts.procId}`);
  sink.write(opts.input);
  await sink.flush();
  return { procId: entry.procId, written: Buffer.byteLength(opts.input, "utf8") };
}

/** `graceMs` is caller input: non-finite falls back to the default, everything else is clamped. */
function clampStopGrace(graceMs: number | undefined): number {
  if (graceMs === undefined || !Number.isFinite(graceMs)) return STOP_GRACE_DEFAULT_MS;
  return Math.min(Math.max(Math.floor(graceMs), 0), STOP_GRACE_MAX_MS);
}

/**
 * True when the child exits inside the grace window. The timer is always cleared and neither branch
 * of the race can reject — Bun's `exited` resolves with the exit code, and a torn-down subprocess
 * still ends the wait — so a soft stop cannot leave a dangling timer or an unhandled rejection.
 */
async function waitForExit(entry: ManagedProcess, graceMs: number): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), graceMs);
  });
  const exited = entry.proc.exited.then(
    () => true,
    () => true,
  );
  try {
    return await Promise.race([exited, expired]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

type StopOutcome = {
  procId: string;
  stopped: boolean;
  stillRunning: boolean;
  status: ProcStatus;
  exitCode: number | null;
};

/**
 * Soft stop, then wait out the grace window. Never escalates: a job that survives SIGTERM goes back
 * to "running" so a later procStop or procKill is legal, and the caller decides. One body for the
 * owner-scoped and the admin caller; only the lookup differs.
 */
async function stopEntry(entry: ManagedProcess, graceMs?: number): Promise<StopOutcome> {
  // AUD-C07 / AUD-V15-H07 reaped-PID guard: a finished entry answers without signalling. Checking
  // both exitCode and signalCode closes the microtask gap between OS reap and proc.exited.
  if (!isAlive(entry.status) || isReaped(entry)) {
    return {
      procId: entry.procId,
      stopped: false,
      stillRunning: false,
      status: entry.status,
      exitCode: entry.exitCode,
    };
  }
  if (entry.status === "running") {
    entry.status = "stopping";
    entry.signal = "SIGTERM";
    entry.pendingExitStatus = "stopped";
    softStopTree(entry.pid);
  }
  // Already "stopping" here: an earlier procStop is inside its grace window, so signalling again
  // would only repeat a SIGTERM the child already received (a second one can restart its own
  // shutdown handler and stretch the window). Wait out the same window instead.
  if (await waitForExit(entry, clampStopGrace(graceMs))) {
    entry.endedAt ??= Date.now();
    // Never clobber "killed": a procKill that landed inside the window owns the final state.
    if (isAlive(entry.status)) {
      entry.status = entry.pendingExitStatus ?? "stopped";
      entry.pendingExitStatus = null;
    }
    return {
      procId: entry.procId,
      stopped: true,
      stillRunning: false,
      status: entry.status,
      exitCode: entry.exitCode,
    };
  }

  // Survived SIGTERM, so it is running again and a later procStop/procKill is legal. Only the state
  // this call owns is restored; a procKill that landed inside the window keeps its own state.
  if (entry.status === "stopping" && entry.pendingExitStatus === "stopped") {
    entry.status = "running";
    entry.signal = null;
    entry.pendingExitStatus = null;
  }
  return { procId: entry.procId, stopped: false, stillRunning: true, status: entry.status, exitCode: null };
}

export async function stopProcess(opts: {
  procId: string;
  owner: string;
  graceMs?: number;
}): Promise<{ procId: string; stopped: boolean; stillRunning: boolean; status: ProcStatus; exitCode: number | null }> {
  pruneRegistry();
  return stopEntry(lookup(opts.procId, opts.owner), opts.graceMs);
}

/** Admin path: no owner filter. Only the relay's RPC reaches it; the sandbox keeps the scoped stop. */
export async function stopProcessAdmin(
  procId: string,
  graceMs?: number,
): Promise<{ procId: string; stopped: boolean; stillRunning: boolean; status: ProcStatus; exitCode: number | null }> {
  pruneRegistry();
  return stopEntry(entryById(procId), graceMs);
}

type KillOutcome = { procId: string; killed: boolean; status: ProcStatus; signal: string | null };

/**
 * Hard kill (default SIGKILL). A "stopping" entry is alive, so this is the legal way out of a grace
 * window — but a finished entry is a no-op that returns killed: false: its pid may already belong to
 * an unrelated process (AUD-C07), and the microtask window above makes the exit-code check load-bearing.
 * One body for the owner-scoped and the admin caller; only the lookup differs.
 */
function killEntryWithSignal(entry: ManagedProcess, requested?: NodeJS.Signals): KillOutcome {
  const signal = requested === undefined ? "SIGKILL" : assertAllowedKillSignal(requested);
  // Same AUD-C07 / AUD-V15-H07 reaped-PID guard as the soft stop: no signal to a reaped pid.
  if (!isAlive(entry.status) || isReaped(entry)) {
    return { procId: entry.procId, killed: false, status: entry.status, signal: entry.signal };
  }
  // Only SIGKILL (or Windows taskkill /T /F, which is forced regardless of signal) can mark the
  // entry "killed" immediately. Catchable POSIX signals keep the entry alive as "stopping" until
  // proc.exited confirms termination so it cannot escape eviction caps or shutdown cleanup.
  const immediate = signal === "SIGKILL" || process.platform === "win32";
  killTree(entry.pid, signal);
  entry.signal = signal;
  if (immediate) {
    entry.status = "killed";
    entry.pendingExitStatus = null;
    entry.endedAt = Date.now();
  } else {
    entry.status = "stopping";
    entry.pendingExitStatus = "killed";
  }
  return { procId: entry.procId, killed: true, status: entry.status, signal: entry.signal };
}

export function killProcess(opts: { procId: string; owner: string; signal?: NodeJS.Signals }): {
  procId: string;
  killed: boolean;
  status: ProcStatus;
  signal: string | null;
} {
  if (opts.signal !== undefined) assertAllowedKillSignal(opts.signal);
  pruneRegistry();
  return killEntryWithSignal(lookup(opts.procId, opts.owner), opts.signal);
}

/** Admin path: no owner filter. Only the relay's RPC reaches it; the sandbox keeps the scoped kill. */
export function killProcessAdmin(
  procId: string,
  signal?: NodeJS.Signals,
): { procId: string; killed: boolean; status: ProcStatus; signal: string | null } {
  if (signal !== undefined) assertAllowedKillSignal(signal);
  pruneRegistry();
  return killEntryWithSignal(entryById(procId), signal);
}

/** Sandbox abort and agent shutdown: a hard kill of every entry that can still be running. */
function killEntry(entry: ManagedProcess): void {
  // Same reaped-PID guard as killProcess: a child the OS already collected keeps its status and its
  // pid is never signalled again.
  if (!isAlive(entry.status) || isReaped(entry)) return;
  entry.status = "killed";
  entry.signal = "SIGKILL";
  entry.pendingExitStatus = null;
  entry.endedAt = Date.now();
  killTree(entry.pid, "SIGKILL");
}

/**
 * Shutdown and relay-disconnect cleanup: no background child outlives the agent or the socket that
 * spawned it. Returns how many entries it removed.
 */
export function killAllProcesses(): number {
  pruneRegistry();
  const removed = registry.size;
  for (const entry of registry.values()) killEntry(entry);
  registry.clear();
  return removed;
}
