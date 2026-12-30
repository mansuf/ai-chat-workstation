/** Foreground command execution. Blocked-command policy runs before anything is spawned. */
import { statSync } from "node:fs";
import { DEFAULT_SANDBOX_TIMEOUT_MS, MAX_SANDBOX_TIMEOUT_MS, resolveScopedPath } from "@ai-chat-workstation/shared";
import { assertCommandAllowed, shellCommand, type ResolvedShell } from "../security/shell.ts";
import { childEnv } from "./env.ts";
import { killTree } from "./proc.ts";
import type { Scope } from "./scope.ts";

export const DEFAULT_TIMEOUT_MS = DEFAULT_SANDBOX_TIMEOUT_MS;
export const MAX_TIMEOUT_MS = MAX_SANDBOX_TIMEOUT_MS;
export const MAX_STREAM_BYTES = 256 * 1024;
/**
 * How long a finished command may keep its pipes open. A grandchild that inherited stdout/stderr
 * holds the read end from closing, so waiting for EOF after the direct child exited would hang until
 * the sandbox deadline (AUD-M18b).
 */
export const POST_EXIT_DRAIN_MS = 500;

export interface CappedText {
  text: string;
  truncated: boolean;
}

export interface ForegroundResult {
  kind: "foreground";
  exitCode: number | null;
  stdout: CappedText;
  stderr: CappedText;
}

interface Capture {
  chunks: Uint8Array[];
  total: number;
  truncated: boolean;
  reader: ReadableStreamDefaultReader<Uint8Array> | null;
  finished: boolean;
}

function newCapture(): Capture {
  return { chunks: [], total: 0, truncated: false, reader: null, finished: false };
}

function textOf(capture: Capture): CappedText {
  return { text: Buffer.concat(capture.chunks).toString("utf8"), truncated: capture.truncated };
}

async function readCapped(stream: ReadableStream<Uint8Array>, cap: number, capture: Capture): Promise<void> {
  const reader = stream.getReader();
  capture.reader = reader;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (capture.total + value.byteLength > cap) {
        const room = cap - capture.total;
        if (room > 0) {
          capture.chunks.push(value.subarray(0, room));
          capture.total += room;
        }
        capture.truncated = true;
        continue;
      }
      capture.chunks.push(value);
      capture.total += value.byteLength;
    }
  } catch {
    // Stream closed by a kill; whatever was read is still reported.
  } finally {
    capture.finished = true;
  }
}

export function clampTimeout(timeoutMs: number | undefined): number {
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs) || timeoutMs <= 0) return DEFAULT_TIMEOUT_MS;
  return Math.min(Math.floor(timeoutMs), MAX_TIMEOUT_MS);
}

/**
 * AUD-C07: Bun reaps the child the moment it exits, so the pid in hand can already belong to an
 * unrelated process. The deadline timer and the abort listener below outlive that moment - the
 * post-exit drain keeps them armed for POST_EXIT_DRAIN_MS after `proc.exited` - so every foreground
 * signal goes through this guard. Returns false when the child was already gone and nothing was sent.
 */
export function signalChild(
  proc: { pid: number; exitCode: number | null; signalCode: number | NodeJS.Signals | null },
  signal?: NodeJS.Signals,
): boolean {
  if (proc.exitCode !== null || proc.signalCode !== null) return false;
  killTree(proc.pid, signal);
  return true;
}

export async function runBash(opts: {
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
  timeoutMs?: number;
  /** Sandbox deadline: when the run is cancelled the child tree dies with it (GWA-L6). */
  signal?: AbortSignal;
}): Promise<ForegroundResult> {
  if (opts.signal?.aborted) throw new Error("command aborted: connection closed");
  if (typeof opts.command !== "string" || opts.command.trim() === "") throw new Error("command must be a non-empty string");
  if (opts.command.includes("\0")) throw new Error("command must not contain NUL bytes");
  if (opts.blockedCommandsEnabled !== false) {
    assertCommandAllowed(opts.command, opts.blockedPatterns);
  }

  const cwd = resolveScopedPath(opts.cwd && opts.cwd.trim() !== "" ? opts.cwd : ".", opts.scope);
  if (!statSync(cwd).isDirectory()) throw new Error("not a directory: " + (opts.cwd ?? "."));
  if (opts.signal?.aborted) throw new Error("command aborted: connection closed");

  const timeoutMs = clampTimeout(opts.timeoutMs);
  const spawn = shellCommand(opts.shell, opts.command);
  const proc = Bun.spawn({
    cmd: spawn.cmd,
    windowsVerbatimArguments: spawn.verbatim,
    cwd,
    env: childEnv(opts.env, { sanitize: opts.childEnvSanitizationEnabled !== false }),
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    detached: process.platform !== "win32",
  });

  let killedBy: "timeout" | "cancel" | null = null;
  const kill = (why: "timeout" | "cancel"): void => {
    // Guarded: a deadline or an abort that lands after the child exited must not signal a reaped pid,
    // and it must not report the run as killed when it ended on its own.
    if (!signalChild(proc)) return;
    killedBy ??= why;
  };
  const timer = setTimeout(() => kill("timeout"), timeoutMs);
  const onAbort = (): void => kill("cancel");
  opts.signal?.addEventListener("abort", onAbort, { once: true });
  if (opts.signal?.aborted) onAbort();

  try {
    const stdoutCapture = newCapture();
    const stderrCapture = newCapture();
    const readers = Promise.all([
      readCapped(proc.stdout, MAX_STREAM_BYTES, stdoutCapture),
      readCapped(proc.stderr, MAX_STREAM_BYTES, stderrCapture),
    ]);
    const exitCode = await proc.exited;
    // The direct child is gone. A grandchild holding the pipe must not hold this call open, so the
    // drain gets a deadline and whatever arrived is reported.
    await Promise.race([readers, Bun.sleep(POST_EXIT_DRAIN_MS)]);
    for (const capture of [stdoutCapture, stderrCapture]) {
      if (!capture.finished) void capture.reader?.cancel().catch(() => {});
    }
    const stdout = textOf(stdoutCapture);
    const stderr = textOf(stderrCapture);
    if (killedBy === "timeout") {
      stderr.text += "\n[timed out after " + timeoutMs + "ms; process tree killed]";
    } else if (killedBy === "cancel") {
      stderr.text += "\n[cancelled when the sandbox run ended; process tree killed]";
    }
    return { kind: "foreground", exitCode: killedBy === null ? exitCode : null, stdout, stderr };
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener("abort", onAbort);
  }
}
