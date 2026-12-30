/**
 * Builds the `tools` handlers for exactly the surface in @ai-chat-workstation/shared/sandbox-tools,
 * validating every argument and recording each call for the relay's history table.
 */
import {
  SANDBOX_TOOL_NAMES,
  type AgentConfig,
  type SandboxToolName,
  type ToolCallRecord,
} from "@ai-chat-workstation/shared";
import { randomUUID } from "node:crypto";
import type { SandboxHandler } from "./runner.ts";
import { effectiveBlockedPatterns, resolveShell } from "../security/shell.ts";
import * as fsTools from "../tools/fs.ts";
import * as editTools from "../tools/edit.ts";
import * as searchTools from "../tools/search.ts";
import * as bashTools from "../tools/bash.ts";
import * as procTools from "../tools/proc.ts";
import type { Scope } from "../tools/scope.ts";

const PREVIEW_LIMIT = 500;
/** Cap on recorded tool argument JSON in audit records so large writes cannot bloat host heap or WS frames (AUD-V15-M12). */
export const ARGS_JSON_MAX_BYTES = 4096;
const ARGS_TRUNCATED_SUFFIX = "…[truncated]";

export interface SandboxToolSet {
  handlers: Record<string, SandboxHandler>;
  records: ToolCallRecord[];
}

function asObject(args: unknown): Record<string, unknown> {
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    throw new Error("tool arguments must be an object");
  }
  return args as Record<string, unknown>;
}

function requiredString(args: Record<string, unknown>, key: string): string {
  const value = args[key];
  if (typeof value !== "string" || value === "") throw new Error(`"${key}" must be a non-empty string`);
  return value;
}

/** Like requiredString but allows an empty value (empty file content, empty replacement). */
function stringValue(args: Record<string, unknown>, key: string): string {
  const value = args[key];
  if (typeof value !== "string") throw new Error(`"${key}" must be a string`);
  return value;
}

function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") throw new Error(`"${key}" must be a string`);
  return value;
}

function optionalNumber(args: Record<string, unknown>, key: string): number | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) throw new Error(`"${key}" must be a number`);
  return value;
}

function optionalBoolean(args: Record<string, unknown>, key: string): boolean | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "boolean") throw new Error(`"${key}" must be a boolean`);
  return value;
}

function optionalStringRecord(args: Record<string, unknown>, key: string): Record<string, string> | undefined {
  const value = args[key];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "object" || Array.isArray(value)) throw new Error(`"${key}" must be an object of strings`);
  const out: Record<string, string> = {};
  for (const [name, entry] of Object.entries(value as Record<string, unknown>)) {
    if (typeof entry !== "string") throw new Error(`"${key}.${name}" must be a string`);
    out[name] = entry;
  }
  return out;
}

function requiredEdits(args: Record<string, unknown>): { target: string; replacement: string }[] {
  const value = args.edits;
  if (!Array.isArray(value) || value.length === 0) throw new Error('"edits" must be a non-empty array');
  return value.map((entry, index) => {
    const edit = asObject(entry);
    const target = edit.target;
    const replacement = edit.replacement;
    if (typeof target !== "string" || target === "") throw new Error(`"edits[${index}].target" must be a non-empty string`);
    if (typeof replacement !== "string") throw new Error(`"edits[${index}].replacement" must be a string`);
    return { target, replacement };
  });
}

function signalOf(args: Record<string, unknown>): NodeJS.Signals | undefined {
  const raw = optionalString(args, "signal");
  if (raw === undefined) return undefined;
  return procTools.assertAllowedKillSignal(raw);
}

function safeJson(value: unknown): string {
  try {
    const text = JSON.stringify(value);
    return text === undefined ? "null" : text;
  } catch {
    return "null";
  }
}

function truncateArgsJson(value: unknown): string {
  const text = safeJson(value);
  if (Buffer.byteLength(text, "utf8") <= ARGS_JSON_MAX_BYTES) return text;
  const suffixBytes = Buffer.byteLength(ARGS_TRUNCATED_SUFFIX, "utf8");
  const budget = Math.max(0, ARGS_JSON_MAX_BYTES - suffixBytes);
  const sliced = Buffer.from(text, "utf8").subarray(0, budget).toString("utf8").replace(/\uFFFD+$/, "");
  return sliced + ARGS_TRUNCATED_SUFFIX;
}

function preview(value: unknown): string {
  const text = safeJson(value);
  return text.length > PREVIEW_LIMIT ? text.slice(0, PREVIEW_LIMIT) : text;
}

/**
 * Every tool set belongs to one owner — an OAuth client, not an execution (AUD-C07): background jobs
 * started by one execution stay visible to the next execution of the same owner, and to nobody else.
 * The owner arrives once, in the RPC envelope, and is captured here.
 *
 * Do not add an owner parameter to tools.proc*: the sandbox is untrusted, so an owner argument would
 * let the model address another connector's jobs. Ownership is decided above this layer, never by
 * the code under review.
 */
export interface SandboxToolOptions {
  /** Default foreground `tools.bash()` timeout when the caller omits `timeoutMs`. */
  defaultBashTimeoutMs?: number;
}

export function buildSandboxTools(
  config: AgentConfig,
  ownerId: string = randomUUID(),
  options: SandboxToolOptions = {},
): SandboxToolSet {
  const defaultBashTimeoutMs =
    typeof options.defaultBashTimeoutMs === "number" &&
    Number.isFinite(options.defaultBashTimeoutMs) &&
    options.defaultBashTimeoutMs > 0
      ? options.defaultBashTimeoutMs
      : bashTools.DEFAULT_TIMEOUT_MS;
  const scope: Scope = {
    activeFolder: config.activeFolder,
    allowedDirectories: Array.isArray(config.allowedDirectories) ? config.allowedDirectories : [],
    directoryScopeEnabled: config.directoryScopeEnabled !== false,
    symlinkGuardEnabled: config.symlinkGuardEnabled !== false,
  };
  const shell = resolveShell(config.shellPreference);
  const blockedCommandsEnabled = config.blockedCommandsEnabled !== false;
  const secretFileFilterEnabled = config.secretFileFilterEnabled !== false;
  const childEnvSanitizationEnabled = config.childEnvSanitizationEnabled !== false;
  const blockedPatterns = effectiveBlockedPatterns(config.blockedCommands);
  const records: ToolCallRecord[] = [];

  /**
   * The single background-spawn path: bash({ background: true }) and procStart must never diverge,
   * because the blocked-command gate, the scope-checked cwd and the ownerId are the security boundary
   * (a second copy is how one of them ends up unguarded). `description` is accepted by the documented
   * procStart signature and ignored here: nothing in the registry stores it.
   */
  const startBackgroundJob = (input: Record<string, unknown>, signal?: AbortSignal): { kind: "background"; procId: string; pid: number } =>
    procTools.startBackground({
      scope,
      command: requiredString(input, "command"),
      cwd: optionalString(input, "cwd"),
      env: optionalStringRecord(input, "env"),
      shell,
      blockedPatterns,
      blockedCommandsEnabled,
      childEnvSanitizationEnabled,
      owner: ownerId,
      signal,
    });

  const implementations: Record<SandboxToolName, SandboxHandler> = {
    readFile: async (args) => {
      const input = asObject(args);
      return fsTools.readFile({
        scope,
        path: requiredString(input, "path"),
        startLine: optionalNumber(input, "startLine"),
        endLine: optionalNumber(input, "endLine"),
      });
    },
    writeFile: async (args) => {
      const input = asObject(args);
      return fsTools.writeFile({
        scope,
        path: requiredString(input, "path"),
        content: stringValue(input, "content"),
        overwrite: optionalBoolean(input, "overwrite"),
        append: optionalBoolean(input, "append"),
      });
    },
    editFile: async (args) => {
      const input = asObject(args);
      return editTools.editFile({
        scope,
        path: requiredString(input, "path"),
        target: requiredString(input, "target"),
        replacement: stringValue(input, "replacement"),
        replaceAll: optionalBoolean(input, "replaceAll"),
      });
    },
    multiEdit: async (args) => {
      const input = asObject(args);
      return editTools.multiEdit({
        scope,
        path: requiredString(input, "path"),
        edits: requiredEdits(input),
      });
    },
    deleteFile: async (args) => {
      const input = asObject(args);
      return fsTools.deleteFile({
        scope,
        path: requiredString(input, "path"),
        recursive: optionalBoolean(input, "recursive"),
      });
    },
    moveFile: async (args) => {
      const input = asObject(args);
      return fsTools.moveFile({
        scope,
        from: requiredString(input, "from"),
        to: requiredString(input, "to"),
      });
    },
    mkdir: async (args) => {
      const input = asObject(args);
      return fsTools.mkdir({ scope, path: requiredString(input, "path") });
    },
    listDir: async (args) => {
      const input = asObject(args);
      return fsTools.listDir({
        scope,
        path: optionalString(input, "path"),
        maxDepth: optionalNumber(input, "maxDepth"),
      });
    },
    stat: async (args) => {
      const input = asObject(args);
      return fsTools.stat({ scope, path: requiredString(input, "path") });
    },
    glob: async (args) => {
      const input = asObject(args);
      return searchTools.globFiles({
        scope,
        pattern: requiredString(input, "pattern"),
        cwd: optionalString(input, "cwd"),
        maxResults: optionalNumber(input, "maxResults"),
        secretFileFilterEnabled,
      });
    },
    grep: async (args, signal) => {
      const input = asObject(args);
      return searchTools.grepFiles({
        scope,
        pattern: requiredString(input, "pattern"),
        path: optionalString(input, "path"),
        glob: optionalString(input, "glob"),
        caseSensitive: optionalBoolean(input, "caseSensitive"),
        maxResults: optionalNumber(input, "maxResults"),
        secretFileFilterEnabled,
        signal,
      });
    },
    bash: async (args, signal) => {
      const input = asObject(args);
      const command = requiredString(input, "command");
      const cwd = optionalString(input, "cwd");
      const env = optionalStringRecord(input, "env");
      if (optionalBoolean(input, "background") === true) return startBackgroundJob(input, signal);
      return bashTools.runBash({
        scope,
        command,
        cwd,
        env,
        shell,
        blockedPatterns,
        blockedCommandsEnabled,
        childEnvSanitizationEnabled,
        timeoutMs: optionalNumber(input, "timeoutMs") ?? defaultBashTimeoutMs,
        signal,
      });
    },
    procStart: async (args, signal) => startBackgroundJob(asObject(args), signal),
    procList: async () => ({ procs: procTools.listProcesses(ownerId) }),
    procOutput: async (args) => {
      const input = asObject(args);
      return procTools.readProcessOutput({
        procId: requiredString(input, "procId"),
        owner: ownerId,
        tailLines: optionalNumber(input, "tailLines"),
      });
    },
    procStatus: async (args) => {
      const input = asObject(args);
      return procTools.getProcessStatus({
        procId: requiredString(input, "procId"),
        owner: ownerId,
        tailLines: optionalNumber(input, "tailLines"),
      });
    },
    procInput: async (args) => {
      const input = asObject(args);
      return procTools.writeProcessInput({
        procId: requiredString(input, "procId"),
        owner: ownerId,
        input: stringValue(input, "input"),
      });
    },
    /** Soft stop: SIGTERM / taskkill without /F, bounded by the clamped grace window. */
    procStop: async (args) => {
      const input = asObject(args);
      return procTools.stopProcess({
        procId: requiredString(input, "procId"),
        owner: ownerId,
        graceMs: optionalNumber(input, "graceMs"),
      });
    },
    /** Hard kill: the default signal is SIGKILL; `signal` stays as a backward-compatible override. */
    procKill: async (args) => {
      const input = asObject(args);
      return procTools.killProcess({
        procId: requiredString(input, "procId"),
        owner: ownerId,
        signal: signalOf(input),
      });
    },
  };

  const handlers: Record<string, SandboxHandler> = {};
  for (const name of SANDBOX_TOOL_NAMES) {
    const implementation = implementations[name];
    handlers[name] = async (args, signal) => {
      const startedAt = performance.now();
      const argsJson = truncateArgsJson(args);
      try {
        const result = await implementation(args, signal);
        records.push({
          name,
          argsJson,
          ok: true,
          error: null,
          durationMs: Math.round(performance.now() - startedAt),
          resultPreview: preview(result),
        });
        return result;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        records.push({
          name,
          argsJson,
          ok: false,
          error: message,
          durationMs: Math.round(performance.now() - startedAt),
          resultPreview: null,
        });
        throw err;
      }
    };
  }

  return { handlers, records };
}
