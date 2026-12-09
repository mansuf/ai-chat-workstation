/**
 * QuickJS WASM sandbox. User code is transpiled as a function body so top-level `await`
 * and `return` work, then evaluated in an isolated VM with only `console` and `tools`.
 * Host tools are bridged over a promise queue drained from this loop.
 */
import { existsSync } from "node:fs";
import path from "node:path";
import {
  isSuccess,
  newQuickJSWASMModule,
  newVariant,
  RELEASE_SYNC,
  type QuickJSContext,
  type QuickJSHandle,
  type QuickJSWASMModule,
} from "quickjs-emscripten";

const MAX_LOG_BYTES = 64 * 1024;
const MAX_TOOL_TURNS = 10_000;
/** Maximum UTF-8 byte length of a sandbox return value JSON pulled across the WASM boundary (AUD-V20-M13). */
export const MAX_RETURN_VALUE_BYTES = 256 * 1024;
/** Maximum characters extracted for any sandbox error string (AUD-V20-M08). */
export const MAX_ERROR_TEXT_CHARS = 4096;
/** Maximum queued tool calls waiting to be drained by the host loop (AUD-V15-M12). */
export const MAX_PENDING_TOOL_CALLS = 256;
/** Maximum UTF-8 byte length of JSON-serialised arguments for a single tool call (AUD-V15-M12). */
export const MAX_TOOL_ARGS_BYTES = 1 * 1024 * 1024;
/** Total UTF-8 byte budget across all currently queued tool calls (AUD-V15-M12). */
export const MAX_PENDING_ARGS_TOTAL_BYTES = 16 * 1024 * 1024;
/**
 * Maximum uninterrupted synchronous QuickJS CPU stretch per turn (AUD-V15-M12).
 * Kept strictly below the relay WebSocket idleTimeout (120s) so a synchronous spin loop cannot
 * freeze the PC agent event loop and drop the relay socket or kill unrelated background jobs.
 * Reset whenever execution yields back to the host event loop for async tool calls.
 */
export const MAX_SYNC_CPU_MS = 20_000;
const MAX_CALL_RECORD_ARGS_BYTES = 4096;
const MAX_TOOL_NAME_CHARS = 128;
const ARGS_TRUNCATED_SUFFIX = "…[truncated]";

export interface SandboxResult {
  status: "ok" | "error" | "timeout";
  valueJson: string | null;
  errorText: string | null;
  logs: string[];
  calls: { name: string; argsJson: string }[];
}

/** `signal` aborts when the run's deadline fires or the relay connection drops, so a host call stops instead of outliving it. */
export type SandboxHandler = (args: unknown, signal?: AbortSignal) => Promise<unknown>;

export interface SandboxRunOptions {
  code: string;
  handlers: Record<string, SandboxHandler>;
  timeoutMs: number;
  memoryLimitBytes: number;
  /** Optional override for the per-turn synchronous CPU cap (defaults to MAX_SYNC_CPU_MS). */
  maxSyncCpuMs?: number;
  /** Optional external abort signal (e.g. relay connection close/stop, AUD-V20-M12). */
  signal?: AbortSignal;
}

const TIMED_OUT = Symbol("timed-out");
const ABORTED = Symbol("aborted");

/**
 * Each execution gets a context from a shared WASM module, but interrupting user code can
 * leave the QuickJS runtime with live objects and `dispose()` then aborts the whole module.
 * When that happens the module is replaced instead of reused, so one bad run cannot poison
 * every later execution.
 */
let sandboxModule: Promise<QuickJSWASMModule> | null = null;
let sandboxModuleBroken = false;

async function acquireSandboxModule(): Promise<QuickJSWASMModule> {
  if (sandboxModule === null || sandboxModuleBroken) {
    sandboxModuleBroken = false;
    const isCompiled = import.meta.url.includes("/$bunfs/") || import.meta.url.includes("/~BUN/");
    const execWasm = path.join(path.dirname(process.execPath), "emscripten-module.wasm");
    if (isCompiled && existsSync(execWasm)) {
      sandboxModule = newQuickJSWASMModule(newVariant(RELEASE_SYNC, { wasmLocation: execWasm }));
    } else {
      sandboxModule = newQuickJSWASMModule();
    }
  }
  return sandboxModule;
}

async function raceDeadline<T>(
  work: Promise<T>,
  ms: number,
  signal?: AbortSignal,
): Promise<T | typeof TIMED_OUT | typeof ABORTED> {
  if (signal?.aborted) return ABORTED;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    const racers: Promise<T | typeof TIMED_OUT | typeof ABORTED>[] = [
      work,
      new Promise<typeof TIMED_OUT>((resolve) => {
        timer = setTimeout(() => resolve(TIMED_OUT), Math.max(0, ms));
      }),
    ];
    if (signal) {
      racers.push(
        new Promise<typeof ABORTED>((resolve) => {
          onAbort = () => resolve(ABORTED);
          signal.addEventListener("abort", onAbort, { once: true });
        }),
      );
    }
    return await Promise.race(racers);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (signal && onAbort) signal.removeEventListener("abort", onAbort);
  }
}

function safeJson(value: unknown): string {
  try {
    const text = JSON.stringify(value);
    return text === undefined ? "null" : text;
  } catch {
    return "null";
  }
}

function truncateRecordedArgs(text: string): string {
  if (Buffer.byteLength(text, "utf8") <= MAX_CALL_RECORD_ARGS_BYTES) return text;
  const suffixBytes = Buffer.byteLength(ARGS_TRUNCATED_SUFFIX, "utf8");
  const budget = Math.max(0, MAX_CALL_RECORD_ARGS_BYTES - suffixBytes);
  const sliced = Buffer.from(text, "utf8").subarray(0, budget).toString("utf8").replace(/\uFFFD+$/, "");
  return sliced + ARGS_TRUNCATED_SUFFIX;
}

function yieldEventLoop(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Evaluated as a closure receiving the host bridge callbacks directly as parameters so `__queueCall`,
 * `__log`, and `settle` never exist on `globalThis` where user code could overwrite or invoke them
 * directly (AUD-V15-M12, AUD-V20-M08, AUD-V20-M13).
 *
 * Captures pristine built-ins before any user code runs and formats `console.*` arguments with a
 * manual loop (never calling mutable `Array.prototype.map` or `Array.prototype.join`). Returns a
 * private `runUserFn` launcher that executes the compiled user function and reports the final
 * JSON-serialized result or bounded error directly to the host callback without per-turn polling.
 */
const BOOTSTRAP = `((queueCall, log, settle) => {
  const jsonParse = JSON.parse;
  const jsonStringify = JSON.stringify;
  const ErrorCtor = Error;
  const PromiseCtor = Promise;
  const StringCtor = String;
  const objToString = Object.prototype.toString;
  const strSlice = String.prototype.slice;
  const TRUNCATED = {};
  const boundedStringify = (value, maxBytes) => {
    if (typeof value === "string") {
      if (value.length > maxBytes) throw TRUNCATED;
      return jsonStringify(value);
    }
    let visits = 0;
    let approx = 0;
    const maxVisits = Math.floor(maxBytes / 2) + 4;
    return jsonStringify(value, (_key, val) => {
      visits += 1;
      if (visits > maxVisits) throw TRUNCATED;
      approx += typeof val === "string" ? val.length + 2 : 1;
      if (approx > maxBytes + 64) throw TRUNCATED;
      return val;
    });
  };
  const format = (value) => {
    if (typeof value === "string") return value;
    if (value === undefined) return "undefined";
    try {
      const text = boundedStringify(value, ${MAX_LOG_BYTES});
      if (typeof text === "string") return text;
    } catch (err) {
      if (err === TRUNCATED) return "[truncated] console value exceeded 64KB";
    }
    try {
      const text = StringCtor(value);
      if (typeof text === "string") return text;
    } catch {}
    try {
      return objToString.call(value);
    } catch {
      return "[unformattable]";
    }
  };
  const write = (level) => (...args) => {
    let out = "";
    for (let i = 0; i < args.length; i++) {
      if (i > 0) out += " ";
      out += format(args[i]);
    }
    log(level, out);
  };
  globalThis.console = { log: write("log"), info: write("log"), debug: write("log"), warn: write("warn"), error: write("error") };
  // QuickJS ships a require shim; the sandbox must not expose any module loader.
  globalThis.require = undefined;
  globalThis.module = undefined;
  globalThis.exports = undefined;
  globalThis.importScripts = undefined;
  globalThis.tools = new Proxy({}, {
    get: (_target, name) => {
      if (typeof name !== "string" || name === "then" || name === "toJSON") return undefined;
      return (...args) => new PromiseCtor((resolve, reject) => {
        const rawArg = args.length === 0 ? null : args.length === 1 ? args[0] : args;
        let serialized;
        if (rawArg !== undefined) {
          try { serialized = boundedStringify(rawArg, ${MAX_TOOL_ARGS_BYTES}); }
          catch (err) {
            reject(new ErrorCtor(err === TRUNCATED ? "tool arguments exceed ${MAX_TOOL_ARGS_BYTES} bytes" : "tool arguments could not be JSON-serialised"));
            return;
          }
        }
        queueCall(name, serialized, (payload) => {
          let envelope;
          try { envelope = jsonParse(payload); } catch { reject(new ErrorCtor("malformed host response")); return; }
          if (envelope.ok) resolve(envelope.data);
          else reject(new ErrorCtor(envelope.error));
        });
      });
    },
  });
  return (userFn) => {
    (async () => {
      try {
        const value = await userFn();
        if (value === undefined || value === null) {
          settle("ok", "null");
          return;
        }
        let serialized;
        try {
          serialized = boundedStringify(value, ${MAX_RETURN_VALUE_BYTES});
        } catch (err) {
          if (err === TRUNCATED) {
            const bytes = typeof value === "string" ? value.length + 2 : ${MAX_RETURN_VALUE_BYTES} + 1;
            settle("ok", '{"truncated":true,"bytes":' + StringCtor(bytes) + "}");
            return;
          }
          settle("error", "result is not JSON-serialisable");
          return;
        }
        settle("ok", typeof serialized === "string" ? serialized : "null");
      } catch (err) {
        let name = "Error";
        let message = "";
        let stack = "";
        try {
          if (err && typeof err === "object" && typeof err.name === "string") name = err.name;
        } catch {}
        try {
          if (typeof err === "string") {
            message = err;
          } else if (err && typeof err === "object" && err.message !== undefined) {
            message = typeof err.message === "string" ? err.message : StringCtor(err.message);
          } else {
            message = StringCtor(err);
          }
        } catch {
          try { message = objToString.call(err); } catch { message = "[unformattable error]"; }
        }
        try {
          if (err && typeof err === "object" && typeof err.stack === "string") stack = err.stack;
        } catch {}
        const full = name + ": " + message + (stack ? " | stack: " + stack : "");
        settle("error", full.length > ${MAX_ERROR_TEXT_CHARS} ? strSlice.call(full, 0, ${MAX_ERROR_TEXT_CHARS}) + "…[truncated]" : full);
      }
    })();
  };
})`;

function wrapUserCode(code: string): string {
  const js = new Bun.Transpiler({ loader: "ts" }).transformSync(
    `function __makeUserCode() {\n  return async function __userCode() {\n${code}\n  };\n}`,
  );
  return `(() => {\n${js}\nreturn __makeUserCode();\n})()`;
}

export async function runSandbox(opts: SandboxRunOptions): Promise<SandboxResult> {
  const logs: string[] = [];
  const calls: SandboxResult["calls"] = [];
  const empty = (status: SandboxResult["status"], errorText: string): SandboxResult => ({
    status,
    valueJson: null,
    errorText,
    logs,
    calls,
  });

  if (opts.signal?.aborted) {
    return empty("error", "execution aborted: relay connection closed");
  }

  let wrapped: string;
  try {
    wrapped = wrapUserCode(opts.code);
  } catch (err) {
    return empty("error", `transpile failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  const QuickJS = await acquireSandboxModule();
  const vm: QuickJSContext = QuickJS.newContext();
  const deadline = Date.now() + Math.max(1, opts.timeoutMs);
  const maxSyncCpuMs = Math.max(1, Number.isFinite(opts.maxSyncCpuMs) ? (opts.maxSyncCpuMs as number) : MAX_SYNC_CPU_MS);
  const yieldIntervalMs = Math.min(50, Math.max(1, Math.floor(maxSyncCpuMs / 4)));
  let lastYieldAt = Date.now();
  let syncDeadline = lastYieldAt + maxSyncCpuMs;
  let timedOut = false;
  let syncCpuExceeded = false;
  let externallyAborted = false;
  // Reporting timeout while the host call keeps running is a false record: abort it (GWA-L6).
  const controller = new AbortController();
  const abort = (): void => {
    timedOut = true;
    controller.abort();
  };
  const onExternalAbort = (): void => {
    externallyAborted = true;
    controller.abort();
  };
  opts.signal?.addEventListener("abort", onExternalAbort, { once: true });
  if (opts.signal?.aborted) {
    externallyAborted = true;
    controller.abort();
  }
  const resetSyncBudget = (): void => {
    lastYieldAt = Date.now();
    syncDeadline = lastYieldAt + maxSyncCpuMs;
  };
  const timeoutMessage = (): string =>
    syncCpuExceeded ? "execution timed out: synchronous CPU limit exceeded" : "execution timed out";

  vm.runtime.setMemoryLimit(Math.max(1, opts.memoryLimitBytes));
  vm.runtime.setMaxStackSize(1024 * 1024);
  vm.runtime.setInterruptHandler(() => {
    if (externallyAborted || opts.signal?.aborted) {
      externallyAborted = true;
      controller.abort();
      return true;
    }
    const now = Date.now();
    if (now > deadline) {
      abort();
      return true;
    }
    if (now > syncDeadline) {
      syncCpuExceeded = true;
      abort();
      return true;
    }
    return false;
  });

  interface PendingCall {
    name: string;
    args: unknown;
    argsJson: string;
    argsBytes: number;
    resolve: QuickJSHandle;
  }
  const pending: PendingCall[] = [];
  let pendingArgsBytes = 0;
  const handles: QuickJSHandle[] = [];
  const track = (handle: QuickJSHandle): QuickJSHandle => {
    handles.push(handle);
    return handle;
  };

  // True while a host handler promise is still pending inside the VM. Such a run cannot be
  // disposed cleanly: the suspended async frame stays alive and aborts the runtime.
  let suspendedHostCall = false;
  let logBytes = 0;
  let logTruncated = false;
  const pushLog = (line: string): void => {
    if (logTruncated) return;
    logBytes += Buffer.byteLength(line, "utf8") + 1;
    if (logBytes > MAX_LOG_BYTES) {
      logTruncated = true;
      logs.push("[truncated] console output exceeded 64KB");
      return;
    }
    logs.push(line);
  };

  const disposeAll = (): void => {
    opts.signal?.removeEventListener("abort", onExternalAbort);
    pendingArgsBytes = 0;
    if (suspendedHostCall) {
      sandboxModuleBroken = true;
      pending.length = 0;
      return;
    }
    for (const call of pending) {
      try {
        call.resolve.dispose();
      } catch {
        // already disposed
      }
    }
    pending.length = 0;
    for (const handle of handles.reverse()) {
      try {
        handle.dispose();
      } catch {
        // already disposed
      }
    }
    try {
      vm.runtime.setMemoryLimit(-1);
      vm.dispose();
    } catch {
      // An interrupted runtime can abort teardown; replace the module rather than reuse it.
      sandboxModuleBroken = true;
    }
  };

  const finish = (result: SandboxResult): SandboxResult => {
    disposeAll();
    return result;
  };

  const stringLengthOf = (handle: QuickJSHandle): number => {
    const lenHandle = vm.getProp(handle, "length");
    const len = vm.getNumber(lenHandle);
    lenHandle.dispose();
    return Number.isFinite(len) ? len : 0;
  };

  // Capture pristine String.prototype.slice before user code runs so oversized error strings can be
  // bounded inside QuickJS without ever calling vm.dump() or copying megabytes across WASM (AUD-V20-M08).
  const sliceResult = vm.evalCode("String.prototype.slice");
  if (!isSuccess(sliceResult)) {
    sliceResult.error.dispose();
    return finish(empty("error", "sandbox bootstrap failed: unable to capture String.prototype.slice"));
  }
  const stringSliceHandle = track(sliceResult.value);

  const readBoundedString = (handle: QuickJSHandle, maxChars: number): string => {
    if (vm.typeof(handle) !== "string") return "";
    const len = stringLengthOf(handle);
    if (len <= maxChars) return vm.getString(handle);
    const start = vm.newNumber(0);
    const end = vm.newNumber(maxChars);
    const sliced = vm.callFunction(stringSliceHandle, handle, start, end);
    start.dispose();
    end.dispose();
    if (isSuccess(sliced)) {
      try {
        if (vm.typeof(sliced.value) === "string" && stringLengthOf(sliced.value) <= maxChars) {
          return `${vm.getString(sliced.value)}…[truncated]`;
        }
      } finally {
        sliced.value.dispose();
      }
    } else {
      sliced.error.dispose();
    }
    return `[string truncated: ${len} chars]`;
  };

  /**
   * Bounded error extractor for untrusted guest handles (AUD-V20-M08). Never calls `vm.dump()`,
   * which bypasses QuickJS's interrupt handler and expands DAG/cyclic objects onto the host heap.
   */
  const readBoundedError = (errHandle: QuickJSHandle): string => {
    const kind = vm.typeof(errHandle);
    if (kind === "string") return readBoundedString(errHandle, MAX_ERROR_TEXT_CHARS) || "Error";
    if (kind === "number") return String(vm.getNumber(errHandle));
    if (kind === "object") {
      let name = "";
      let message = "";
      try {
        const nameHandle = vm.getProp(errHandle, "name");
        try {
          if (vm.typeof(nameHandle) === "string") name = readBoundedString(nameHandle, 256);
        } finally {
          nameHandle.dispose();
        }
      } catch {
        // Hostile getter or interrupted execution; keep bounded fallback.
      }
      try {
        const msgHandle = vm.getProp(errHandle, "message");
        try {
          if (vm.typeof(msgHandle) === "string") message = readBoundedString(msgHandle, MAX_ERROR_TEXT_CHARS);
        } finally {
          msgHandle.dispose();
        }
      } catch {
        // Hostile getter or interrupted execution; keep bounded fallback.
      }
      if (name && message) return `${name}: ${message}`;
      if (message) return message;
      if (name) return name;
      return "Error";
    }
    return kind === "undefined" ? "Error" : `Error (${kind})`;
  };

  type SettledState =
    | { status: "pending" }
    | { status: "ok"; valueJson: string }
    | { status: "error"; error: string };
  const outcome: { current: SettledState } = { current: { status: "pending" } };

  const settleFn = track(
    vm.newFunction("settle", (statusHandle, payloadHandle) => {
      if (outcome.current.status !== "pending") return vm.undefined;
      const status =
        statusHandle && vm.typeof(statusHandle) === "string" && stringLengthOf(statusHandle) <= 16
          ? vm.getString(statusHandle)
          : "error";
      if (status === "ok") {
        if (!payloadHandle || vm.typeof(payloadHandle) !== "string") {
          outcome.current = { status: "ok", valueJson: "null" };
          return vm.undefined;
        }
        // UTF-8 byte length is always >= UTF-16 code-unit length, so oversized return payloads are
        // detected inside QuickJS without ever pulling megabytes across the WASM boundary (AUD-V20-M13).
        const len = stringLengthOf(payloadHandle);
        if (len > MAX_RETURN_VALUE_BYTES) {
          outcome.current = { status: "ok", valueJson: JSON.stringify({ truncated: true, bytes: len }) };
          return vm.undefined;
        }
        const json = vm.getString(payloadHandle);
        const bytes = Buffer.byteLength(json, "utf8");
        outcome.current = {
          status: "ok",
          valueJson: bytes > MAX_RETURN_VALUE_BYTES ? JSON.stringify({ truncated: true, bytes }) : json,
        };
        return vm.undefined;
      }
      const errText =
        payloadHandle && vm.typeof(payloadHandle) === "string"
          ? readBoundedString(payloadHandle, MAX_ERROR_TEXT_CHARS)
          : payloadHandle
            ? readBoundedError(payloadHandle)
            : "unknown error";
      outcome.current = { status: "error", error: errText || "unknown error" };
      return vm.undefined;
    }),
  );

  const queueFn = track(
    vm.newFunction("queueCall", (nameHandle, argsJsonHandle, resolveHandle) => {
      if (pending.length >= MAX_PENDING_TOOL_CALLS) {
        throw new Error(`too many pending tool calls (limit ${MAX_PENDING_TOOL_CALLS})`);
      }
      if (!nameHandle || vm.typeof(nameHandle) !== "string") {
        throw new Error("tool name must be a string");
      }
      if (stringLengthOf(nameHandle) > MAX_TOOL_NAME_CHARS) {
        throw new Error(`tool name exceeds ${MAX_TOOL_NAME_CHARS} characters`);
      }
      if (!resolveHandle) {
        throw new Error("missing tool resolver callback");
      }
      const name = vm.getString(nameHandle);

      // Arguments arrive pre-serialised by the pristine JSON.stringify captured inside BOOTSTRAP,
      // keeping huge objects and DAG bombs inside QuickJS memory/interrupt caps and avoiding
      // re-entrant VM calls from inside a host callback (AUD-V15-M12).
      let args: unknown = undefined;
      let argsJson = "null";
      let argsBytes = 4;
      if (argsJsonHandle && vm.typeof(argsJsonHandle) === "string") {
        // UTF-8 byte length is always >= UTF-16 code-unit length, so oversized payloads are
        // rejected inside the VM without ever copying them onto the host heap.
        if (stringLengthOf(argsJsonHandle) > MAX_TOOL_ARGS_BYTES) {
          throw new Error(`tool arguments exceed ${MAX_TOOL_ARGS_BYTES} bytes`);
        }
        argsJson = vm.getString(argsJsonHandle);
        argsBytes = Buffer.byteLength(argsJson, "utf8");
        if (argsBytes > MAX_TOOL_ARGS_BYTES) {
          throw new Error(`tool arguments exceed ${MAX_TOOL_ARGS_BYTES} bytes`);
        }
        try {
          args = JSON.parse(argsJson);
        } catch {
          throw new Error("tool arguments could not be JSON-serialised");
        }
      }

      if (pendingArgsBytes + argsBytes > MAX_PENDING_ARGS_TOTAL_BYTES) {
        throw new Error(`pending tool arguments exceed ${MAX_PENDING_ARGS_TOTAL_BYTES} bytes`);
      }
      pendingArgsBytes += argsBytes;
      pending.push({ name, args, argsJson: truncateRecordedArgs(argsJson), argsBytes, resolve: resolveHandle.dup() });
      return vm.undefined;
    }),
  );

  const logFn = track(
    vm.newFunction("log", (levelHandle, messageHandle) => {
      if (logTruncated) return vm.undefined;
      const level =
        levelHandle && vm.typeof(levelHandle) === "string" && stringLengthOf(levelHandle) <= 16
          ? vm.getString(levelHandle)
          : "log";
      // Never call vm.dump() on an untrusted log argument (AUD-V20-M08): require a string handle
      // and check its length inside QuickJS before pulling it across the WASM boundary.
      if (!messageHandle) {
        pushLog(`[${level}] `);
        return vm.undefined;
      }
      if (vm.typeof(messageHandle) !== "string") {
        pushLog(`[${level}] [non-string]`);
        return vm.undefined;
      }
      if (stringLengthOf(messageHandle) > MAX_LOG_BYTES) {
        logTruncated = true;
        logs.push("[truncated] console output exceeded 64KB");
        return vm.undefined;
      }
      const message = vm.getString(messageHandle);
      pushLog(`[${level}] ${message}`);
      return vm.undefined;
    }),
  );

  const boot = vm.evalCode(BOOTSTRAP);
  if (!isSuccess(boot)) {
    const detail = readBoundedError(boot.error);
    boot.error.dispose();
    return finish(empty("error", `sandbox bootstrap failed: ${detail}`));
  }
  const bootCall = vm.callFunction(boot.value, vm.undefined, queueFn, logFn, settleFn);
  boot.value.dispose();
  if (!isSuccess(bootCall)) {
    const detail = readBoundedError(bootCall.error);
    bootCall.error.dispose();
    return finish(empty("error", `sandbox bootstrap failed: ${detail}`));
  }
  const runUserFnHandle = track(bootCall.value);

  resetSyncBudget();
  const userFnEval = vm.evalCode(wrapped);
  if (!isSuccess(userFnEval)) {
    const detail = readBoundedError(userFnEval.error);
    userFnEval.error.dispose();
    if (externallyAborted) return finish(empty("error", "execution aborted: relay connection closed"));
    return finish(empty(timedOut ? "timeout" : "error", timedOut ? timeoutMessage() : `sandbox failed to start: ${detail}`));
  }
  const userFnHandle = userFnEval.value;
  const startCall = vm.callFunction(runUserFnHandle, vm.undefined, userFnHandle);
  userFnHandle.dispose();
  if (!isSuccess(startCall)) {
    const detail = readBoundedError(startCall.error);
    startCall.error.dispose();
    if (externallyAborted) return finish(empty("error", "execution aborted: relay connection closed"));
    return finish(empty(timedOut ? "timeout" : "error", timedOut ? timeoutMessage() : `sandbox failed to start: ${detail}`));
  }
  startCall.value.dispose();

  /**
   * Drains the promise queue. The success branch only reports a count, but the failure branch owns a
   * QuickJSHandle and leaking it leaks WASM memory (AUD-M18c).
   */
  const drainJobs = (): void => {
    const jobs = vm.runtime.executePendingJobs();
    if (!isSuccess(jobs)) jobs.error.dispose();
  };

  try {
    for (let turn = 0; outcome.current.status === "pending" && turn < MAX_TOOL_TURNS && !timedOut && !externallyAborted; turn++) {
      drainJobs();
      if (outcome.current.status !== "pending") break;

      const call = pending.shift();
      if (!call) break;
      pendingArgsBytes = Math.max(0, pendingArgsBytes - call.argsBytes);
      calls.push({ name: call.name, argsJson: call.argsJson });

      let ok = true;
      let payload = "null";
      const handler = Object.prototype.hasOwnProperty.call(opts.handlers, call.name) ? opts.handlers[call.name] : undefined;
      suspendedHostCall = true;
      if (!handler) {
        ok = false;
        payload = `unknown tool: ${call.name}`;
      } else {
        let settled: unknown = null;
        try {
          settled = await raceDeadline(handler(call.args, controller.signal), deadline - Date.now(), controller.signal);
        } catch (err) {
          ok = false;
          payload = err instanceof Error ? err.message : String(err);
          settled = null;
        }
        if (settled === ABORTED) {
          if (!externallyAborted) abort();
          break;
        }
        if (settled === TIMED_OUT) {
          abort();
          break;
        }
        if (ok) payload = safeJson(settled);
      }

      // Periodically yield to macrotasks so WS heartbeats and I/O never starve, then refresh the
      // per-turn synchronous CPU budget before resuming QuickJS (AUD-V15-M12).
      if (Date.now() - lastYieldAt >= yieldIntervalMs) {
        await yieldEventLoop();
        resetSyncBudget();
        if (externallyAborted || opts.signal?.aborted) {
          externallyAborted = true;
          controller.abort();
          break;
        }
        if (Date.now() > deadline) {
          abort();
          break;
        }
      }
      suspendedHostCall = false;

      const envelope = ok ? `{"ok":true,"data":${payload}}` : `{"ok":false,"error":${safeJson(payload)}}`;
      const envelopeHandle = vm.newString(envelope);
      const callResult = vm.callFunction(call.resolve, vm.undefined, envelopeHandle);
      envelopeHandle.dispose();
      call.resolve.dispose();
      if (isSuccess(callResult)) callResult.value.dispose();
      else callResult.error.dispose();
    }
    if (!timedOut && !externallyAborted && outcome.current.status === "pending") {
      drainJobs();
    }
  } catch (err) {
    if (externallyAborted) return finish(empty("error", "execution aborted: relay connection closed"));
    return finish(empty(timedOut ? "timeout" : "error", timedOut ? timeoutMessage() : err instanceof Error ? err.message : String(err)));
  }

  if (externallyAborted) return finish(empty("error", "execution aborted: relay connection closed"));
  if (timedOut) return finish({ ...empty("timeout", timeoutMessage()) });
  const finalState = outcome.current;
  if (finalState.status === "ok") {
    return finish({ status: "ok", valueJson: finalState.valueJson, errorText: null, logs, calls });
  }
  if (finalState.status === "error") {
    return finish(empty("error", finalState.error || "unknown error"));
  }
  return finish(empty("error", "execution did not settle"));
}
