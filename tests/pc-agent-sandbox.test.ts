import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { AgentConfig } from "@ai-chat-workstation/shared";
import { MAX_PENDING_TOOL_CALLS, MAX_SYNC_CPU_MS, MAX_TOOL_ARGS_BYTES, runSandbox } from "../pc-agent/src/sandbox/runner.ts";
import { ARGS_JSON_MAX_BYTES, buildSandboxTools } from "../pc-agent/src/sandbox/tools.ts";
import { killAllProcesses, listProcesses } from "../pc-agent/src/tools/proc.ts";

const handlers = {
  echo: async (args: unknown) => ({ echoed: args }),
  slow: async () => {
    await Bun.sleep(5);
    return { done: true };
  },
  fail: async () => {
    throw new Error("handler exploded");
  },
};

const DEFAULTS = { timeoutMs: 20_000, memoryLimitBytes: 64 * 1024 * 1024 };

function parseValue(result: { valueJson: string | null }): unknown {
  return JSON.parse(result.valueJson ?? "null");
}

describe("host isolation", () => {
  test("Bun, process, require and fetch do not exist inside the VM", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      // eval() keeps the probes away from Bun.Transpiler's constant folding of `typeof <global>`,
      // which would otherwise answer "function" for require without the VM being involved.
      code: `
        const probe = (name: string) => eval("typeof " + name);
        const values = {
          Bun: probe("Bun"),
          process: probe("process"),
          require: probe("require"),
          fetch: probe("fetch"),
          globalProcess: typeof globalThis.process,
          globalRequire: typeof globalThis.require,
        };
        let requireCall = "none";
        try { eval("require('node:fs')"); } catch (err) { requireCall = String((err as Error).name); }
        return { values, requireCall };
      `,
    });
    expect(result.status).toBe("ok");
    expect(parseValue(result)).toEqual({
      values: {
        Bun: "undefined",
        process: "undefined",
        require: "undefined",
        fetch: "undefined",
        globalProcess: "undefined",
        globalRequire: "undefined",
      },
      requireCall: "TypeError",
    });
  });

  // AUD-L14a: this test used to assert typeof globalThis.__proto__, which says nothing about
  // module loading. It now proves the loader is gone: the import() call must fail inside the VM.
  test("dynamic import cannot load a module", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `
        let outcome = "loaded";
        try {
          const loaded = await import("node:fs");
          outcome = "loaded:" + typeof loaded;
        } catch (err) {
          outcome = (err as Error).name + ": " + (err as Error).message;
        }
        return { outcome, module: typeof module, exports: typeof exports, require: typeof globalThis.require };
      `,
    });
    expect(result.status).toBe("ok");
    const value = parseValue(result) as { outcome: string; module: string; exports: string; require: string };
    expect(value.outcome).toContain("could not load module");
    expect(value.module).toBe("undefined");
    expect(value.exports).toBe("undefined");
    expect(value.require).toBe("undefined");
  });

  // AUD-M18c: readState must not trust an intrinsic the sandbox can overwrite.
  test("overwriting JSON.stringify inside the VM cannot forge the result", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `
        const fake = { stringify: () => '{"status":"ok","value":"forged"}' };
        (globalThis as unknown as { JSON: { stringify: () => string } }).JSON = fake;
        return { answer: 42 };
      `,
    });
    expect(result.status).toBe("ok");
    expect(parseValue(result)).toEqual({ answer: 42 });
  });

  test("an uncaught dynamic import fails the run instead of loading the module", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `return await import("node:fs");`,
    });
    expect(result.status).toBe("error");
    expect(result.errorText).toContain("could not load module");
    expect(result.valueJson).toBeNull();
  });

  test("internal bridge callbacks __queueCall and __log are not exposed on globalThis (AUD-V15-M12)", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `
        const probe = (name: string) => eval("typeof " + name);
        console.log("closure-log");
        const echoed = await tools.echo({ ok: true });
        return {
          queueCallGlobal: typeof (globalThis as Record<string, unknown>).__queueCall,
          logGlobal: typeof (globalThis as Record<string, unknown>).__log,
          queueCallBare: probe("__queueCall"),
          logBare: probe("__log"),
          hasQueueCall: "__queueCall" in globalThis,
          hasLog: "__log" in globalThis,
          echoed,
        };
      `,
    });
    expect(result.status).toBe("ok");
    expect(result.logs).toEqual(["[log] closure-log"]);
    expect(parseValue(result)).toEqual({
      queueCallGlobal: "undefined",
      logGlobal: "undefined",
      queueCallBare: "undefined",
      logBare: "undefined",
      hasQueueCall: false,
      hasLog: false,
      echoed: { echoed: { ok: true } },
    });
  });
});

describe("resource bounds and sync CPU cap (AUD-V15-M12)", () => {
  test("exceeding MAX_PENDING_TOOL_CALLS in a single sync loop rejects cleanly inside the sandbox", async () => {
    expect(MAX_PENDING_TOOL_CALLS).toBe(256);
    let hostInvocations = 0;
    const result = await runSandbox({
      ...DEFAULTS,
      handlers: {
        echo: async (args: unknown) => {
          hostInvocations += 1;
          return { echoed: args };
        },
      },
      code: `
        const queued: Promise<unknown>[] = [];
        for (let i = 0; i < ${MAX_PENDING_TOOL_CALLS}; i++) {
          queued.push(tools.echo({ i }));
        }
        let overflowError = "none";
        try {
          await tools.echo({ i: ${MAX_PENDING_TOOL_CALLS} });
        } catch (err) {
          overflowError = (err as Error).message;
        }
        return { queuedCount: queued.length, overflowError };
      `,
    });
    expect(result.status).toBe("ok");
    const value = parseValue(result) as { queuedCount: number; overflowError: string };
    expect(value.queuedCount).toBe(MAX_PENDING_TOOL_CALLS);
    expect(value.overflowError).toContain(`too many pending tool calls (limit ${MAX_PENDING_TOOL_CALLS})`);
    // The overflow rejected inside the VM before the host drained unbounded promises.
    expect(hostInvocations).toBeLessThanOrEqual(MAX_PENDING_TOOL_CALLS);
  });

  test("an oversized tool argument exceeding MAX_TOOL_ARGS_BYTES is rejected before host copy", async () => {
    expect(MAX_TOOL_ARGS_BYTES).toBe(1024 * 1024);
    let hostInvocations = 0;
    const result = await runSandbox({
      ...DEFAULTS,
      handlers: {
        echo: async (args: unknown) => {
          hostInvocations += 1;
          return { echoed: args };
        },
      },
      code: `
        const huge = "a".repeat(${MAX_TOOL_ARGS_BYTES} + 64);
        let errMessage = "none";
        try {
          await tools.echo({ data: huge });
        } catch (err) {
          errMessage = (err as Error).message;
        }
        return { errMessage };
      `,
    });
    expect(result.status).toBe("ok");
    const value = parseValue(result) as { errMessage: string };
    expect(value.errMessage).toContain(`tool arguments exceed ${MAX_TOOL_ARGS_BYTES} bytes`);
    expect(hostInvocations).toBe(0);
    expect(result.calls).toEqual([]);
  });

  test("records[].argsJson and calls[].argsJson are truncated to ARGS_JSON_MAX_BYTES (4 KiB) with suffix", async () => {
    expect(ARGS_JSON_MAX_BYTES).toBe(4096);
    const tempRoot = mkdtempSync(path.join(tmpdir(), "acw-sandbox-args-"));
    const tempActive = path.join(tempRoot, "active");
    mkdirSync(tempActive, { recursive: true });
    try {
      const cfg: AgentConfig = {
        id: "ws-args-cap",
        activeFolder: tempActive,
        allowedDirectories: [tempActive],
        localSkillsDirs: [],
        blockedCommands: [],
        blockedCommandsEnabled: true,
        shellPreference: { shell: process.platform === "win32" ? "cmd" : "bash" },
        permissionMode: "full_access",
      };
      const tools = buildSandboxTools(cfg, "sandbox-args-owner");
      const result = await runSandbox({
        ...DEFAULTS,
        handlers: tools.handlers,
        code: `
          const payload = "é".repeat(5000);
          await tools.writeFile({ path: "large.txt", content: payload });
          return { done: true };
        `,
      });
      expect(result.status).toBe("ok");
      expect(tools.records).toHaveLength(1);
      const recordArgs = tools.records[0].argsJson;
      expect(Buffer.byteLength(recordArgs, "utf8")).toBeLessThanOrEqual(ARGS_JSON_MAX_BYTES);
      expect(recordArgs.endsWith("…[truncated]")).toBe(true);
      expect(recordArgs).not.toContain("\uFFFD");

      expect(result.calls).toHaveLength(1);
      const runnerArgs = result.calls[0].argsJson;
      expect(Buffer.byteLength(runnerArgs, "utf8")).toBeLessThanOrEqual(ARGS_JSON_MAX_BYTES);
      expect(runnerArgs.endsWith("…[truncated]")).toBe(true);
      expect(runnerArgs).not.toContain("\uFFFD");
    } finally {
      rmSync(tempRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  });

  test("a synchronous infinite loop is interrupted promptly by maxSyncCpuMs without waiting for overall timeoutMs", async () => {
    expect(MAX_SYNC_CPU_MS).toBe(20_000);
    const startedAt = Date.now();
    const result = await runSandbox({
      ...DEFAULTS,
      timeoutMs: 5_000,
      maxSyncCpuMs: 250,
      handlers,
      code: `while (true) {}`,
    });
    const elapsedMs = Date.now() - startedAt;
    expect(result.status).toBe("timeout");
    expect(result.errorText).toContain("synchronous CPU limit exceeded");
    expect(elapsedMs).toBeLessThan(3_000);

    // Module recovers cleanly for the next execution after an interrupt.
    const next = await runSandbox({ ...DEFAULTS, handlers, code: `return 1 + 1;` });
    expect(next.status).toBe("ok");
    expect(parseValue(next)).toBe(2);
  });
});

describe("tool bridge", () => {
  test("async tools round-trip with TypeScript types stripped", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `
        interface Payload { id: number }
        type Envelope = { echoed: unknown };

        const payload: Payload = { id: 7 };
        const first = (await tools.echo(payload)) as Envelope;
        const second = (await tools.echo({ nested: first })) as Envelope;
        const third = await tools.slow();
        return { id: (second.echoed as { nested: Envelope }).nested.echoed, slow: third };
      `,
    });
    expect(result.status).toBe("ok");
    expect(parseValue(result)).toEqual({ id: { id: 7 }, slow: { done: true } });
  });

  test("a host handler rejection surfaces as a thrown error", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `try { await tools.fail(); return "no throw"; } catch (err) { return "caught: " + (err as Error).message; }`,
    });
    expect(result.status).toBe("ok");
    expect(parseValue(result)).toBe("caught: handler exploded");
  });

  test("unknown tool names reject", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `return await tools.doesNotExist({});`,
    });
    expect(result.status).toBe("error");
    expect(result.errorText).toContain("unknown tool");
    expect(result.calls.map((call) => call.name)).toEqual(["doesNotExist"]);
  });

  test("top-level return value is captured", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `
        const value = 41;
        return { answer: value + 1, label: "ok" };
      `,
    });
    expect(result.status).toBe("ok");
    expect(parseValue(result)).toEqual({ answer: 42, label: "ok" });
  });

  test("an undefined return maps to null", async () => {
    const result = await runSandbox({ ...DEFAULTS, handlers, code: `const x = 1;` });
    expect(result.status).toBe("ok");
    expect(result.valueJson).toBe("null");
  });
});

describe("console capture", () => {
  test("log, warn and error land in the log buffer", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `console.log("plain", 1); console.warn("careful"); console.error("bad"); return "done";`,
    });
    expect(result.status).toBe("ok");
    expect(result.logs).toHaveLength(3);
    expect(result.logs[0]).toBe("[log] plain 1");
    expect(result.logs[1]).toBe("[warn] careful");
    expect(result.logs[2]).toBe("[error] bad");
  });

  test("console output is capped at 64KB", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      handlers,
      code: `for (let i = 0; i < 20; i++) console.log("y".repeat(10000)); return "done";`,
    });
    expect(result.status).toBe("ok");
    expect(result.logs.at(-1)).toContain("truncated");
    expect(result.logs.join("").length).toBeLessThan(70_000);
  });
});

describe("failure modes", () => {
  test("a thrown error is reported as an error status", async () => {
    const result = await runSandbox({ ...DEFAULTS, handlers, code: `throw new Error("boom");` });
    expect(result.status).toBe("error");
    expect(result.errorText).toContain("boom");
  });

  test("a syntax error never reaches the VM", async () => {
    const result = await runSandbox({ ...DEFAULTS, handlers, code: `const x = ;` });
    expect(result.status).toBe("error");
    expect(result.errorText).toContain("transpile failed");
  });

  test("an infinite loop is interrupted as a timeout", async () => {
    const startedAt = Date.now();
    const result = await runSandbox({ ...DEFAULTS, timeoutMs: 500, handlers, code: `while (true) {}` });
    expect(result.status).toBe("timeout");
    expect(result.errorText).toContain("timed out");
    expect(Date.now() - startedAt).toBeLessThan(15_000);
  });

  test("a blocking host tool call also times out", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      timeoutMs: 500,
      handlers: {
        never: () => new Promise<never>(() => {}),
      },
      code: `return await tools.never({});`,
    });
    expect(result.status).toBe("timeout");
  });

  test("the memory limit is enforced", async () => {
    const result = await runSandbox({
      ...DEFAULTS,
      timeoutMs: 10_000,
      memoryLimitBytes: 8 * 1024 * 1024,
      handlers,
      code: `return "x".repeat(64 * 1024 * 1024).length;`,
    });
    expect(result.status).not.toBe("ok");
    expect(["error", "timeout"]).toContain(result.status);
  }, 30_000);
});

describe("manual-only policy", () => {
  const FORBIDDEN = ["Register-ScheduledTask", "New-Service", "schtasks", "systemd", "launchd", "cron @reboot"];

  function walk(dir: string): string[] {
    const files: string[] = [];
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      // node_modules and dist are build output, not source: the standalone bundle inlines the
      // blocked-command list, so scanning either one reports the mechanism names as if the agent
      // installed an auto-start artifact. The walk is over the agent's own source only.
      if (entry.name === "node_modules" || entry.name === "dist") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) files.push(...walk(full));
      else if (entry.isFile()) files.push(full);
    }
    return files;
  }

  test("no auto-start artifact exists under pc-agent", () => {
    const agentRoot = path.resolve(import.meta.dir, "..", "pc-agent");
    const files = walk(agentRoot);
    expect(files.length).toBeGreaterThan(5);

    const offenders: string[] = [];
    for (const file of files) {
      const text = readFileSync(file, "utf8").toLowerCase();
      for (const token of FORBIDDEN) {
        // Whole-token match: a plain substring scan flags the SYSTEMDRIVE variable a child
        // environment has to inherit, which is not an auto-start reference.
        if (new RegExp(`\\b${token.toLowerCase()}\\b`).test(text)) {
          offenders.push(`${path.relative(agentRoot, file)} -> ${token}`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  test("the launchers are foreground scripts only", () => {
    const scriptDir = path.resolve(import.meta.dir, "..", "pc-agent", "scripts");
    const windowsLauncher = path.join(scriptDir, "start-agent.ps1");
    const unixLauncher = path.join(scriptDir, "start-agent.sh");

    expect(existsSync(windowsLauncher)).toBe(true);
    expect(existsSync(unixLauncher)).toBe(true);
    expect(statSync(unixLauncher).size).toBeGreaterThan(0);
    expect(readFileSync(windowsLauncher, "utf8")).toContain("bun run start");
    expect(readFileSync(unixLauncher, "utf8")).toContain("bun run start");
  });
});


describe("background process tools (inside the VM)", () => {
  let root: string;
  let active: string;

  function agentConfig(): AgentConfig {
    return {
      id: "ws-sandbox-proc",
      activeFolder: active,
      allowedDirectories: [active],
      localSkillsDirs: [],
      blockedCommands: [],
      blockedCommandsEnabled: true,
      shellPreference: { shell: process.platform === "win32" ? "cmd" : "bash" },
      permissionMode: "full_access",
    };
  }

  beforeAll(() => {
    root = mkdtempSync(path.join(tmpdir(), "acw-sandbox-proc-"));
    active = path.join(root, "active");
    mkdirSync(active, { recursive: true });
    writeFileSync(path.join(active, "stay.js"), "console.log('stay-ready');\nsetInterval(() => {}, 1000);\n", "utf8");
    writeFileSync(
      path.join(active, "late-marker.js"),
      'setTimeout(() => require("node:fs").writeFileSync(require("node:path").join(__dirname, "late-proc-marker.txt"), "landed"), 1200);\n',
      "utf8",
    );
  });

  afterAll(async () => {
    killAllProcesses();
    await Bun.sleep(250);
    rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  test("the proc tools are reachable from the VM and answer JSON-serialisable values", async () => {
    const tools = buildSandboxTools(agentConfig(), "sandbox-proc-owner");
    try {
      const result = await runSandbox({
        ...DEFAULTS,
        handlers: tools.handlers,
        code: `
          const started = await tools.procStart({ command: "bun stay.js" });
          const listed = await tools.procList();
          const status = await tools.procStatus({ procId: started.procId });
          const output = await tools.procOutput({ procId: started.procId });
          const killed = await tools.procKill({ procId: started.procId });
          const stopped = await tools.procStop({ procId: started.procId, graceMs: 5 });
          return {
            started,
            listed: listed.procs.length,
            status: {
              procId: status.procId,
              pid: status.pid,
              state: status.status,
              cwd: status.cwd,
              keys: Object.keys(status).length,
            },
            output: { state: output.status, keys: Object.keys(output).length },
            killed: { killed: killed.killed, signal: killed.signal },
            stopped: { stopped: stopped.stopped, status: stopped.status },
          };
        `,
      });
      expect(result.status).toBe("ok");
      const value = parseValue(result) as {
        started: { kind: string; procId: string; pid: number };
        listed: number;
        status: { procId: string; pid: number; state: string; cwd: string; keys: number };
        output: { state: string; keys: number };
        killed: { killed: boolean; signal: string };
        stopped: { stopped: boolean; status: string };
      };
      expect(value.started.kind).toBe("background");
      expect(value.started.pid).toBeGreaterThan(0);
      expect(value.listed).toBe(1);
      expect(value.status.procId).toBe(value.started.procId);
      expect(value.status.pid).toBe(value.started.pid);
      expect(value.status.state).toBe("running");
      expect(value.status.keys).toBe(14);
      // The scope carried into the child: the VM never names the directory it runs in.
      expect(path.isAbsolute(value.status.cwd)).toBe(true);
      expect(path.basename(value.status.cwd).toLowerCase()).toBe("active");
      expect(value.output.state).toBe("running");
      expect(value.output.keys).toBe(9);
      // A hard kill from inside the VM lands; a soft stop on the ended entry is the documented no-op.
      expect(value.killed).toEqual({ killed: true, signal: "SIGKILL" });
      expect(value.stopped).toEqual({ stopped: false, status: "killed" });
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("the run deadline kills the child a procStart started (GWA-L6)", async () => {
    const tools = buildSandboxTools(agentConfig(), "sandbox-proc-deadline");
    try {
      const result = await runSandbox({
        ...DEFAULTS,
        timeoutMs: 800,
        handlers: tools.handlers,
        code: `
          const started = await tools.procStart({ command: "bun late-marker.js" });
          console.log(started.procId);
          while (true) {}
        `,
      });
      expect(result.status).toBe("timeout");
      const procId = (result.logs[0] ?? "").replace("[log] ", "").trim();
      expect(procId).toHaveLength(36);
      // The abort hard-killed the entry instead of leaving a job behind after the run.
      expect(listProcesses().find((proc) => proc.procId === procId)?.status).toBe("killed");
      // The child writes the marker 1200ms in; the deadline fired long before that.
      await Bun.sleep(1500);
      expect(existsSync(path.join(active, "late-proc-marker.txt"))).toBe(false);
    } finally {
      killAllProcesses();
    }
  }, 30_000);

  test("procStart inside the sandbox still enforces the blocked-command policy", async () => {
    const tools = buildSandboxTools(agentConfig(), "sandbox-proc-policy");
    const result = await runSandbox({
      ...DEFAULTS,
      handlers: tools.handlers,
      code: `
        let message = "spawned";
        try {
          await tools.procStart({ command: "rm -rf /" });
        } catch (err) {
          message = (err as Error).message;
        }
        const listed = await tools.procList();
        return { message, listed: listed.procs.length };
      `,
    });
    expect(result.status).toBe("ok");
    const value = parseValue(result) as { message: string; listed: number };
    expect(value.message).toContain("blocked by workstation policy");
    expect(value.listed).toBe(0);
  }, 30_000);

  test("tools.procKill inside the sandbox rejects non-termination and invalid signals (AUD-V15-H07)", async () => {
    const tools = buildSandboxTools(agentConfig(), "sandbox-proc-signal");
    try {
      const result = await runSandbox({
        ...DEFAULTS,
        handlers: tools.handlers,
        code: `
          const started = await tools.procStart({ command: "bun stay.js" });
          const errors: Record<string, string> = {};
          for (const sig of ["SIGCONT", "SIGCHLD", "SIGWINCH", "SIGBOGUS"]) {
            try {
              await tools.procKill({ procId: started.procId, signal: sig });
              errors[sig] = "no-error";
            } catch (err) {
              errors[sig] = (err as Error).message;
            }
          }
          const stillAlive = await tools.procStatus({ procId: started.procId });
          const killed = await tools.procKill({ procId: started.procId });
          return { errors, stillAliveStatus: stillAlive.status, killed };
        `,
      });
      expect(result.status).toBe("ok");
      const value = parseValue(result) as {
        errors: Record<string, string>;
        stillAliveStatus: string;
        killed: { killed: boolean; status: string; signal: string };
      };
      for (const sig of ["SIGCONT", "SIGCHLD", "SIGWINCH", "SIGBOGUS"]) {
        expect(value.errors[sig]).toContain("invalid signal");
      }
      expect(value.stillAliveStatus).toBe("running");
      expect(value.killed.killed).toBe(true);
      expect(value.killed.status).toBe("killed");
      expect(value.killed.signal).toBe("SIGKILL");
    } finally {
      killAllProcesses();
    }
  }, 30_000);
});

