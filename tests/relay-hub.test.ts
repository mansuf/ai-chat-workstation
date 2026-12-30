/**
 * Relay agent-runtime unit tests: the hub's replacement, open/close race, hello-metadata (including
 * the resolved shell it carries, AUD-NEW-M06) and shutdown bookkeeping, the hello frame's shell
 * parser, the agent log sanitiser, the /ws/agent attempt limiter and the /internal/* peer guard.
 * Every side effect is injected, so nothing here needs MySQL or a socket.
 */
import { afterEach, describe, expect, it, mock } from "bun:test";
import type { Server, ServerWebSocket } from "bun";
import type { AgentConfig, AgentRpcMethod, InternalEvent, ResolvedShell } from "@ai-chat-workstation/shared";
import {
  DEFAULT_AI_REVIEW_POLICY,
  INTERNAL_NONCE_HEADER,
  INTERNAL_SIGNATURE_HEADER,
  INTERNAL_TIMESTAMP_HEADER,
  internalHeaders,
  RELAY_INTERNAL_PATHS,
} from "@ai-chat-workstation/shared";
import {
  ADMIN_DISCONNECT_CLOSE_CODE,
  AgentHub,
  hub,
  type AgentHubPorts,
  type AgentMeta,
  type AgentSocketData,
} from "../packages/mcp-relay/src/agent/hub.ts";
import { INTERNAL_API_SECRET } from "../packages/mcp-relay/src/env.ts";
import {
  handleInternalRequest,
  MAX_INTERNAL_BODY_BYTES,
  MAX_INTERNAL_UPLOAD_BODY_BYTES,
} from "../packages/mcp-relay/src/internal/routes.ts";
import {
  AUTHORIZE_USER_RATE_LIMIT,
  consentCookieHeader,
  consentCsrfToken,
  handleOAuthRequest,
  newConsentCookie,
  normalizeUsernameThrottleKey,
} from "../packages/mcp-relay/src/oauth/routes.ts";
import {
  HELLO_META_MAX,
  MAX_AGENT_TOKEN_LEN,
  MAX_WORKSTATION_ID_LEN,
  RESOLVED_SHELL_EXECUTABLE_MAX,
  createAgentAuthLimiter,
  parseResolvedShell,
  parseSandboxTimeoutMs,
  sanitiseHelloField,
  sanitiseLogField,
} from "../packages/mcp-relay/src/agent/guards.ts";
import {
  handleAgentClose,
  handleAgentMessage,
  handleAgentOpen,
  handleAgentUpgrade,
} from "../packages/mcp-relay/src/agent/ws.ts";
import { internalPeerProblem } from "../packages/mcp-relay/src/internal/guard.ts";
import { defaultSettings, mergeSettings } from "../packages/mcp-relay/src/db/settings.repo.ts";
import { findPrimaryUserId, getAdminUserByUsernameOrEmail } from "../packages/mcp-relay/src/db/admin-users.repo.ts";
import { addWorkstationLocalSkillsDir } from "../packages/mcp-relay/src/db/workstations.repo.ts";

interface PendingLike {
  connId: string;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/** Seeds a pending call without opening a socket or touching MySQL. */
function seed(hub: AgentHub, id: string, connId: string) {
  const calls = { resolved: [] as unknown[], rejected: [] as Error[] };
  const entry: PendingLike = {
    connId,
    resolve: (value) => calls.resolved.push(value),
    reject: (error) => calls.rejected.push(error),
    timer: setTimeout(() => {}, 0),
  };
  (hub as unknown as { pending: Map<string, PendingLike> }).pending.set(id, entry);
  return calls;
}

type TestSocket = ServerWebSocket<AgentSocketData> & {
  readyState: number;
  sent: string[];
  closes: { code: number; reason: string }[];
};

/** A socket-shaped object: the hub only reads readyState, send and close. */
function fakeSocket(workstationId: string, connId: string): TestSocket {
  const socket = {
    data: { workstationId, connId, connectedAt: new Date(0).toISOString() },
    readyState: 1,
    sent: [] as string[],
    closes: [] as { code: number; reason: string }[],
    send(payload: string) {
      socket.sent.push(payload);
    },
    close(code?: number, reason?: string) {
      socket.closes.push({ code: code ?? 1000, reason: reason ?? "" });
    },
  };
  return socket as unknown as TestSocket;
}

const META: AgentMeta = { hostname: "unknown", osPlatform: "unknown", arch: "unknown", agentVersion: null };

/** What an agent reports after resolving (and possibly falling back from) its shell. */
const SHELL: ResolvedShell = {
  kind: "git-bash",
  executable: "C:\\Program Files\\Git\\bin\\bash.exe",
  fallback: false,
};

interface Recorder {
  ports: AgentHubPorts;
  statuses: { workstationId: string; status: string }[];
  metas: { workstationId: string; meta: AgentMeta }[];
  events: InternalEvent[];
  touched: string[];
  resets: () => number;
}

/** Records every effect the hub would have written, in order. */
function recorder(): Recorder {
  const statuses: { workstationId: string; status: string }[] = [];
  const metas: { workstationId: string; meta: AgentMeta }[] = [];
  const events: InternalEvent[] = [];
  const touched: string[] = [];
  let resetCount = 0;
  return {
    statuses,
    metas,
    events,
    touched,
    resets: () => resetCount,
    ports: {
      async setStatus(workstationId, status) {
        statuses.push({ workstationId, status });
      },
      async setMeta(workstationId, meta) {
        metas.push({ workstationId, meta });
      },
      async touchLastSeen(workstationId) {
        touched.push(workstationId);
      },
      async resetOnline() {
        resetCount += 1;
        return 2;
      },
      async notify(event) {
        events.push(event);
      },
    },
  };
}

describe("agent rpc routing (GWA-L5)", () => {
  it("ignores a result that arrives on a different connection and leaves the call pending", () => {
    const hub = new AgentHub();
    const waiting = seed(hub, "call-1", "conn-A");
    hub.resolveRpc("call-1", "conn-B", true, { forged: true });
    expect(waiting.resolved).toEqual([]);
    expect((hub as unknown as { pending: Map<string, PendingLike> }).pending.has("call-1")).toBe(true);
  });

  it("settles the call for the connection it was sent to", () => {
    const hub = new AgentHub();
    const waiting = seed(hub, "call-2", "conn-A");
    hub.resolveRpc("call-2", "conn-A", true, { ok: 1 });
    expect(waiting.resolved).toEqual([{ ok: 1 }]);
    expect((hub as unknown as { pending: Map<string, PendingLike> }).pending.has("call-2")).toBe(false);
  });

  it("propagates an error answer only on the owning connection", () => {
    const hub = new AgentHub();
    const waiting = seed(hub, "call-3", "conn-A");
    hub.resolveRpc("call-3", "conn-B", false, null, { code: "blocked", message: "nope" });
    expect(waiting.rejected).toEqual([]);
    hub.resolveRpc("call-3", "conn-A", false, null, { code: "blocked", message: "nope" });
    expect(waiting.rejected.map((e) => e.message)).toEqual(["blocked: nope"]);
  });
});

describe("agent hub replacement (AUD-H15a)", () => {
  it("fails the replaced connection's pending calls and forgets its last-persisted stamp", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    const first = fakeSocket("ws-1", "conn-A");
    await hub.open(first, META);
    const waiting = seed(hub, "call-1", "conn-A");

    await hub.open(fakeSocket("ws-1", "conn-B"), META);

    expect(waiting.rejected.map((e) => e.message)).toEqual(["replaced by newer agent connection"]);
    expect((hub as unknown as { lastPersisted: Map<string, number> }).lastPersisted.has("conn-A")).toBe(false);
    expect(first.closes).toEqual([{ code: 4000, reason: "replaced by newer agent connection" }]);
    expect(hub.get("ws-1")?.connId).toBe("conn-B");
  });
});

describe("agent hub open/close race (AUD-H15b)", () => {
  it("does not register a socket that died while the workstation row was read", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    const socket = fakeSocket("ws-1", "conn-A");
    socket.readyState = 3;

    expect(await hub.open(socket, META)).toBeNull();
    expect(hub.isOnline("ws-1")).toBe(false);
    expect(rec.statuses).toEqual([]);
  });

  it("a stale close leaves the newer connection online", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);
    await hub.open(fakeSocket("ws-1", "conn-B"), META);
    rec.statuses.length = 0;

    await hub.close("conn-A");

    expect(rec.statuses).toEqual([]);
    expect(hub.isOnline("ws-1")).toBe(true);

    await hub.close("conn-B");
    expect(rec.statuses.map((entry) => entry.status)).toEqual(["offline"]);
    expect(hub.isOnline("ws-1")).toBe(false);
  });
});

describe("hello metadata (AUD-H15c)", () => {
  it("persists the hello metadata once per connection", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);

    hub.markHello("conn-A", { hostname: "PC-1", osPlatform: "win32", arch: "x64", agentVersion: "1.2.3" });
    hub.markHello("conn-A", { hostname: "PC-1", osPlatform: "win32", arch: "x64", agentVersion: "1.2.3" });
    await hub.flushEffects();

    expect(rec.metas).toHaveLength(1);
    expect(rec.metas[0].workstationId).toBe("ws-1");
    expect(rec.metas[0].meta).toEqual({ hostname: "PC-1", osPlatform: "win32", arch: "x64", agentVersion: "1.2.3" });
    expect(hub.get("ws-1")?.hostname).toBe("PC-1");
  });

  it("a superseded connection's late hello cannot touch the live metadata", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);
    hub.markHello("conn-A", { hostname: "OLD-PC", osPlatform: "win32", arch: "x64", agentVersion: "0.9.0" });
    await hub.flushEffects();
    rec.metas.length = 0;

    // conn-B replaces conn-A and reports its own metadata.
    await hub.open(fakeSocket("ws-1", "conn-B"), META);
    hub.markHello("conn-B", { hostname: "PC-2", osPlatform: "linux", arch: "arm64", agentVersion: "1.4.0" });
    await hub.flushEffects();

    // conn-A's hello was already queued when the relay closed it; it must not reach the live agent.
    hub.markHello("conn-A", { hostname: "STALE", osPlatform: "stale", arch: "stale", agentVersion: "0.0.0" });
    await hub.flushEffects();

    expect(rec.metas).toHaveLength(1);
    expect(rec.metas[0].meta).toEqual({ hostname: "PC-2", osPlatform: "linux", arch: "arm64", agentVersion: "1.4.0" });
    expect(hub.get("ws-1")?.connId).toBe("conn-B");
    expect(hub.get("ws-1")?.hostname).toBe("PC-2");
    expect(hub.get("ws-1")?.osPlatform).toBe("linux");
    expect(hub.get("ws-1")?.agentVersion).toBe("1.4.0");
  });

  it("stores the resolved shell a hello carries without spending the metadata write", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);
    expect(hub.get("ws-1")?.resolvedShell).toBeUndefined();

    hub.markHello("conn-A", { resolvedShell: SHELL });
    await hub.flushEffects();

    expect(hub.get("ws-1")?.resolvedShell).toEqual(SHELL);
    // There is no column for it, so a shell-only hello must not earn the connection its one setMeta.
    expect(rec.metas).toEqual([]);
  });

  it("leaves the resolved shell unknown when the hello does not report one", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);

    hub.markHello("conn-A", { hostname: "PC-1", osPlatform: "win32", arch: "x64", agentVersion: "1.3.0" });
    await hub.flushEffects();

    expect(hub.get("ws-1")?.resolvedShell).toBeUndefined();
    expect(rec.metas).toHaveLength(1);
  });

  it("a replaced connection keeps no shell and cannot store one", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), META);
    hub.markHello("conn-A", { resolvedShell: SHELL });

    await hub.open(fakeSocket("ws-1", "conn-B"), META);
    // The new connection did not report a shell, and must not inherit the one it replaced.
    expect(hub.get("ws-1")?.resolvedShell).toBeUndefined();

    hub.markHello("conn-A", { hostname: "STALE", resolvedShell: SHELL });
    await hub.flushEffects();
    expect(hub.get("ws-1")?.resolvedShell).toBeUndefined();
    expect(hub.get("ws-1")?.hostname).toBe("unknown");
  });

  it("a new connection after close starts without a resolved shell", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    await hub.open(fakeSocket("ws-1", "conn-A"), { ...META, resolvedShell: SHELL });
    expect(hub.get("ws-1")?.resolvedShell).toEqual(SHELL);

    await hub.close("conn-A");
    expect(hub.get("ws-1")).toBeNull();

    await hub.open(fakeSocket("ws-1", "conn-B"), META);
    expect(hub.get("ws-1")?.resolvedShell).toBeUndefined();
  });
});

describe("boot and shutdown (AUD-H15d)", () => {
  it("resets online workstations at boot", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);

    expect(await hub.resetStaleStatuses()).toBe(2);
    expect(rec.resets()).toBe(1);
  });

  it("shutdown tells every agent, closes its socket and settles waiting calls", async () => {
    const rec = recorder();
    const hub = new AgentHub(rec.ports);
    const first = fakeSocket("ws-1", "conn-A");
    const second = fakeSocket("ws-2", "conn-B");
    await hub.open(first, META);
    await hub.open(second, META);
    const waiting = seed(hub, "call-9", "conn-A");

    hub.shutdown();

    expect(first.sent.map((frame) => JSON.parse(frame).type)).toEqual(["shutdown"]);
    expect(second.sent.map((frame) => JSON.parse(frame).type)).toEqual(["shutdown"]);
    expect(first.closes).toEqual([{ code: 1001, reason: "relay shutting down" }]);
    expect(waiting.rejected.map((e) => e.message)).toEqual(["relay shutting down"]);
    expect(hub.listLive()).toEqual([]);
  });
});

describe("agent log sanitiser (AUD-L04)", () => {
  it("strips newlines and control characters", () => {
    expect(sanitiseLogField("info\n[warn] forged")).toBe("info [warn] forged");
    expect(sanitiseLogField("a\r\nb")).toBe("a b");
    expect(sanitiseLogField("bell\u0007esc\u001b[31m")).toBe("bell esc [31m");
  });

  it("caps the field and refuses a non-string", () => {
    expect(sanitiseLogField("x".repeat(500)).length).toBe(201);
    expect(sanitiseLogField(42)).toBe("");
    expect(sanitiseLogField("short", 3)).toBe("sho…");
  });
});

describe("resolved shell from the hello frame (AUD-NEW-M06)", () => {
  it("accepts a valid shell and trims the executable", () => {
    expect(
      parseResolvedShell({ kind: "git-bash", executable: "  " + SHELL.executable + "  ", fallback: false }),
    ).toEqual(SHELL);
    expect(parseResolvedShell({ kind: "bash", executable: "/usr/bin/bash", fallback: true })).toEqual({
      kind: "bash",
      executable: "/usr/bin/bash",
      fallback: true,
    });
    // The seven members of the shared ShellKind union, and nothing else.
    for (const kind of ["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh", "custom"]) {
      expect(parseResolvedShell({ kind, executable: "/bin/sh", fallback: false })?.kind).toBe(kind);
    }
    expect(
      parseResolvedShell({
        kind: "bash",
        executable: "x".repeat(RESOLVED_SHELL_EXECUTABLE_MAX),
        fallback: false,
      })?.executable.length,
    ).toBe(RESOLVED_SHELL_EXECUTABLE_MAX);
  });

  it("answers undefined for anything that is not a complete, valid shell", () => {
    // A frame is untrusted JSON: absent or unknown means "not reported", never a guessed fallback.
    for (const value of [undefined, null, "bash", ["bash"], 42, true, {}]) {
      expect(parseResolvedShell(value)).toBeUndefined();
    }
    expect(parseResolvedShell({ kind: "fish", executable: "/usr/bin/fish", fallback: false })).toBeUndefined();
    expect(parseResolvedShell({ kind: "BASH", executable: "/bin/bash", fallback: false })).toBeUndefined();
    // fallback is required and must be a real boolean.
    expect(parseResolvedShell({ kind: "bash", executable: "/bin/bash" })).toBeUndefined();
    expect(parseResolvedShell({ kind: "bash", executable: "/bin/bash", fallback: "false" })).toBeUndefined();
    for (const executable of ["", "   ", 42, null, "x".repeat(RESOLVED_SHELL_EXECUTABLE_MAX + 1)]) {
      expect(parseResolvedShell({ kind: "bash", executable, fallback: false })).toBeUndefined();
    }
    // Control characters would reach the logs and the console, so the log-field rule applies here too.
    expect(parseResolvedShell({ kind: "bash", executable: "/bin/ba\u0001sh", fallback: false })).toBeUndefined();
  });
});

describe("parseSandboxTimeoutMs (hello sandboxTimeoutMs)", () => {
  it("accepts valid finite positive numbers and clamps to [1_000, 1_800_000]", () => {
    expect(parseSandboxTimeoutMs(300_000)).toBe(300_000);
    expect(parseSandboxTimeoutMs(900_000)).toBe(900_000);
    expect(parseSandboxTimeoutMs(1_800_000)).toBe(1_800_000);
    expect(parseSandboxTimeoutMs(500)).toBe(1_000);
    expect(parseSandboxTimeoutMs(99_999_999)).toBe(1_800_000);
    expect(parseSandboxTimeoutMs(300_000.9)).toBe(300_000);
  });

  it("returns undefined for missing or invalid values so older agents keep the relay default", () => {
    for (const value of [undefined, null, 0, -1, Number.NaN, Number.POSITIVE_INFINITY, "300000", {}, []]) {
      expect(parseSandboxTimeoutMs(value)).toBeUndefined();
    }
  });
});

describe("agent auth limiter (AUD-M16, AUD-V15-L06)", () => {
  it("keys workstation failures on (peer, workstationId) so an attacker IP cannot lock out the real agent", () => {
    const limiter = createAgentAuthLimiter({ maxPerAddress: 10, maxPerWorkstation: 2 });
    limiter.recordFailure("10.0.0.1", "ws-a");
    limiter.recordFailure("10.0.0.1", "ws-a");

    expect(limiter.blocked("10.0.0.1", "ws-a")).toBe(true);
    // Different peer targeting the same workstation is NOT locked out (AUD-V15-L06).
    expect(limiter.blocked("10.0.0.2", "ws-a")).toBe(false);
    expect(limiter.blocked("10.0.0.1", "ws-b")).toBe(false);
  });

  it("resets both keys after a successful authentication", () => {
    const limiter = createAgentAuthLimiter({ maxPerAddress: 1, maxPerWorkstation: 1 });
    limiter.recordFailure("10.0.0.1", "ws-a");
    expect(limiter.blocked("10.0.0.1", "ws-a")).toBe(true);

    limiter.reset("10.0.0.1", "ws-a");

    expect(limiter.blocked("10.0.0.1", "ws-a")).toBe(false);
  });

  it("keeps the bucket table under its hard cap", () => {
    const limiter = createAgentAuthLimiter({ maxEntries: 4 });
    for (let index = 0; index < 50; index += 1) limiter.recordFailure("10.0.0." + index, "ws-" + index);
    expect(limiter.size()).toBeLessThanOrEqual(4);
  });

  it("prunes an expired window lazily", () => {
    const limiter = createAgentAuthLimiter({ windowMs: 1_000, maxPerAddress: 1, maxPerWorkstation: 1 });
    limiter.recordFailure("10.0.0.1", "ws-a", 0);
    expect(limiter.blocked("10.0.0.1", "ws-a", 999)).toBe(true);
    expect(limiter.blocked("10.0.0.1", "ws-a", 1_000)).toBe(false);
    expect(limiter.size()).toBe(0);
  });

  it("keeps the address and the workstation counters separate", () => {
    const limiter = createAgentAuthLimiter({ maxPerAddress: 1, maxPerWorkstation: 5 });
    limiter.recordFailure("same-key", "same-key");
    expect(limiter.blocked("same-key", "other")).toBe(true);
    expect(limiter.blocked("other", "same-key")).toBe(false);
  });
});

describe("internal peer guard (AUD-M14)", () => {
  const request = (headers: Record<string, string> = {}) =>
    new Request("http://127.0.0.1:8120/internal/workstations", { headers });

  it("accepts a direct loopback peer, including the IPv4-mapped form", () => {
    for (const peer of ["127.0.0.1", "::1", "::ffff:127.0.0.1", "[::1]"]) {
      expect(internalPeerProblem(request(), peer)).toBeNull();
    }
  });

  it("refuses a non-loopback or unknown peer", () => {
    expect(internalPeerProblem(request(), "198.51.100.9")).not.toBeNull();
    expect(internalPeerProblem(request(), "198.51.100.52")).not.toBeNull();
    expect(internalPeerProblem(request(), "")).not.toBeNull();
  });

  it("refuses a request that carries a forwarding header", () => {
    for (const header of ["x-forwarded-for", "forwarded", "x-real-ip"]) {
      expect(internalPeerProblem(request({ [header]: "127.0.0.1" }), "127.0.0.1")).not.toBeNull();
    }
  });
});

describe("settings merge (AUD-C05)", () => {
  it("treats a blank stored apiKey as no override", () => {
    const merged = mergeSettings(new Map([["ai_review", { apiKey: "   ", baseUrl: "", model: "" }]]));
    expect(merged.aiReview.apiKey).toBe(defaultSettings().aiReview.apiKey);
  });

  it("still lets a stored key win", () => {
    const merged = mergeSettings(new Map([["ai_review", { apiKey: "sk-from-console" }]]));
    expect(merged.aiReview.apiKey).toBe("sk-from-console");
  });
});


/* --------------------------------------------------------------------------------------------------
 * REVISION_PLAN 4.1 Items 4 and 6: the admin process routes and the settings the relay reads them
 * with. The routes are driven through the real internal table with real HMAC headers and a loopback
 * peer; 'hub' is a plain exported singleton, so it is shadowed per test and restored in afterEach (the
 * object is shared with every other test file in the run).
 * ----------------------------------------------------------------------------------------------- */

const WS_ID = "00000000-0000-4000-8000-000000000001";

type RpcCall = { workstationId: string; method: AgentRpcMethod; params: Record<string, unknown>; timeoutMs: number };

/** Captured before any test shadows them: 'hub' is the one instance this run shares. */
const realHubPorts = {
  isOnline: hub.isOnline,
  rpc: hub.rpc,
  send: hub.send,
  setResolvedShell: hub.setResolvedShell,
};

/** Shadows the singleton for one test; an absent 'rpc' makes any agent call a canary. */
function shadowHub(options: { online: boolean; rpc?: (call: RpcCall) => unknown }): RpcCall[] {
  const calls: RpcCall[] = [];
  hub.isOnline = (): boolean => options.online;
  hub.rpc = async (
    workstationId: string,
    method: AgentRpcMethod,
    params: unknown,
    timeoutMs: number,
  ): Promise<unknown> => {
    const call: RpcCall = { workstationId, method, params: (params ?? {}) as Record<string, unknown>, timeoutMs };
    calls.push(call);
    if (!options.rpc) throw new Error("unexpected agent rpc: " + method);
    return options.rpc(call);
  };
  return calls;
}

afterEach(() => {
  // The singleton outlives this file: a stub left installed would corrupt every later test.
  Object.assign(hub, realHubPorts);
});

function internalRequest(method: string, path: string, body?: unknown): Promise<Response> {
  const url = new URL("http://127.0.0.1:8120" + path);
  const rawBody = body === undefined ? "" : JSON.stringify(body);
  // Signed over exactly what the relay verifies: the pathname plus the query string, and the raw body.
  const headers = internalHeaders(INTERNAL_API_SECRET, method, url.pathname + url.search, rawBody);
  const request = new Request(url, { method, headers, ...(rawBody === "" ? {} : { body: rawBody }) });
  return handleInternalRequest(request, url, "127.0.0.1");
}

describe("the internal process routes (REVISION_PLAN 4.1 Item 4)", () => {
  it("lists every background process with admin: true and a 10 s leash", async () => {
    const calls = shadowHub({ online: true, rpc: () => ({ processes: [{ procId: "proc-1" }] }) });

    const response = await internalRequest("GET", RELAY_INTERNAL_PATHS.workstationProcesses(WS_ID));

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, data: { processes: [{ procId: "proc-1" }] } });
    expect(calls).toEqual([
      { workstationId: WS_ID, method: "proc.list", params: { includeAll: true }, timeoutMs: 10_000 },
    ]);
  });

  it("reads one process status with the requested tail and a 10 s leash", async () => {
    const calls = shadowHub({ online: true, rpc: () => ({ procId: "proc-7", running: false }) });
    const path = RELAY_INTERNAL_PATHS.workstationProcessStatus(WS_ID, "proc-7") + "?tailLines=25";

    const response = await internalRequest("GET", path);

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ ok: true, data: { procId: "proc-7", running: false } });
    expect(calls).toEqual([
      {
        workstationId: WS_ID,
        method: "proc.status",
        params: { procId: "proc-7", admin: true, tailLines: 25 },
        timeoutMs: 10_000,
      },
    ]);
  });

  it("soft-stops with the grace budget and a 20 s leash", async () => {
    const calls = shadowHub({ online: true, rpc: () => ({ procId: "proc-7", stopped: true, stillRunning: false }) });
    const path = RELAY_INTERNAL_PATHS.workstationProcessStop(WS_ID, "proc-7");

    const response = await internalRequest("POST", path, { graceMs: 250 });

    expect(response.status).toBe(200);
    expect(calls).toEqual([
      {
        workstationId: WS_ID,
        method: "proc.stop",
        params: { procId: "proc-7", admin: true, graceMs: 250 },
        timeoutMs: 20_000,
      },
    ]);
  });

  it("kills with the requested signal and a 10 s leash", async () => {
    const calls = shadowHub({ online: true, rpc: () => ({ procId: "proc-7", killed: true }) });
    const path = RELAY_INTERNAL_PATHS.workstationProcessKill(WS_ID, "proc-7");

    const response = await internalRequest("POST", path, { signal: "SIGTERM" });

    expect(response.status).toBe(200);
    expect(calls).toEqual([
      {
        workstationId: WS_ID,
        method: "proc.kill",
        params: { procId: "proc-7", admin: true, signal: "SIGTERM" },
        timeoutMs: 10_000,
      },
    ]);
  });

  it("answers every process route with 409 workstation_offline while the agent is away", async () => {
    const calls = shadowHub({ online: false });
    const cases: Array<[string, string, unknown]> = [
      ["GET", RELAY_INTERNAL_PATHS.workstationProcesses(WS_ID), undefined],
      ["GET", RELAY_INTERNAL_PATHS.workstationProcessStatus(WS_ID, "proc-7"), undefined],
      ["POST", RELAY_INTERNAL_PATHS.workstationProcessStop(WS_ID, "proc-7"), { graceMs: 0 }],
      ["POST", RELAY_INTERNAL_PATHS.workstationProcessKill(WS_ID, "proc-7"), { signal: "SIGKILL" }],
    ];

    for (const [method, path, body] of cases) {
      const response = await internalRequest(method, path, body);

      expect(response.status).toBe(409);
      expect(await response.json()).toMatchObject({ ok: false, error: { code: "workstation_offline" } });
    }
    // An offline agent is a refusal, never a queued RPC.
    expect(calls).toEqual([]);
  });

  it("refuses a method, a tail and a signal the agent must not receive", async () => {
    const calls = shadowHub({ online: true, rpc: () => ({}) });

    const wrongMethod = await internalRequest("DELETE", RELAY_INTERNAL_PATHS.workstationProcesses(WS_ID));
    expect(wrongMethod.status).toBe(405);
    expect(await wrongMethod.json()).toMatchObject({ ok: false, error: { code: "method_not_allowed" } });

    const zeroTail = await internalRequest(
      "GET",
      RELAY_INTERNAL_PATHS.workstationProcessStatus(WS_ID, "proc-7") + "?tailLines=0",
    );
    expect(zeroTail.status).toBe(400);
    expect(await zeroTail.json()).toMatchObject({ ok: false, error: { code: "invalid_tail_lines" } });

    // The agent hands the signal name straight to the OS, so an arbitrary string must die here.
    const badSignal = await internalRequest("POST", RELAY_INTERNAL_PATHS.workstationProcessKill(WS_ID, "proc-7"), {
      signal: "; rm -rf /",
    });
    expect(badSignal.status).toBe(400);
    expect(await badSignal.json()).toMatchObject({ ok: false, error: { code: "invalid_signal" } });

    expect(calls).toEqual([]);
  });

  it("reports a failed RPC as 502 instead of pretending the process is gone", async () => {
    shadowHub({
      online: true,
      rpc: () => {
        throw new Error("agent_error: proc table unavailable");
      },
    });

    const response = await internalRequest("GET", RELAY_INTERNAL_PATHS.workstationProcesses(WS_ID));

    expect(response.status).toBe(502);
    expect(await response.json()).toMatchObject({ ok: false, error: { code: "rpc_failed" } });
  });
});

describe("settings carry the normalised AI review policy (REVISION_PLAN 4.1 Item 6)", () => {
  it("gives default settings the shipped policy as a fresh object", () => {
    const first = defaultSettings();
    const second = defaultSettings();

    expect(first.aiReview.policy).toEqual(DEFAULT_AI_REVIEW_POLICY);
    // A shared reference would let one caller's edit rewrite the default for every later request.
    expect(first.aiReview.policy).not.toBe(second.aiReview.policy);
    expect(first.aiReview.policy.concernActions).not.toBe(second.aiReview.policy.concernActions);
  });

  it("normalises a stored policy instead of trusting the row (AUD-V15-L05)", () => {
    const stored = mergeSettings(
      new Map([
        [
          "ai_review",
          {
            policy: {
              allowedRules: ["  keep the diff small  ", 42, ""],
              maxAutoApproveRisk: "critical",
              minApproveProbability: 5,
              concernActions: { destructive: "allow", ambiguous_intent: "allow" },
              customInstructions: "x".repeat(5_000),
            },
          },
        ],
      ]),
    );
    const policy = stored.aiReview.policy;

    expect(policy.allowedRules).toEqual(["keep the diff small"]);
    // critical is never a ceiling, 5 is not a probability and 5,000 characters is not a prompt.
    expect(policy.maxAutoApproveRisk).toBe("medium");
    expect(policy.minApproveProbability).toBe(0.99);
    expect(policy.customInstructions.length).toBe(2_000);
    // AUD-V15-L05: legacy "allow" degrades safely to each concern's shipped default ("reject" / "escalate").
    expect(policy.concernActions.destructive).toBe("reject");
    expect(policy.concernActions.ambiguous_intent).toBe("escalate");
    expect(policy.concernActions.prompt_injection).toBe(DEFAULT_AI_REVIEW_POLICY.concernActions.prompt_injection);

    // Legacy "high" maxAutoApproveRisk degrades to "medium" and low probabilities clamp to 0.6.
    const legacyLow = mergeSettings(
      new Map([
        [
          "ai_review",
          {
            policy: {
              maxAutoApproveRisk: "high",
              minApproveProbability: 0.5,
            },
          },
        ],
      ]),
    ).aiReview.policy;
    expect(legacyLow?.maxAutoApproveRisk).toBe("medium");
    expect(legacyLow?.minApproveProbability).toBe(0.6);
  });

  it("falls back to the shipped policy when the stored row has none", () => {
    const stored = mergeSettings(new Map([["ai_review", { apiKey: "sk-live" }]]));

    expect(stored.aiReview.policy).toEqual(DEFAULT_AI_REVIEW_POLICY);
  });
});

/* --------------------------------------------------------------------------------------------------
 * v1.6.0 Relay hub, WS upgrade, SQL and internal API regressions (AUD-V15-C03, M09, M11, L04, L06, L07).
 * ----------------------------------------------------------------------------------------------- */

const prevShared = await import("@ai-chat-workstation/shared");
const prevExecute = prevShared.execute;
const prevQueryOne = prevShared.queryOne;
const prevQuery = prevShared.query;
let executeCapture: ((sql: string, params: unknown[]) => unknown) | null = null;
let queryOneCapture: ((sql: string, params: unknown[]) => unknown) | null = null;
let queryCapture: ((sql: string, params: unknown[]) => unknown[]) | null = null;
mock.module("@ai-chat-workstation/shared", () => ({
  ...prevShared,
  execute: async (sql: string, params: unknown[] = []) =>
    executeCapture ? executeCapture(sql, params) : prevExecute(sql, params),
  queryOne: async (sql: string, params: unknown[] = []) =>
    queryOneCapture ? queryOneCapture(sql, params) : prevQueryOne(sql, params),
  query: async (sql: string, params: unknown[] = []) =>
    queryCapture ? queryCapture(sql, params) : prevQuery(sql, params),
}));

describe("addWorkstationLocalSkillsDir SQL encoding (AUD-V15-C03)", () => {
  it("uses JSON_ARRAY_APPEND(..., '$', ?) without wrapping the appended value in JSON_QUOTE(?)", async () => {
    const captured: Array<{ sql: string; params: unknown[] }> = [];
    executeCapture = (sql, params) => {
      captured.push({ sql, params });
      return { affectedRows: 1 };
    };
    try {
      await addWorkstationLocalSkillsDir(WS_ID, "/work/skills");
    } finally {
      executeCapture = null;
    }

    expect(captured).toHaveLength(1);
    const [{ sql, params }] = captured;
    expect(params).toEqual(["/work/skills", "/work/skills", WS_ID]);
    // JSON_QUOTE(?) stays in JSON_CONTAINS (which requires JSON text), NOT inside JSON_ARRAY_APPEND.
    expect(sql).toContain("JSON_CONTAINS(COALESCE(local_skills_dirs, JSON_ARRAY()), JSON_QUOTE(?))");
    expect(sql).toContain("JSON_ARRAY_APPEND(COALESCE(local_skills_dirs, JSON_ARRAY()), '$', ?)");
    expect(sql).not.toMatch(/JSON_ARRAY_APPEND\([^)]*JSON_QUOTE/i);
  });
});

describe("agent socket open liveness, single hello.ack and hello sanitisation (AUD-V15-M09, M11)", () => {
  it("hub.open checks readyState !== OPEN before evicting an active connection with 4000", async () => {
    const rec = recorder();
    const localHub = new AgentHub(rec.ports);
    const healthy = fakeSocket("ws-live", "conn-healthy");
    await localHub.open(healthy, META);
    rec.statuses.length = 0;

    const dead = fakeSocket("ws-live", "conn-dead");
    dead.readyState = 3; // CLOSED
    expect(await localHub.open(dead, META)).toBeNull();

    // Healthy connection was never evicted or closed with 4000, and remains online.
    expect(healthy.closes).toEqual([]);
    expect(localHub.isOnline("ws-live")).toBe(true);
    expect(localHub.get("ws-live")?.connId).toBe("conn-healthy");
    expect(rec.statuses).toEqual([]);

    // Generation was not bumped by the dead open, so a later normal close still persists offline.
    await localHub.close("conn-healthy");
    expect(rec.statuses.map((s) => s.status)).toEqual(["offline"]);
  });

  it("handleAgentOpen registers without sending hello.ack and handleAgentMessage sends hello.ack only once", async () => {
    const rec = recorder();
    const hubAny = hub as unknown as { ports: AgentHubPorts };
    const origPorts = hubAny.ports;
    hubAny.ports = rec.ports;

    const initialConfig: AgentConfig = {
      id: "ws-hello-once",
      activeFolder: "/work/app",
      allowedDirectories: ["/work"],
      localSkillsDirs: [],
      blockedCommands: [],
      blockedCommandsEnabled: true,
      shellPreference: { shell: "bash" },
      permissionMode: "request_review",
    };
    const ws = fakeSocket("ws-hello-once", "conn-hello-once");
    ws.data.meta = META;
    ws.data.initialConfig = initialConfig;

    try {
      await handleAgentOpen(ws);
      expect(hub.isOnline("ws-hello-once")).toBe(true);
      // handleAgentOpen must not emit hello.ack prematurely.
      expect(ws.sent).toEqual([]);

      const helloFrame = JSON.stringify({
        type: "hello",
        protocolVersion: 8,
        hostname: "dev-box",
        osPlatform: "linux",
        arch: "x64",
        agentVersion: "1.6.0",
        resolvedShell: SHELL,
      });
      handleAgentMessage(ws, helloFrame);
      handleAgentMessage(ws, helloFrame);
      await Bun.sleep(10);
      await hub.flushEffects();

      const acks = ws.sent
        .map((raw) => JSON.parse(raw) as { type: string; workstationId: string; config: AgentConfig })
        .filter((frame) => frame.type === "hello.ack");
      expect(acks).toHaveLength(1);
      expect(acks[0].workstationId).toBe("ws-hello-once");
      expect(acks[0].config).toEqual(initialConfig);
    } finally {
      await handleAgentClose(ws);
      await hub.flushEffects();
      hubAny.ports = origPorts;
    }
  });

  it("sanitiseHelloField strips control chars, <, >, newlines and enforces column widths", async () => {
    expect(sanitiseHelloField("host</workstation>\r\n\u0000\u001b\u007f\u2028\u2029name", HELLO_META_MAX.hostname)).toBe(
      "host/workstationname",
    );
    expect(sanitiseHelloField("x".repeat(400), HELLO_META_MAX.hostname)?.length).toBe(255);
    expect(sanitiseHelloField("x".repeat(100), HELLO_META_MAX.osPlatform)?.length).toBe(64);
    expect(sanitiseHelloField("x".repeat(100), HELLO_META_MAX.arch)?.length).toBe(32);
    expect(sanitiseHelloField("x".repeat(100), HELLO_META_MAX.agentVersion)?.length).toBe(32);
    expect(sanitiseHelloField("<>\r\n\u0000", 64)).toBeUndefined();
    expect(sanitiseHelloField(123, 64)).toBeUndefined();

    const rec = recorder();
    const localHub = new AgentHub(rec.ports);
    await localHub.open(fakeSocket("ws-san", "conn-san"), META);
    localHub.markHello("conn-san", {
      hostname: "pc\n<injected>",
      osPlatform: "win32\r\n",
      arch: "<x64>",
      agentVersion: "1.6.0\u0007",
    });
    await localHub.flushEffects();
    expect(rec.metas).toHaveLength(1);
    expect(rec.metas[0].meta).toEqual({
      hostname: "pcinjected",
      osPlatform: "win32",
      arch: "x64",
      agentVersion: "1.6.0",
    });
  });
});

describe("config.apply shell update, admin disconnect 4001 and upgrade header caps (AUD-V15-L04, L06)", () => {
  it("pushConfig updates hub.setResolvedShell when config.apply returns a valid resolvedShell (AUD-V15-L04)", async () => {
    const newShell: ResolvedShell = { kind: "pwsh", executable: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", fallback: false };
    const shellUpdates: Array<{ id: string; shell: ResolvedShell | undefined }> = [];
    shadowHub({
      online: true,
      rpc: () => ({ localSkillsDirs: [], resolvedShell: newShell }),
    });
    hub.setResolvedShell = (id, resolvedShell) => {
      shellUpdates.push({ id, shell: resolvedShell });
    };

    const config: AgentConfig = {
      id: WS_ID,
      activeFolder: "/work/app",
      allowedDirectories: ["/work"],
      localSkillsDirs: [],
      blockedCommands: [],
      blockedCommandsEnabled: true,
      shellPreference: { shell: "pwsh" },
      permissionMode: "request_review",
    };
    const res = await internalRequest("POST", RELAY_INTERNAL_PATHS.workstationConfig(WS_ID), { config });
    expect(res.status).toBe(200);
    expect(shellUpdates).toEqual([{ id: WS_ID, shell: newShell }]);

    // Invalid resolvedShell payload from agent does not clobber hub state.
    shellUpdates.length = 0;
    shadowHub({
      online: true,
      rpc: () => ({ localSkillsDirs: [], resolvedShell: { kind: "not-a-shell", executable: "", fallback: "no" } }),
    });
    hub.setResolvedShell = (id, resolvedShell) => {
      shellUpdates.push({ id, shell: resolvedShell });
    };
    const res2 = await internalRequest("POST", RELAY_INTERNAL_PATHS.workstationConfig(WS_ID), { config });
    expect(res2.status).toBe(200);
    expect(shellUpdates).toEqual([]);

    // Direct AgentHub.setResolvedShell updates live connection in-place.
    const localHub = new AgentHub(recorder().ports);
    await localHub.open(fakeSocket("ws-sh", "conn-sh"), META);
    localHub.setResolvedShell("ws-sh", newShell);
    expect(localHub.get("ws-sh")?.resolvedShell).toEqual(newShell);
  });

  it("hub.disconnect closes with terminal code 4001, forgets immediately and fails pending RPCs (AUD-V15-L06)", async () => {
    expect(ADMIN_DISCONNECT_CLOSE_CODE).toBe(4001);
    const rec = recorder();
    const localHub = new AgentHub(rec.ports);
    const ws = fakeSocket("ws-disc", "conn-disc");
    await localHub.open(ws, META);
    rec.statuses.length = 0;
    rec.events.length = 0;
    const waiting = seed(localHub, "call-disc", "conn-disc");

    expect(localHub.disconnect("ws-disc")).toBe(true);
    // Forgotten immediately before socket close event arrives.
    expect(localHub.isOnline("ws-disc")).toBe(false);
    expect(localHub.get("ws-disc")).toBeNull();
    expect(ws.sent.map((frame) => JSON.parse(frame).type)).toEqual(["shutdown"]);
    expect(ws.closes).toEqual([{ code: 4001, reason: "disconnected by admin" }]);
    expect(waiting.rejected.map((e) => e.message)).toEqual(["disconnected by admin"]);

    await localHub.flushEffects();
    expect(rec.statuses.map((s) => s.status)).toEqual(["offline"]);
    expect(rec.events.some((e) => e.type === "workstation.status")).toBe(true);

    // Subsequent close event and second disconnect are idempotent no-ops.
    rec.statuses.length = 0;
    await localHub.close("conn-disc");
    expect(rec.statuses).toEqual([]);
    expect(localHub.disconnect("ws-disc")).toBe(false);
  });

  it("handleAgentUpgrade rejects oversized workstationId and token immediately with 401 (AUD-V15-L06)", async () => {
    expect(MAX_WORKSTATION_ID_LEN).toBe(36);
    expect(MAX_AGENT_TOKEN_LEN).toBe(256);

    let upgradeCalls = 0;
    const fakeServer = {
      requestIP: () => ({ address: "198.51.100.77", family: "IPv4", port: 50000 }),
      upgrade: () => {
        upgradeCalls += 1;
        return true;
      },
    } as unknown as Server<AgentSocketData>;

    const oversizedId = new Request("http://127.0.0.1:8120/ws/agent", {
      headers: {
        upgrade: "websocket",
        "x-workstation-id": "w".repeat(MAX_WORKSTATION_ID_LEN + 1),
        authorization: "Bearer valid-length-token",
      },
    });
    const r1 = await handleAgentUpgrade(oversizedId, fakeServer);
    expect(r1?.status).toBe(401);
    expect(await r1?.json()).toEqual({ error: "agent authentication failed" });

    const oversizedToken = new Request("http://127.0.0.1:8120/ws/agent", {
      headers: {
        upgrade: "websocket",
        "x-workstation-id": WS_ID,
        authorization: "Bearer " + "t".repeat(MAX_AGENT_TOKEN_LEN + 1),
      },
    });
    const r2 = await handleAgentUpgrade(oversizedToken, fakeServer);
    expect(r2?.status).toBe(401);
    expect(await r2?.json()).toEqual({ error: "agent authentication failed" });

    expect(upgradeCalls).toBe(0);
  });

  it("handleAgentUpgrade rejects non-GET with 405 and missing Upgrade: websocket with 426 before auth (AUD-V20-M02)", async () => {
    let upgradeCalls = 0;
    const fakeServer = {
      requestIP: () => ({ address: "198.51.100.88", family: "IPv4", port: 50001 }),
      upgrade: () => {
        upgradeCalls += 1;
        return true;
      },
    } as unknown as Server<AgentSocketData>;

    const postReq = new Request("http://127.0.0.1:8120/ws/agent", {
      method: "POST",
      headers: {
        upgrade: "websocket",
        "x-workstation-id": WS_ID,
        authorization: "Bearer some-token",
      },
    });
    const postRes = await handleAgentUpgrade(postReq, fakeServer);
    expect(postRes?.status).toBe(405);
    expect(postRes?.headers.get("allow")).toBe("GET");

    const plainGet = new Request("http://127.0.0.1:8120/ws/agent", {
      headers: {
        "x-workstation-id": WS_ID,
        authorization: "Bearer some-token",
      },
    });
    const plainRes = await handleAgentUpgrade(plainGet, fakeServer);
    expect(plainRes?.status).toBe(426);
    expect(plainRes?.headers.get("upgrade")).toBe("websocket");

    expect(upgradeCalls).toBe(0);
  });
});

describe("internal API malformed percent-encoding, preflight auth and body caps (AUD-V15-L07)", () => {
  it("returns 400 (never 500) on malformed percent-encoding in route parameters", async () => {
    const userId = "11111111-1111-4111-8111-111111111111";
    const cases: Array<[string, string, string]> = [
      ["POST", "/internal/workstations/%E0%A4%A/config", "invalid_workstation_id"],
      ["GET", "/internal/workstations/%E0%A4%A/processes", "invalid_workstation_id"],
      ["GET", "/internal/workstations/" + WS_ID + "/processes/%E0%A4%A", "invalid_proc_id"],
      ["POST", "/internal/approvals/%E0%A4%A/decision", "invalid_approval_id"],
      ["GET", `/internal/users/%E0%A4%A/skills/global`, "invalid_user_id"],
      ["GET", `/internal/users/${userId}/skills/global/%E0%A4%A`, "invalid_name"],
      ["GET", `/internal/users/${userId}/mcps/global/%E0%A4%A`, "invalid_name"],
    ];
    for (const [method, pathname, expectedCode] of cases) {
      const res = await internalRequest(method, pathname);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ ok: false, error: { code: expectedCode } });
    }
  });

  it("rejects missing or invalid HMAC headers BEFORE reading any body bytes", async () => {
    let bodyPulled = false;
    const canaryBody = () =>
      new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            bodyPulled = true;
            controller.enqueue(new Uint8Array([0x7b, 0x7d]));
            controller.close();
          },
        },
        // highWaterMark: 0 prevents WHATWG Streams from eagerly calling pull() at construction time.
        { highWaterMark: 0 },
      );

    const url = new URL("http://127.0.0.1:8120/internal/settings/invalidate");

    // 1. Missing headers altogether
    const reqMissing = new Request(url, { method: "POST", body: canaryBody() });
    const rMissing = await handleInternalRequest(reqMissing, url, "127.0.0.1");
    expect(rMissing.status).toBe(401);
    expect(reqMissing.bodyUsed).toBe(false);
    expect(bodyPulled).toBe(false);

    // 2. Malformed nonce
    const reqBadNonce = new Request(url, {
      method: "POST",
      headers: {
        [INTERNAL_TIMESTAMP_HEADER]: String(Date.now()),
        [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
        [INTERNAL_NONCE_HEADER]: "not-hex!",
      },
      body: canaryBody(),
    });
    const rBadNonce = await handleInternalRequest(reqBadNonce, url, "127.0.0.1");
    expect(rBadNonce.status).toBe(401);
    expect(reqBadNonce.bodyUsed).toBe(false);
    expect(bodyPulled).toBe(false);

    // 3. Expired timestamp
    const reqExpired = new Request(url, {
      method: "POST",
      headers: {
        [INTERNAL_TIMESTAMP_HEADER]: String(Date.now() - 10 * 60_000),
        [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
        [INTERNAL_NONCE_HEADER]: "0123456789abcdef0123456789abcdef",
      },
      body: canaryBody(),
    });
    const rExpired = await handleInternalRequest(reqExpired, url, "127.0.0.1");
    expect(rExpired.status).toBe(401);
    expect(reqExpired.bodyUsed).toBe(false);
    expect(bodyPulled).toBe(false);
  });

  it("returns 413 payload_too_large when /internal/* body exceeds MAX_INTERNAL_BODY_BYTES", async () => {
    expect(MAX_INTERNAL_BODY_BYTES).toBe(5 * 1024 * 1024);
    const url = new URL("http://127.0.0.1:8120/internal/skills/global");
    const preflightHeaders = {
      [INTERNAL_TIMESTAMP_HEADER]: String(Date.now()),
      [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
      [INTERNAL_NONCE_HEADER]: "abcdef0123456789abcdef0123456789",
    };

    // Declared Content-Length over cap.
    const declaredRes = await handleInternalRequest(
      new Request(url, {
        method: "POST",
        headers: { ...preflightHeaders, "content-length": String(MAX_INTERNAL_BODY_BYTES + 1) },
        body: "{}",
      }),
      url,
      "127.0.0.1",
    );
    expect(declaredRes.status).toBe(413);
    expect(await declaredRes.json()).toMatchObject({ ok: false, error: { code: "payload_too_large" } });

    // Streaming body over cap without Content-Length cancels stream and answers 413.
    let cancelled = false;
    let emitted = 0;
    const chunk = new Uint8Array(1024 * 1024); // 1 MiB
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        emitted += 1;
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });
    const streamRes = await handleInternalRequest(
      new Request(url, {
        method: "POST",
        headers: {
          ...preflightHeaders,
          [INTERNAL_NONCE_HEADER]: "fedcba9876543210fedcba9876543210",
        },
        body: stream,
      }),
      url,
      "127.0.0.1",
    );
    expect(streamRes.status).toBe(413);
    expect(await streamRes.json()).toMatchObject({ ok: false, error: { code: "payload_too_large" } });
    expect(cancelled).toBe(true);
    expect(emitted).toBe(6); // 6 MiB > 5 MiB triggers immediate cancel
  });
});

describe("v2.1.0 relay WS, OAuth authorize & internal API regressions (AUD-V20-M02, M05, M06, I01, I02, L15)", () => {
  it("AUD-V20-M02: authLimiter.reset() unbumps only 1 IP slot and preserves prior failures from the same IP", () => {
    const limiter = createAgentAuthLimiter({ maxPerAddress: 4, maxPerWorkstation: 10 });
    const now = 100_000;
    // 3 failures from the same IP against workstation A
    limiter.recordFailure("198.51.100.5", "ws-a", now);
    limiter.recordFailure("198.51.100.5", "ws-a", now);
    limiter.recordFailure("198.51.100.5", "ws-a", now);
    // 1 pre-reserved slot for legitimate workstation B that succeeds -> reset() unbumps ONLY that 1 slot
    limiter.recordFailure("198.51.100.5", "ws-b", now);
    expect(limiter.blocked("198.51.100.5", "ws-c", now)).toBe(true);
    limiter.reset("198.51.100.5", "ws-b", now);
    // Count is back to 3 (not 0!): one more failure hits maxPerAddress=4 and blocks immediately!
    expect(limiter.blocked("198.51.100.5", "ws-c", now)).toBe(false);
    limiter.recordFailure("198.51.100.5", "ws-a", now);
    expect(limiter.blocked("198.51.100.5", "ws-c", now)).toBe(true);
  });

  it("AUD-V20-M06: handleAgentUpgrade re-checks getAgentTokenHash after Argon2id and rejects with 401 on mid-verify rotation or deletion", async () => {
    const wsId = "11111111-1111-4111-8111-111111111111";
    const ownerId = "22222222-2222-4222-8222-222222222222";
    const token = "valid-agent-secret-token-for-m06-test";
    const hash = await Bun.password.hash(token, { algorithm: "argon2id" });
    const rotatedHash = await Bun.password.hash("rotated-other-token", { algorithm: "argon2id" });

    const wsRow = {
      id: wsId,
      owner_user_id: ownerId,
      name: "box",
      hostname: "box",
      os_platform: "linux",
      arch: "x64",
      agent_version: "2.1.0",
      status: "offline",
      last_seen_at: null,
      active_folder: "/work",
      allowed_directories: JSON.stringify(["/work"]),
      local_skills_dirs: JSON.stringify([]),
      local_mcps_dirs: JSON.stringify([]),
      blocked_commands: JSON.stringify([]),
      blocked_commands_enabled: 1,
      shell_preference: JSON.stringify({ shell: "bash" }),
      permission_mode: "request_review",
      full_access_acknowledged_at: null,
      is_default: 0,
      created_at: "2026-01-01 00:00:00",
      updated_at: "2026-01-01 00:00:00",
    };

    let upgradeCalls = 0;
    const makeServer = (ip: string) =>
      ({
        requestIP: () => ({ address: ip, family: "IPv4", port: 51000 }),
        upgrade: () => {
          upgradeCalls += 1;
          return true;
        },
      }) as unknown as Server<AgentSocketData>;

    const makeUpgradeReq = () =>
      new Request("http://127.0.0.1:8120/ws/agent", {
        headers: {
          upgrade: "websocket",
          "x-workstation-id": wsId,
          authorization: `Bearer ${token}`,
        },
      });

    // Case 1: token rotated mid-verify (second getAgentTokenHash returns rotatedHash) -> 401, zero upgrades
    let hashReads = 0;
    queryOneCapture = (sql) => {
      if (sql.includes("agent_token_hash")) {
        hashReads += 1;
        return { agent_token_hash: hashReads === 1 ? hash : rotatedHash };
      }
      return wsRow;
    };
    try {
      const resRotated = await handleAgentUpgrade(makeUpgradeReq(), makeServer("198.51.100.61"));
      expect(resRotated?.status).toBe(401);
      expect(hashReads).toBe(2);
      expect(upgradeCalls).toBe(0);

      // Case 2: workstation deleted / owner deactivated mid-verify (second read returns null) -> 401
      hashReads = 0;
      queryOneCapture = (sql) => {
        if (sql.includes("agent_token_hash")) {
          hashReads += 1;
          return hashReads === 1 ? { agent_token_hash: hash } : null;
        }
        return wsRow;
      };
      const resDeleted = await handleAgentUpgrade(makeUpgradeReq(), makeServer("198.51.100.62"));
      expect(resDeleted?.status).toBe(401);
      expect(hashReads).toBe(2);
      expect(upgradeCalls).toBe(0);

      // Case 3: token unchanged across both reads -> upgrade succeeds!
      hashReads = 0;
      queryOneCapture = (sql) => {
        if (sql.includes("agent_token_hash")) {
          hashReads += 1;
          return { agent_token_hash: hash };
        }
        return wsRow;
      };
      const resOk = await handleAgentUpgrade(makeUpgradeReq(), makeServer("198.51.100.63"));
      expect(resOk).toBeUndefined();
      expect(hashReads).toBe(2);
      expect(upgradeCalls).toBe(1);
    } finally {
      queryOneCapture = null;
    }
  });

  it("AUD-V20-M05: POST /oauth/authorize gives identical error for wrong password vs non-owner client and throttles NFKD username variants in one bucket", async () => {
    const ownerA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const ownerB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const realPassword = "correct-password-for-m05";
    const realHash = await Bun.password.hash(realPassword, { algorithm: "argon2id" });
    const redirectUri = "https://gemini.example.com/oauth/cb";
    const challenge = "a".repeat(43);

    const clientOwnedByA = {
      id: "c-row-a",
      owner_user_id: ownerA,
      client_id: "client-owned-by-a",
      client_secret_hash: "$argon2id$placeholder",
      name: "Client A",
      description: null,
      redirect_uris: JSON.stringify([redirectUri]),
      grant_types: JSON.stringify(["authorization_code", "refresh_token"]),
      scopes: JSON.stringify(["mcp"]),
      is_active: 1,
      owner_active: 1,
    };
    const userB = {
      id: ownerB,
      username: "userb_m05",
      email: "userb@example.com",
      password_hash: realHash,
      is_active: 1,
    };

    const buildAuthorizePost = (username: string, password: string): Request => {
      const cookie = newConsentCookie();
      const csrf = consentCsrfToken(
        {
          clientId: clientOwnedByA.client_id,
          redirectUri,
          scope: "mcp",
          state: "st-1",
          codeChallenge: challenge,
          codeChallengeMethod: "S256",
          responseType: "code",
          resource: null,
        },
        cookie,
      );
      const body = new URLSearchParams({
        response_type: "code",
        client_id: clientOwnedByA.client_id,
        redirect_uri: redirectUri,
        scope: "mcp",
        state: "st-1",
        code_challenge: challenge,
        code_challenge_method: "S256",
        csrf,
        decision: "approve",
        username,
        password,
      });
      return new Request("https://relay.test/oauth/authorize", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          cookie: consentCookieHeader(cookie).split(";")[0]!,
        },
        body: body.toString(),
      });
    };

    queryOneCapture = (sql) => {
      if (sql.includes("FROM oauth_clients")) return clientOwnedByA;
      if (sql.includes("FROM admin_users")) return userB;
      return null;
    };
    try {
      const url = new URL("https://relay.test/oauth/authorize");
      // 1. Wrong password for userB on clientOwnedByA
      const wrongPwRes = await handleOAuthRequest(
        buildAuthorizePost("userb_m05", "totally-wrong-password"),
        url,
        "198.51.100.71",
      );
      expect(wrongPwRes?.status).toBe(200);
      const wrongPwHtml = await wrongPwRes!.text();
      expect(wrongPwHtml).toContain("Invalid username or password.");

      // 2. VALID password for userB on clientOwnedByA (non-owner client!) -> identical message, no oracle
      const nonOwnerRes = await handleOAuthRequest(
        buildAuthorizePost("userb_m05", realPassword),
        url,
        "198.51.100.72",
      );
      expect(nonOwnerRes?.status).toBe(200);
      const nonOwnerHtml = await nonOwnerRes!.text();
      expect(nonOwnerHtml).toContain("Invalid username or password.");
      expect(nonOwnerHtml).not.toContain("does not own");

      // 3. NFKD username throttling folds accent variants into ONE bucket across distinct IPs
      expect(normalizeUsernameThrottleKey("ádmin")).toBe("admin");
      expect(normalizeUsernameThrottleKey("àdmin")).toBe("admin");
      expect(normalizeUsernameThrottleKey("ADMIN")).toBe("admin");

      const freshBase = `nfkd_bucket_${Date.now()}`;
      const accentVariants = [
        `${freshBase}_a`,
        `${freshBase}_á`,
        `${freshBase}_à`,
        `${freshBase}_â`,
        `${freshBase}_ä`,
        `${freshBase}_A`,
        `${freshBase}_Á`,
        `${freshBase}_À`,
        `${freshBase}_Â`,
        `${freshBase}_Ä`,
      ];
      expect(accentVariants).toHaveLength(AUTHORIZE_USER_RATE_LIMIT);
      for (let i = 0; i < AUTHORIZE_USER_RATE_LIMIT; i += 1) {
        const r = await handleOAuthRequest(
          buildAuthorizePost(accentVariants[i]!, "short-pw"),
          url,
          `203.0.113.${10 + i}`,
        );
        expect(r?.status).toBe(200);
      }
      const blocked = await handleOAuthRequest(
        buildAuthorizePost(`${freshBase}_a`, "short-pw"),
        url,
        "203.0.113.99",
      );
      expect(blocked?.status).toBe(429);
    } finally {
      queryOneCapture = null;
    }
  });

  it("AUD-V20-I01, I02 & L15: internal routes enforce 16 MiB upload cap vs 5 MiB general cap, require ownerUserId on approval decision, and serve GET /internal/settings/ai-review-status", async () => {
    expect(MAX_INTERNAL_BODY_BYTES).toBe(5 * 1024 * 1024);
    expect(MAX_INTERNAL_UPLOAD_BODY_BYTES).toBe(16 * 1024 * 1024);

    const userId = "11111111-1111-4111-8111-111111111111";
    const preflightHeaders = {
      [INTERNAL_TIMESTAMP_HEADER]: String(Date.now()),
      [INTERNAL_SIGNATURE_HEADER]: "0".repeat(64),
      [INTERNAL_NONCE_HEADER]: "1234567890abcdef1234567890abcdef",
    };

    // 1. Upload endpoint rejects >16 MiB with 413, while accepting 6 MiB (>5 MiB) past the body-cap preflight (fails later at HMAC signature mismatch 401, not 413).
    const uploadUrl = new URL(`http://127.0.0.1:8120${RELAY_INTERNAL_PATHS.userGlobalMcps(userId)}`);
    const over16 = await handleInternalRequest(
      new Request(uploadUrl, {
        method: "POST",
        headers: { ...preflightHeaders, "content-length": String(MAX_INTERNAL_UPLOAD_BODY_BYTES + 1) },
        body: "{}",
      }),
      uploadUrl,
      "127.0.0.1",
    );
    expect(over16.status).toBe(413);

    const sixMiBOnUpload = await handleInternalRequest(
      new Request(uploadUrl, {
        method: "POST",
        headers: {
          ...preflightHeaders,
          [INTERNAL_NONCE_HEADER]: "2234567890abcdef1234567890abcdef",
          "content-length": String(6 * 1024 * 1024),
        },
        body: "{}",
      }),
      uploadUrl,
      "127.0.0.1",
    );
    // Passes the 16 MiB Content-Length gate and reaches HMAC signature verification (401), NOT 413!
    expect(sixMiBOnUpload.status).toBe(401);

    // Same 6 MiB on a general internal endpoint is immediately rejected with 413.
    const generalUrl = new URL(`http://127.0.0.1:8120${RELAY_INTERNAL_PATHS.settingsInvalidate}`);
    const sixMiBOnGeneral = await handleInternalRequest(
      new Request(generalUrl, {
        method: "POST",
        headers: {
          ...preflightHeaders,
          [INTERNAL_NONCE_HEADER]: "3234567890abcdef1234567890abcdef",
          "content-length": String(6 * 1024 * 1024),
        },
        body: "{}",
      }),
      generalUrl,
      "127.0.0.1",
    );
    expect(sixMiBOnGeneral.status).toBe(413);

    // 2. AUD-V20-I02: /internal/approvals/:id/decision REQUIRES ownerUserId (400 invalid_body when omitted).
    const approvalPath = RELAY_INTERNAL_PATHS.approvalDecision("33333333-3333-4333-8333-333333333333");
    const missingOwnerBody = JSON.stringify({ decision: "approved", decidedBy: "admin" });
    const missingOwnerRes = await handleInternalRequest(
      new Request(`http://127.0.0.1:8120${approvalPath}`, {
        method: "POST",
        headers: internalHeaders(INTERNAL_API_SECRET, "POST", approvalPath, missingOwnerBody),
        body: missingOwnerBody,
      }),
      new URL(`http://127.0.0.1:8120${approvalPath}`),
      "127.0.0.1",
    );
    expect(missingOwnerRes.status).toBe(400);
    expect(await missingOwnerRes.json()).toMatchObject({ ok: false, error: { code: "invalid_user_id" } });

    // 3. AUD-V20-L15: GET /internal/settings/ai-review-status returns non-secret env indicators and rejects non-GET with 405.
    const statusPath = RELAY_INTERNAL_PATHS.aiReviewStatus;
    const statusRes = await handleInternalRequest(
      new Request(`http://127.0.0.1:8120${statusPath}`, {
        method: "GET",
        headers: internalHeaders(INTERNAL_API_SECRET, "GET", statusPath, ""),
      }),
      new URL(`http://127.0.0.1:8120${statusPath}`),
      "127.0.0.1",
    );
    expect(statusRes.status).toBe(200);
    const payload = (await statusRes.json()) as {
      ok: boolean;
      data: {
        envKeyConfigured: boolean;
        envBaseUrlConfigured: boolean;
        envModel?: string;
        serverKeyConfigured?: boolean;
        serverDefaultBaseUrl?: string;
        serverDefaultModel?: string;
        serverDefaultTimeoutMs?: number;
      };
    };
    expect(payload.ok).toBe(true);
    expect(typeof payload.data.envKeyConfigured).toBe("boolean");
    expect(typeof payload.data.envBaseUrlConfigured).toBe("boolean");
    expect(typeof payload.data.serverKeyConfigured).toBe("boolean");
    expect(typeof payload.data.serverDefaultBaseUrl).toBe("string");
    expect(typeof payload.data.serverDefaultModel).toBe("string");
    expect(typeof payload.data.serverDefaultTimeoutMs).toBe("number");
    expect("apiKey" in payload.data).toBe(false);

    const badMethodRes = await handleInternalRequest(
      new Request(`http://127.0.0.1:8120${statusPath}`, {
        method: "POST",
        headers: internalHeaders(INTERNAL_API_SECRET, "POST", statusPath, "{}"),
        body: "{}",
      }),
      new URL(`http://127.0.0.1:8120${statusPath}`),
      "127.0.0.1",
    );
    expect(badMethodRes.status).toBe(405);

    // 4. v2.2.0: POST /internal/ai-review/test validates optional { userId } as UUID.
    const probePath = RELAY_INTERNAL_PATHS.aiReviewTest;
    const badProbeBody = JSON.stringify({ userId: "not-a-uuid" });
    const badProbeRes = await handleInternalRequest(
      new Request(`http://127.0.0.1:8120${probePath}`, {
        method: "POST",
        headers: internalHeaders(INTERNAL_API_SECRET, "POST", probePath, badProbeBody),
        body: badProbeBody,
      }),
      new URL(`http://127.0.0.1:8120${probePath}`),
      "127.0.0.1",
    );
    expect(badProbeRes.status).toBe(400);
    expect(await badProbeRes.json()).toMatchObject({ ok: false, error: { code: "invalid_user_id" } });
  });

  it("v2.2.0: getAdminUserByUsernameOrEmail, findPrimaryUserId, and OAuth email login work without role hierarchy", async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const ownerA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const ownerB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const password = "email-oauth-password-123";
    const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
    const redirectUri = "https://gemini.example.com/oauth/cb";
    const challenge = "b".repeat(43);

    const clientOwnedByA = {
      id: "c-row-email",
      owner_user_id: ownerA,
      client_id: "client-email-a",
      client_secret_hash: "$argon2id$placeholder",
      name: "Client A",
      description: null,
      redirect_uris: JSON.stringify([redirectUri]),
      grant_types: JSON.stringify(["authorization_code", "refresh_token"]),
      scopes: JSON.stringify(["mcp"]),
      is_active: 1,
      owner_active: 1,
    };
    const userA = {
      id: ownerA,
      username: "alice_v22",
      email: "alice@example.com",
      password_hash: hash,
      is_active: 1,
    };
    const userB = {
      id: ownerB,
      username: "bob_v22",
      email: "bob@example.com",
      password_hash: hash,
      is_active: 1,
    };

    const execWrites: Array<{ sql: string; params: unknown[] }> = [];
    executeCapture = (sql, params) => {
      execWrites.push({ sql, params });
      return { affectedRows: 1 };
    };
    queryOneCapture = (sql, params) => {
      queries.push({ sql, params });
      if (sql.includes("FROM oauth_clients")) return clientOwnedByA;
      if (sql.includes("FROM admin_users") && sql.includes("WHERE email = ?")) {
        return params[0] === "alice@example.com" ? userA : params[0] === "bob@example.com" ? userB : null;
      }
      if (sql.includes("FROM admin_users") && sql.includes("WHERE username = ?")) {
        return params[0] === "alice_v22" ? userA : params[0] === "bob_v22" ? userB : null;
      }
      if (sql.includes("FROM admin_users") && sql.includes("ORDER BY")) {
        return { id: ownerA };
      }
      return null;
    };

    try {
      // 1. getAdminUserByUsernameOrEmail routes @ to lowercased email and non-@ to username, without role.
      const byEmail = await getAdminUserByUsernameOrEmail("  Alice@Example.COM  ");
      expect(byEmail).toEqual({
        id: ownerA,
        username: "alice_v22",
        email: "alice@example.com",
        passwordHash: hash,
        isActive: true,
      });
      expect("role" in (byEmail as object)).toBe(false);
      expect(queries.at(-1)?.sql).toContain("WHERE email = ?");
      expect(queries.at(-1)?.params).toEqual(["alice@example.com"]);

      const byUsername = await getAdminUserByUsernameOrEmail("alice_v22");
      expect(byUsername?.id).toBe(ownerA);
      expect(queries.at(-1)?.sql).toContain("WHERE username = ?");
      expect(queries.at(-1)?.params).toEqual(["alice_v22"]);

      // 2. findPrimaryUserId orders by is_active DESC, created_at ASC (no role = 'admin').
      const primaryId = await findPrimaryUserId();
      expect(primaryId).toBe(ownerA);
      expect(queries.at(-1)?.sql).toContain("ORDER BY is_active DESC, created_at ASC LIMIT 1");
      expect(queries.at(-1)?.sql).not.toContain("role");

      // 3. OAuth authorize POST with non-owner email fails with the exact unified credentials error.
      const buildPost = (identifier: string, pw: string): Request => {
        const cookie = newConsentCookie();
        const csrf = consentCsrfToken(
          {
            clientId: clientOwnedByA.client_id,
            redirectUri,
            scope: "mcp",
            state: "st-email",
            codeChallenge: challenge,
            codeChallengeMethod: "S256",
            responseType: "code",
            resource: null,
          },
          cookie,
        );
        return new Request("https://relay.test/oauth/authorize", {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            cookie: consentCookieHeader(cookie).split(";")[0]!,
          },
          body: new URLSearchParams({
            response_type: "code",
            client_id: clientOwnedByA.client_id,
            redirect_uri: redirectUri,
            scope: "mcp",
            state: "st-email",
            code_challenge: challenge,
            code_challenge_method: "S256",
            csrf,
            decision: "approve",
            username: identifier,
            password: pw,
          }).toString(),
        });
      };

      const url = new URL("https://relay.test/oauth/authorize");
      const nonOwnerEmailRes = await handleOAuthRequest(buildPost("BOB@EXAMPLE.COM", password), url, "198.51.100.81");
      expect(nonOwnerEmailRes?.status).toBe(200);
      expect(await nonOwnerEmailRes!.text()).toContain("Invalid username or password.");
      expect(execWrites).toHaveLength(0);

      // 4. OAuth authorize POST with owning user's email succeeds and hands off the authorization code.
      const ownerEmailRes = await handleOAuthRequest(buildPost("Alice@Example.com", password), url, "198.51.100.82");
      expect(ownerEmailRes?.status).toBe(200);
      expect(ownerEmailRes?.headers.get("refresh")).toContain(`${redirectUri}?code=`);
      expect(execWrites.some((w) => /INSERT INTO oauth_auth_codes/i.test(w.sql))).toBe(true);
    } finally {
      executeCapture = null;
      queryOneCapture = null;
    }
  });
});
