/** Admin view of background jobs: the relay's live registry, fanned out per workstation (v1.5.0 Item 4). */
import { RELAY_INTERNAL_PATHS, type AdminProcInfo } from "@ai-chat-workstation/shared";
import { z } from "zod";
import { ApiError, authed, json, parseBody, type Ctx } from "../http.ts";
import { RELAY_TIMEOUT_MS, relayCall, relayClient } from "../relay-client.ts";
import { assertOwnedWorkstation, listOwnedWorkstations } from "./workstations.ts";

export const MIN_TAIL_LINES = 1;
export const MAX_TAIL_LINES = 2000;
export const DEFAULT_TAIL_LINES = 200;
/** Max concurrent relay requests when fanning out `GET /api/processes` across online workstations (AUD-V15-L09). */
export const MAX_PROCESS_FANOUT_CONCURRENCY = 8;

const ROUTE_PARAM_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/**
 * Validates `:id` and `:procId` before forwarding to the relay so dot segments (`.`, `..`), path
 * separators, NUL bytes, and unexpected characters answer 400 instead of causing a 502 HMAC
 * mismatch after fetch URL normalization (AUD-V15-L10).
 */
export function validatePathParam(name: string, value: string | undefined): string {
  const raw = value ?? "";
  if (raw === "" || raw === "." || raw === ".." || !ROUTE_PARAM_PATTERN.test(raw)) {
    throw new ApiError(400, "invalid_param", `invalid ${name}`);
  }
  return raw;
}

/** Bounded-concurrency equivalent of `Promise.allSettled` preserving input order (AUD-V15-L09). */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<PromiseSettledResult<R>[]> {
  if (items.length === 0) return [];
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  const concurrency = Math.max(1, Math.min(limit, items.length));
  let cursor = 0;

  const run = async (): Promise<void> => {
    while (true) {
      const index = cursor;
      cursor += 1;
      if (index >= items.length) return;
      try {
        const value = await worker(items[index]!, index);
        results[index] = { status: "fulfilled", value };
      } catch (reason) {
        results[index] = { status: "rejected", reason };
      }
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => run()));
  return results;
}

/** An absent or unparsable tailLines is the console's default; anything else is truncated and clamped. */
export function clampTailLines(raw: unknown): number {
  if (raw === undefined || raw === null || raw === "") return DEFAULT_TAIL_LINES;
  const lines = Math.trunc(Number(raw));
  if (!Number.isFinite(lines)) return DEFAULT_TAIL_LINES;
  return Math.min(MAX_TAIL_LINES, Math.max(MIN_TAIL_LINES, lines));
}

/**
 * The relay signs pathname + query as one string, and fetch() refuses a body on GET, so tailLines rides
 * in the URL. Exported because that is the part a regression can silently break.
 */
export function processStatusPath(id: string, procId: string, tailLines: number): string {
  return `${RELAY_INTERNAL_PATHS.workstationProcessStatus(id, procId)}?tailLines=${tailLines}`;
}

export const stopProcessSchema = z.object({ graceMs: z.number().int().min(0).max(15000).optional() });
export const killProcessSchema = z.object({ signal: z.enum(["SIGKILL", "SIGTERM"]).optional() });

/** The relay's list answer; read defensively because an older or broken relay may not send it. */
interface WorkstationProcessList {
  procs?: AdminProcInfo[];
}

/** One row of the fan-out summary. `online` is what lets the console render "offline" without a second call. */
interface WorkstationProcessSummary {
  workstationId: string;
  workstationName: string;
  online: boolean;
  ok: boolean;
  processCount: number;
  /** Always present: the console filters on `error !== null`, so an absent key would read as a failure. */
  error: string | null;
}

type AnnotatedProcInfo = AdminProcInfo & { workstationId: string; workstationName: string };

/** A rejection becomes data, never a thrown error: this endpoint's contract is one row per workstation. */
function messageOf(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export async function listAllProcesses(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  // Fetch ONLY the authenticated user's workstations (Invariant 14).
  const workstations = await listOwnedWorkstations(session.userId);
  const online = workstations.filter((workstation) => workstation.online);

  // Bounded fan-out (AUD-V15-L09): independent per workstation so one dead agent never fails the
  // page, while capping in-flight relay RPCs so many workstations cannot burst the loopback channel.
  const settled = await mapWithConcurrency(online, MAX_PROCESS_FANOUT_CONCURRENCY, (workstation) =>
    relayClient.listProcesses(workstation.id, relayCall),
  );
  // Indexed against `online`, never against the fulfilled subset: mapWithConcurrency preserves input order.
  const outcomes = new Map<string, PromiseSettledResult<WorkstationProcessList>>();
  online.forEach((workstation, index) => outcomes.set(workstation.id, settled[index]));

  const summaries: WorkstationProcessSummary[] = [];
  const processes: AnnotatedProcInfo[] = [];

  for (const workstation of workstations) {
    const base = {
      workstationId: workstation.id,
      workstationName: workstation.name,
      online: workstation.online,
      ok: false,
      processCount: 0,
      error: null,
    };
    const outcome = outcomes.get(workstation.id);
    if (!outcome) {
      // Offline: listed explicitly with no rows, so the console can show it instead of omitting it.
      summaries.push(base);
      continue;
    }
    if (outcome.status === "rejected") {
      summaries.push({ ...base, error: messageOf(outcome.reason) });
      continue;
    }
    const procs = Array.isArray(outcome.value?.procs) ? outcome.value.procs : null;
    if (!procs) {
      summaries.push({ ...base, error: "relay returned an unexpected process payload" });
      continue;
    }
    for (const proc of procs) {
      processes.push({ ...proc, workstationId: workstation.id, workstationName: workstation.name });
    }
    summaries.push({ ...base, ok: true, processCount: procs.length });
  }

  return json({ workstations: summaries, processes });
}

export async function listWorkstationProcesses(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = validatePathParam("workstation id", ctx.params.id);
  const canonicalId = await assertOwnedWorkstation(id, session.userId);
  const data = await relayClient.listProcesses(canonicalId, relayCall);
  // Renamed from the relay's `procs` to the console's `processes` so both listings of this endpoint
  // family share one vocabulary; the relay shape stays untouched.
  return json({ workstationId: canonicalId, processes: data?.procs ?? [] });
}

export async function getProcessStatus(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = validatePathParam("workstation id", ctx.params.id);
  const procId = validatePathParam("process id", ctx.params.procId);
  const canonicalId = await assertOwnedWorkstation(id, session.userId);
  // Always sent: the relay forwards it to the agent, which clamps it again. It travels in the query
  // string because fetch() refuses a body on GET, and the HMAC signs pathname + query as one string.
  const tailLines = clampTailLines(ctx.url.searchParams.get("tailLines"));
  const status = await relayClient.processStatus(canonicalId, procId, tailLines, relayCall);
  return json({ process: status });
}

/**
 * The relay budgets PROC_STOP_TIMEOUT_MS (20 s) for this RPC because a Windows soft stop is supposed to
 * report stillRunning rather than escalate, so an equal deadline here would cut the relay off mid-wait
 * and answer relay_unreachable instead of the real result. Same rule as the browse timeout below.
 */
export const PROC_STOP_TIMEOUT_MS = RELAY_TIMEOUT_MS + 5_000;

export async function stopProcess(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = validatePathParam("workstation id", ctx.params.id);
  const procId = validatePathParam("process id", ctx.params.procId);
  const body = await parseBody(ctx, stopProcessSchema);
  const canonicalId = await assertOwnedWorkstation(id, session.userId);
  return json(await relayClient.processStop(canonicalId, procId, body, PROC_STOP_TIMEOUT_MS, relayCall));
}

export async function killProcess(ctx: Ctx): Promise<Response> {
  const session = authed(ctx);
  const id = validatePathParam("workstation id", ctx.params.id);
  const procId = validatePathParam("process id", ctx.params.procId);
  const body = await parseBody(ctx, killProcessSchema);
  const canonicalId = await assertOwnedWorkstation(id, session.userId);
  return json(await relayClient.processKill(canonicalId, procId, body, relayCall));
}
