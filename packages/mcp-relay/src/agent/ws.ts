/** /ws/agent upgrade (Bearer agent token) and inbound frame dispatch. */
import type { Server, ServerWebSocket } from "bun";
import { RELAY_PROTOCOL_VERSION, UUID_PATTERN, type AgentConfig, type AgentToRelay, type RelayToAgent } from "@ai-chat-workstation/shared";
import { hub, type AgentMeta, type AgentSocketData } from "./hub.ts";
import {
  HELLO_META_MAX,
  MAX_AGENT_TOKEN_LEN,
  MAX_WORKSTATION_ID_LEN,
  createAgentAuthLimiter,
  parseResolvedShell,
  parseSandboxTimeoutMs,
  sanitiseHelloField,
  sanitiseLogField,
} from "./guards.ts";
import { getAgentTokenHash, getWorkstation, toAgentConfig } from "../db/workstations.repo.ts";
import { resolveClientAddress } from "../oauth/client-ip.ts";
import { TRUSTED_PROXIES } from "../env.ts";
import { bearerToken } from "../oauth/middleware.ts";
import { newUuid } from "../oauth/hashing.ts";
import { HashLimiterBusyError, verifyPasswordHash } from "../oauth/routes.ts";
import { decideApproval, type DecisionInput } from "../pipeline/approvals.ts";

/**
 * One uniform answer for every failed authentication: "unknown workstation" and "invalid agent
 * token" must be indistinguishable, or the endpoint is a workstation enumeration oracle (AUD-M16).
 */
const AUTH_FAILED = "agent authentication failed";

/**
 * Verified whenever the claimed workstation or its stored hash is missing, so a rejected handshake
 * always costs exactly one Argon2id verification and the timing cannot reveal whether the id exists.
 */
const DUMMY_HASH = await Bun.password.hash(newUuid());

/** Bounded and lazily pruned; the policy lives in agent/guards.ts (AUD-M16). */
const authLimiter = createAgentAuthLimiter();

function reject(status: number, message: string, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders },
  });
}

export async function handleAgentUpgrade(
  req: Request,
  server: Server<AgentSocketData>,
): Promise<Response | undefined> {
  // AUD-V20-M02: reject non-WebSocket HTTP requests BEFORE touching rate-limit buckets, MySQL,
  // or the Argon2id hash semaphore so plain HTTP probes cannot exhaust auth capacity.
  if (req.method !== "GET") {
    return reject(405, "method not allowed", { allow: "GET" });
  }
  if ((req.headers.get("upgrade") ?? "").trim().toLowerCase() !== "websocket") {
    return reject(426, "websocket upgrade required", { upgrade: "websocket" });
  }

  // Bucketed on the real client, not the socket peer: in production every internet request arrives
  // through frpc from 127.0.0.1, so keying on the socket peer would let 20 failed logins from one
  // internet address lock out every legitimate agent for a minute (AUD-NEW-M01). An empty
  // TRUSTED_PROXIES (the default) trusts no hop, so the peer is used unless that peer is itself a
  // configured proxy — today's behaviour exactly.
  const peer = resolveClientAddress(
    server.requestIP(req)?.address ?? "",
    req.headers.get("x-forwarded-for"),
    TRUSTED_PROXIES,
  );
  const rawWorkstationId = (req.headers.get("x-workstation-id") ?? "").trim();
  const token = bearerToken(req);
  // Bounded canonical rate-limit key so an attacker cannot split buckets by UUID case or push
  // oversized header strings into the bucket map (AUD-V20-L03).
  const rateLimitId = rawWorkstationId.slice(0, MAX_WORKSTATION_ID_LEN).toLowerCase();
  // Checked before any DB read or Argon2id work: a flood must reach neither (AUD-M16).
  if (authLimiter.blocked(peer, rateLimitId)) return reject(429, AUTH_FAILED);
  // AUD-V15-L06 + AUD-V20-L03: reject missing, non-UUID, or oversized workstationId / token before DB or Argon2id.
  if (
    !rawWorkstationId ||
    !token ||
    rawWorkstationId.length > MAX_WORKSTATION_ID_LEN ||
    !UUID_PATTERN.test(rawWorkstationId) ||
    token.length > MAX_AGENT_TOKEN_LEN
  ) {
    authLimiter.recordFailure(peer, rateLimitId);
    return reject(401, AUTH_FAILED);
  }
  const workstationId = rawWorkstationId.toLowerCase();
  // AUD-V15-H04: reserve the rate-limit slot synchronously BEFORE any await (closing parallel burst
  // TOCTOU), then run Argon2id inside the relay-wide hash semaphore (2 concurrent / 4 queued) so
  // concurrent /ws/agent + /oauth/* requests cannot OOM-kill the 512 MiB container.
  authLimiter.recordFailure(peer, workstationId);
  try {
    // The same two reads and exactly one Argon2id verification whether or not the row exists, so
    // neither the answers nor the timing say which of the two failed (AUD-M16).
    const workstation = await getWorkstation(workstationId);
    const hash = await getAgentTokenHash(workstationId);
    const valid = await verifyPasswordHash(token, hash ?? DUMMY_HASH);
    if (!workstation || !workstation.ownerUserId || !hash || !valid) {
      return reject(401, AUTH_FAILED);
    }
    const canonicalWorkstationId = workstation.id.trim().toLowerCase();
    const canonicalOwnerUserId = workstation.ownerUserId.trim().toLowerCase();
    // AUD-V20-M06: re-check the active token hash right before upgrading to close the TOCTOU window
    // during Argon2id verification (token rotated, workstation deleted, or owner deactivated).
    const currentHash = await getAgentTokenHash(canonicalWorkstationId);
    if (!currentHash || currentHash !== hash) {
      return reject(401, AUTH_FAILED);
    }
    // AUD-V15-M09: carry the already-fetched metadata and initial config across the upgrade so
    // handleAgentOpen registers synchronously (zero await gap before `hello`) and `hello.ack`
    // avoids a duplicate DB read.
    const data: AgentSocketData = {
      workstationId: canonicalWorkstationId,
      ownerUserId: canonicalOwnerUserId,
      connId: newUuid(),
      connectedAt: new Date().toISOString(),
      meta: metaOf(workstation),
      initialConfig: { ...toAgentConfig(workstation), id: canonicalWorkstationId },
    };
    if (!server.upgrade(req, { data })) return reject(400, "websocket upgrade failed");
    // Refund only this attempt's IP slot and clear this workstation's failure bucket after upgrade succeeds.
    authLimiter.reset(peer, canonicalWorkstationId);
    return undefined;
  } catch (err) {
    authLimiter.refundFailure(peer, workstationId);
    if (err instanceof HashLimiterBusyError) {
      return reject(503, "authentication service is busy, retry shortly", { "retry-after": "1" });
    }
    return reject(500, AUTH_FAILED);
  }
}

const DEFAULT_META: AgentMeta = {
  hostname: "unknown",
  osPlatform: "unknown",
  arch: "unknown",
  agentVersion: null,
};

/** Writes `hello.ack` directly to this specific socket only if its connection is still active (AUD-V15-M09). */
function writeHelloAck(ws: ServerWebSocket<AgentSocketData>, config: AgentConfig): void {
  if (hub.get(ws.data.workstationId)?.connId !== ws.data.connId) return;
  const frame: RelayToAgent = {
    type: "hello.ack",
    workstationId: ws.data.workstationId,
    serverTime: new Date().toISOString(),
    config,
  };
  try {
    ws.send(JSON.stringify(frame));
  } catch (err) {
    console.error("[ws] hello.ack failed:", err instanceof Error ? err.message : err);
  }
}

async function sendHelloAck(ws: ServerWebSocket<AgentSocketData>): Promise<void> {
  if (hub.get(ws.data.workstationId)?.connId !== ws.data.connId) return;
  const cached = ws.data.initialConfig;
  if (cached) {
    ws.data.initialConfig = undefined;
    writeHelloAck(ws, cached);
    return;
  }
  try {
    const workstation = await getWorkstation(ws.data.workstationId);
    if (!workstation) return;
    writeHelloAck(ws, toAgentConfig(workstation));
  } catch (err) {
    console.error("[ws] hello.ack failed:", err instanceof Error ? err.message : err);
  }
}

function metaOf(workstation: Awaited<ReturnType<typeof getWorkstation>>): AgentMeta {
  return {
    hostname: workstation?.hostname ?? "unknown",
    osPlatform: workstation?.osPlatform ?? "unknown",
    arch: workstation?.arch ?? "unknown",
    agentVersion: workstation?.agentVersion ?? null,
  };
}

export async function handleAgentOpen(ws: ServerWebSocket<AgentSocketData>): Promise<void> {
  try {
    // AUD-V15-M09: no await before hub.open(), so the connection enters hub's map synchronously
    // before the agent's first `hello` frame can arrive. `hello.ack` is sent once in `case "hello"`.
    await hub.open(ws, ws.data.meta ?? DEFAULT_META);
  } catch (err) {
    console.error("[ws] open failed:", err instanceof Error ? err.message : err);
    try {
      ws.close(1011, "relay could not register the agent");
    } catch {
      // socket already gone
    }
  }
}

export async function handleAgentClose(ws: ServerWebSocket<AgentSocketData>): Promise<void> {
  await hub.close(ws.data.connId);
}

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

export function handleAgentMessage(ws: ServerWebSocket<AgentSocketData>, raw: string | Buffer): void {
  const text = typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8");
  let message: AgentToRelay;
  try {
    message = JSON.parse(text) as AgentToRelay;
  } catch {
    return;
  }
  if (typeof message !== "object" || message === null || typeof message.type !== "string") return;

  switch (message.type) {
    case "hello": {
      // A warning on purpose, not an oversight: v6 only adds RPC methods and one optional AgentConfig
      // field, and the relay deploys automatically while the agent is manual-only by product design
      // (invariant 2). Closing the socket would brick an agent the operator cannot hand-update in time;
      // this line is what makes a stale agent visible in the log.
      const version = typeof message.protocolVersion === "number" ? message.protocolVersion : null;
      if (version !== RELAY_PROTOCOL_VERSION) {
        console.warn(
          `[ws] protocol version mismatch for workstation ${sanitiseLogField(ws.data.workstationId, 64)}: agent ${version ?? "unknown"}, relay ${RELAY_PROTOCOL_VERSION}`,
        );
      }
      // AUD-V15-M11: sanitise untrusted hello fields (control chars, `<`, `>`, newlines, column caps)
      // before storing them in hub memory or persisting them to MySQL.
      hub.markHello(ws.data.connId, {
        hostname: sanitiseHelloField(message.hostname, HELLO_META_MAX.hostname),
        osPlatform: sanitiseHelloField(message.osPlatform, HELLO_META_MAX.osPlatform),
        arch: sanitiseHelloField(message.arch, HELLO_META_MAX.arch),
        agentVersion: sanitiseHelloField(message.agentVersion, HELLO_META_MAX.agentVersion),
        // Untrusted frame: a v1.3.0 agent omits it, and junk is dropped rather than guessed (AUD-NEW-M06).
        resolvedShell: parseResolvedShell(message.resolvedShell),
        sandboxTimeoutMs: parseSandboxTimeoutMs(message.sandboxTimeoutMs),
      });
      // AUD-V15-M09: answer hello once, directly to this socket, eliminating the duplicate hello.ack.
      if (!ws.data.helloAcked) {
        ws.data.helloAcked = true;
        void sendHelloAck(ws);
      }
      break;
    }
    case "heartbeat":
      hub.touch(ws);
      break;
    case "rpc.result": {
      const id = typeof message.id === "string" ? message.id : null;
      if (!id) return;
      const error = asRecord(message.error);
      hub.resolveRpc(
        id,
        ws.data.connId,
        message.ok === true,
        message.result,
        typeof error.code === "string" && typeof error.message === "string"
          ? { code: error.code, message: error.message }
          : undefined,
      );
      break;
    }
    case "approval.decision": {
      const id = typeof message.id === "string" ? message.id : null;
      if (!id) return;
      const decision = message.status === "approved" ? "approved" : "rejected";
      // The decision is bound to this connection's own workstation and tenant; the pipeline compares
      // both with the row and refuses mismatches (AUD-C06, Invariant 14). Never trust ids from the frame.
      const input: DecisionInput & { workstationId: string } = {
        id,
        decision,
        reason: typeof message.reason === "string" ? message.reason.slice(0, 1_000) : null,
        decidedBy: "local_pc",
        via: "local_pc",
        workstationId: ws.data.workstationId,
        ownerUserId: ws.data.ownerUserId,
      };
      void decideApproval(input)
        .then((result) => {
          if (!result.ok) console.warn("[ws] approval decision refused: " + result.code);
        })
        .catch((err) => {
          console.error("[ws] approval decision failed:", err instanceof Error ? err.message : err);
        });
      break;
    }
    case "log":
      // Untrusted agent input: control characters would let it forge log lines (AUD-L04).
      console.log(
        "[agent " +
          sanitiseLogField(ws.data.workstationId, 64) +
          "] " +
          sanitiseLogField(message.level, 16) +
          ": " +
          sanitiseLogField(message.message),
      );
      break;
    default:
      break;
  }
}
