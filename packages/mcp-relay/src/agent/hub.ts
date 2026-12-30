/** Live registry of connected PC agents plus request/response RPC over their WebSockets. */
import type { ServerWebSocket } from "bun";
import type {
  AgentConfig,
  AgentRpcMethod,
  InternalEvent,
  LiveWorkstation,
  RelayToAgent,
  ResolvedShell,
  WorkstationStatus,
} from "@ai-chat-workstation/shared";
import { HELLO_META_MAX, sanitiseHelloField } from "./guards.ts";
import {
  resetOnlineWorkstations,
  setWorkstationMeta,
  setWorkstationStatus,
  touchLastSeen,
} from "../db/workstations.repo.ts";
import { notifyAdmin } from "../notify/admin-client.ts";
import { newUuid } from "../oauth/hashing.ts";

export interface AgentSocketData {
  workstationId: string;
  ownerUserId: string;
  connId: string;
  connectedAt: string;
  /** Pre-fetched during upgrade so handleAgentOpen registers synchronously without an await gap (AUD-V15-M09). */
  meta?: AgentMeta;
  /** Consumed once when the agent sends hello so hello.ack avoids a duplicate DB read (AUD-V15-M09). */
  initialConfig?: AgentConfig;
  helloAcked?: boolean;
}

export interface AgentMeta {
  hostname: string;
  osPlatform: string;
  arch: string;
  agentVersion: string | null;
  /** The shell the agent resolved, when its hello carried one (AUD-NEW-M06); absent means unknown. */
  resolvedShell?: ResolvedShell;
  /** The agent's configured SANDBOX_TIMEOUT_MS default from `hello`; absent means relay default (60 s). */
  sandboxTimeoutMs?: number;
}

export interface AgentConnection extends AgentMeta {
  connId: string;
  workstationId: string;
  ownerUserId: string;
  connectedAt: string;
  lastSeenAt: string;
  ws: ServerWebSocket<AgentSocketData>;
}

interface PendingRpc {
  connId: string;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Everything the hub writes outside its own memory. Injected so the replacement, race and shutdown
 * bookkeeping is testable without MySQL or a socket; the defaults are the real repo and notifier.
 */
export interface AgentHubPorts {
  setStatus(workstationId: string, status: WorkstationStatus, at: Date): Promise<void>;
  setMeta(workstationId: string, meta: AgentMeta): Promise<void>;
  touchLastSeen(workstationId: string, at: Date): Promise<void>;
  /** Boot reset: a row that still says online belongs to a relay that is gone (AUD-H15d). */
  resetOnline(): Promise<number>;
  notify(event: InternalEvent): Promise<void>;
}

export const DEFAULT_AGENT_HUB_PORTS: AgentHubPorts = {
  setStatus: setWorkstationStatus,
  setMeta: setWorkstationMeta,
  touchLastSeen,
  resetOnline: resetOnlineWorkstations,
  notify: notifyAdmin,
};

/** last_seen_at is only persisted when it is this stale; heartbeats are otherwise in-memory. */
const LAST_SEEN_PERSIST_MS = 20_000;
/** WebSocket.OPEN: a socket that is no longer open must never be registered as online. */
const SOCKET_OPEN = 1;
const REPLACED_REASON = "replaced by newer agent connection";
const DISCONNECTED_REASON = "agent disconnected";
const ADMIN_DISCONNECTED_REASON = "disconnected by admin";
const SHUTDOWN_REASON = "relay shutting down";
/** Terminal close code telling pc-agent not to reconnect after an operator disconnect (AUD-V15-L06). */
export const ADMIN_DISCONNECT_CLOSE_CODE = 4001;

/** Canonical lowercase key for workstation and user UUID lookups across hub maps (AUD-V20-L03). */
function normId(id: string | null | undefined): string {
  return typeof id === "string" ? id.trim().toLowerCase() : "";
}

export class AgentHub {
  private readonly ports: AgentHubPorts;
  private readonly connections = new Map<string, AgentConnection>();
  private readonly pending = new Map<string, PendingRpc>();
  private readonly lastPersisted = new Map<string, number>();
  /** Bumped by every open: a close compares it so a stale one cannot overwrite a live connection. */
  private readonly generations = new Map<string, number>();
  /** The generation a connection was opened with; dropped together with the connection. */
  private readonly connGeneration = new Map<string, number>();
  /** Connections whose hello metadata already reached the database: one write per connection. */
  private readonly metaPersisted = new Set<string>();
  /** Notifier and metadata writes that a graceful shutdown has to flush. */
  private readonly effects = new Set<Promise<unknown>>();

  constructor(ports: Partial<AgentHubPorts> = {}) {
    this.ports = { ...DEFAULT_AGENT_HUB_PORTS, ...ports };
  }

  /**
   * Registers a socket and writes it online. Returns null when the socket is no longer open or was
   * superseded while persisting status: such a connection must never look online (AUD-H15b) and a
   * dead incoming socket must never evict a healthy agent with terminal code 4000 (AUD-V15-M09).
   */
  async open(ws: ServerWebSocket<AgentSocketData>, meta: AgentMeta): Promise<AgentConnection | null> {
    if (ws.readyState !== SOCKET_OPEN) {
      // AUD-V15-M09: check liveness BEFORE bumping generation or closing `previous` with 4000.
      return null;
    }

    const workstationId = normId(ws.data.workstationId);
    const ownerUserId = normId(ws.data.ownerUserId);
    const now = new Date();
    const generation = (this.generations.get(workstationId) ?? 0) + 1;
    this.generations.set(workstationId, generation);

    const previous = this.connections.get(workstationId);
    if (previous) {
      // Replacement: drop every index of the old connection and fail its in-flight calls now,
      // instead of letting them hang until their RPC timeout (AUD-H15a).
      this.forget(previous, REPLACED_REASON);
      try {
        previous.ws.close(4000, REPLACED_REASON);
      } catch {
        // already gone
      }
    }

    const connection: AgentConnection = {
      connId: ws.data.connId,
      workstationId,
      ownerUserId,
      hostname: meta.hostname,
      osPlatform: meta.osPlatform,
      arch: meta.arch,
      agentVersion: meta.agentVersion,
      resolvedShell: meta.resolvedShell,
      connectedAt: ws.data.connectedAt,
      lastSeenAt: now.toISOString(),
      ws,
    };
    this.connections.set(workstationId, connection);
    this.connGeneration.set(connection.connId, generation);
    this.lastPersisted.set(connection.connId, now.getTime());

    await this.persistStatus(workstationId, "online", now, generation);
    if (this.connections.get(workstationId)?.connId !== connection.connId) return null;
    this.emit({
      type: "workstation.status",
      ownerUserId: connection.ownerUserId,
      payload: { workstationId, status: "online", lastSeenAt: connection.lastSeenAt },
    });
    return connection;
  }

  /** Marks a connection offline; a close for a connection that was already replaced does nothing. */
  async close(connId: string): Promise<void> {
    const connection = this.connectionByConnId(connId);
    if (!connection) return;
    const generation = this.connGeneration.get(connId) ?? 0;
    this.forget(connection, DISCONNECTED_REASON);
    await this.persistStatus(connection.workstationId, "offline", new Date(), generation);
    if (this.generations.get(connection.workstationId) !== generation) return;
    this.pruneGeneration(connection.workstationId, generation);
    this.emit({
      type: "workstation.status",
      ownerUserId: connection.ownerUserId,
      payload: { workstationId: connection.workstationId, status: "offline", lastSeenAt: connection.lastSeenAt },
    });
  }

  touch(ws: ServerWebSocket<AgentSocketData>): void {
    const connection = this.connections.get(normId(ws.data.workstationId));
    if (!connection || connection.connId !== ws.data.connId) return;
    const now = Date.now();
    connection.lastSeenAt = new Date(now).toISOString();
    const persisted = this.lastPersisted.get(connection.connId) ?? 0;
    if (now - persisted < LAST_SEEN_PERSIST_MS) return;
    this.lastPersisted.set(connection.connId, now);
    this.track(this.ports.touchLastSeen(connection.workstationId, new Date(now)));
  }

  /**
   * Applies the hello metadata to the connection that sent it and persists it once per connection
   * (AUD-H15c): the row is what the console, get_workspace_info and the review prompt read. Keyed on
   * the connection, never the workstation, so a superseded socket's late hello cannot overwrite the
   * live agent's metadata.
   */
  markHello(connId: string, meta: Partial<AgentMeta>): void {
    const connection = this.connectionByConnId(connId);
    if (!connection) return;
    let carried = false;
    const hostname = sanitiseHelloField(meta.hostname, HELLO_META_MAX.hostname);
    if (hostname !== undefined) {
      connection.hostname = hostname;
      carried = true;
    }
    const osPlatform = sanitiseHelloField(meta.osPlatform, HELLO_META_MAX.osPlatform);
    if (osPlatform !== undefined) {
      connection.osPlatform = osPlatform;
      carried = true;
    }
    const arch = sanitiseHelloField(meta.arch, HELLO_META_MAX.arch);
    if (arch !== undefined) {
      connection.arch = arch;
      carried = true;
    }
    const agentVersion = sanitiseHelloField(meta.agentVersion, HELLO_META_MAX.agentVersion);
    if (agentVersion !== undefined) {
      connection.agentVersion = agentVersion;
      carried = true;
    }
    // Stored, but deliberately not counted as "carried": there is no column for the resolved shell
    // or sandboxTimeoutMs, so they must not be the thing that earns this connection its one metadata write (AUD-NEW-M06).
    if (meta.resolvedShell !== undefined) connection.resolvedShell = meta.resolvedShell;
    if (meta.sandboxTimeoutMs !== undefined) connection.sandboxTimeoutMs = meta.sandboxTimeoutMs;
    if (!carried || this.metaPersisted.has(connection.connId)) return;
    this.metaPersisted.add(connection.connId);
    this.track(
      this.ports.setMeta(connection.workstationId, {
        hostname: connection.hostname,
        osPlatform: connection.osPlatform,
        arch: connection.arch,
        agentVersion: connection.agentVersion,
      }),
    );
  }

  /**
   * Updates the live connection's resolved shell after an acknowledged config.apply so
   * get_workspace_info and /internal/workstations reflect shell changes immediately (AUD-V15-L04).
   */
  setResolvedShell(workstationId: string, resolvedShell: ResolvedShell | undefined): void {
    const connection = this.connections.get(normId(workstationId));
    if (!connection) return;
    connection.resolvedShell = resolvedShell;
  }

  get(workstationId: string): AgentConnection | null {
    return this.connections.get(normId(workstationId)) ?? null;
  }

  getSandboxTimeoutMs(workstationId: string): number | undefined {
    return this.connections.get(normId(workstationId))?.sandboxTimeoutMs;
  }

  isOnline(workstationId: string): boolean {
    return this.connections.has(normId(workstationId));
  }

  listLive(ownerUserId?: string): LiveWorkstation[] {
    const targetOwner = ownerUserId !== undefined ? normId(ownerUserId) : undefined;
    const out: LiveWorkstation[] = [];
    for (const connection of this.connections.values()) {
      if (targetOwner !== undefined && normId(connection.ownerUserId) !== targetOwner) continue;
      out.push({
        workstationId: connection.workstationId,
        ownerUserId: connection.ownerUserId,
        hostname: connection.hostname,
        osPlatform: connection.osPlatform,
        agentVersion: connection.agentVersion,
        connectedAt: connection.connectedAt,
        lastSeenAt: connection.lastSeenAt,
        // Describes the live socket, so it rides along with the rest of the hello metadata and is never
        // written to the workstation row (AUD-NEW-M06).
        resolvedShell: connection.resolvedShell ?? null,
      });
    }
    return out;
  }

  send(workstationId: string, frame: RelayToAgent): boolean {
    const connection = this.connections.get(normId(workstationId));
    if (!connection) return false;
    try {
      connection.ws.send(JSON.stringify(frame));
      return true;
    } catch (err) {
      console.error("[hub] send failed:", err instanceof Error ? err.message : err);
      return false;
    }
  }

  rpc(workstationId: string, method: AgentRpcMethod, params: unknown, timeoutMs: number): Promise<unknown> {
    const connection = this.connections.get(normId(workstationId));
    if (!connection) return Promise.reject(new Error("workstation is offline"));
    const id = newUuid();
    return new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("agent rpc timed out: " + method));
      }, timeoutMs);
      timer.unref?.();
      this.pending.set(id, { connId: connection.connId, resolve, reject, timer });
      try {
        connection.ws.send(JSON.stringify({ type: "rpc", id, method, params, timeoutMs } satisfies RelayToAgent));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /**
   * Routes an answer to the call that is waiting for it. The pending entry is bound to the
   * connection that was asked, so a different (but validly authenticated) agent cannot answer
   * another workstation's call by guessing the id.
   */
  resolveRpc(
    id: string,
    connId: string,
    ok: boolean,
    result: unknown,
    error?: { code: string; message: string },
  ): void {
    const entry = this.pending.get(id);
    if (!entry) return;
    if (entry.connId !== connId) return;
    this.pending.delete(id);
    clearTimeout(entry.timer);
    if (ok) entry.resolve(result);
    else entry.reject(new Error(error ? error.code + ": " + error.message : "agent rpc failed"));
  }

  /**
   * Disconnects an agent at the operator's request (AUD-V15-L06): tells the agent to shut down,
   * drops it from memory immediately (failing in-flight RPCs), closes with terminal code 4001 so it
   * does not reconnect, and persists offline status + emits the status event right away. Any later
   * socket close event sees the connection already forgotten and is an idempotent no-op.
   */
  disconnect(workstationId: string): boolean {
    const key = normId(workstationId);
    const connection = this.connections.get(key);
    if (!connection) return false;
    const generation = this.connGeneration.get(connection.connId) ?? 0;
    this.send(key, { type: "shutdown" });
    this.forget(connection, ADMIN_DISCONNECTED_REASON);
    try {
      connection.ws.close(ADMIN_DISCONNECT_CLOSE_CODE, ADMIN_DISCONNECTED_REASON);
    } catch {
      // socket already closing
    }
    this.track(
      this.persistStatus(connection.workstationId, "offline", new Date(), generation).then(() => {
        if (this.generations.get(connection.workstationId) !== generation) return;
        this.pruneGeneration(connection.workstationId, generation);
        return this.ports.notify({
          type: "workstation.status",
          ownerUserId: connection.ownerUserId,
          payload: {
            workstationId: connection.workstationId,
            status: "offline",
            lastSeenAt: connection.lastSeenAt,
          },
        });
      }),
    );
    return true;
  }

  /**
   * Terminates every live agent socket owned by `userId` with a terminal close code (4001) so
   * deactivating or deleting a user immediately cuts off all connected PC agents.
   */
  disconnectWorkstationsForUser(
    userId: string,
    code: number = ADMIN_DISCONNECT_CLOSE_CODE,
    reason = "user revoked",
  ): number {
    const targetOwner = normId(userId);
    let disconnected = 0;
    for (const connection of [...this.connections.values()]) {
      if (normId(connection.ownerUserId) !== targetOwner) continue;
      const generation = this.connGeneration.get(connection.connId) ?? 0;
      this.send(connection.workstationId, { type: "shutdown" });
      this.forget(connection, reason);
      try {
        connection.ws.close(code, reason);
      } catch {
        // socket already closing
      }
      this.track(
        this.persistStatus(connection.workstationId, "offline", new Date(), generation).then(() => {
          if (this.generations.get(connection.workstationId) !== generation) return;
          this.pruneGeneration(connection.workstationId, generation);
          return this.ports.notify({
            type: "workstation.status",
            ownerUserId: connection.ownerUserId,
            payload: {
              workstationId: connection.workstationId,
              status: "offline",
              lastSeenAt: connection.lastSeenAt,
            },
          });
        }),
      );
      disconnected += 1;
    }
    return disconnected;
  }

  /**
   * Graceful stop (AUD-H15d): tell every agent, close its socket and settle every waiting call. The
   * rows are left alone on purpose — the next boot resets them in one statement.
   */
  shutdown(): void {
    for (const connection of [...this.connections.values()]) {
      this.send(connection.workstationId, { type: "shutdown" });
      try {
        connection.ws.close(1001, SHUTDOWN_REASON);
      } catch {
        // already closing
      }
      this.forget(connection, SHUTDOWN_REASON);
    }
    this.generations.clear();
  }

  /** Boot hook: no row may still say online when this process has just started (AUD-H15d). */
  async resetStaleStatuses(): Promise<number> {
    try {
      return await this.ports.resetOnline();
    } catch (err) {
      console.error("[hub] failed to reset online workstations:", err instanceof Error ? err.message : err);
      return 0;
    }
  }

  /** Waits for every queued notification and metadata write, so shutdown does not drop them. */
  async flushEffects(): Promise<void> {
    await Promise.allSettled([...this.effects]);
  }

  /**
   * Writes a status row only while `generation` still owns the workstation, then re-checks: a
   * reconnect that happened during the write must leave the row online, never offline (AUD-H15b).
   */
  private async persistStatus(
    workstationId: string,
    status: WorkstationStatus,
    at: Date,
    generation: number,
  ): Promise<void> {
    if (this.generations.get(workstationId) !== generation) return;
    try {
      await this.ports.setStatus(workstationId, status, at);
    } catch (err) {
      console.error("[hub] failed to persist " + status + " status:", err instanceof Error ? err.message : err);
      return;
    }
    if (status !== "offline") return;
    if (this.generations.get(workstationId) === generation) return;
    if (!this.connections.has(workstationId)) return;
    try {
      await this.ports.setStatus(workstationId, "online", new Date());
    } catch (err) {
      console.error("[hub] failed to restore online status:", err instanceof Error ? err.message : err);
    }
  }

  /** Queues an admin push and keeps it until shutdown has flushed it. */
  private emit(event: InternalEvent): void {
    this.track(this.ports.notify(event));
  }

  private track(effect: Promise<unknown>): void {
    const settled = effect.catch((err: unknown) => {
      console.error("[hub] background write failed:", err instanceof Error ? err.message : err);
    });
    this.effects.add(settled);
    void settled.finally(() => this.effects.delete(settled));
  }

  /** Releases a workstation's generation entry once offline persistence settles and no replacement exists (AUD-V20-I06). */
  private pruneGeneration(workstationId: string, generation: number): void {
    const key = normId(workstationId);
    if (this.generations.get(key) === generation && !this.connections.has(key)) {
      this.generations.delete(key);
    }
  }

  /** Drops a connection from every index and fails its in-flight calls. */
  private forget(connection: AgentConnection, reason: string): void {
    const key = normId(connection.workstationId);
    if (this.connections.get(key)?.connId === connection.connId) {
      this.connections.delete(key);
    }
    this.connGeneration.delete(connection.connId);
    this.metaPersisted.delete(connection.connId);
    this.lastPersisted.delete(connection.connId);
    this.rejectPendingFor(connection.connId, reason);
  }

  private connectionByConnId(connId: string): AgentConnection | null {
    for (const connection of this.connections.values()) {
      if (connection.connId === connId) return connection;
    }
    return null;
  }

  private rejectPendingFor(connId: string, reason: string): void {
    for (const [id, entry] of this.pending) {
      if (entry.connId !== connId) continue;
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(new Error(reason));
    }
  }
}

export const hub = new AgentHub();
