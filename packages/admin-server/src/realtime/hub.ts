/** In-process SSE fan-out for `InternalEvent` frames pushed by the relay. */
import { envInt, type InternalEvent } from "@ai-chat-workstation/shared";
import { sessionIsLive } from "../auth/session.ts";
import { API_SECURITY_HEADERS, jsonError } from "../http.ts";

const KEEPALIVE_MS = 15_000;
const encoder = new TextEncoder();

/** Per-session subscriber cap so one logged-in browser cannot exhaust the global pool (AUD-V15-L09). */
export const MAX_SSE_PER_SESSION = 8;
/** Per-user subscriber cap so one multi-session user cannot starve other users' SSE slots. */
export const MAX_SSE_PER_USER = 16;
/** Default global SSE subscriber ceiling (`ADMIN_MAX_SSE`). */
export const MAX_SSE_SUBSCRIBERS = 64;

/**
 * Hard cap on concurrent subscribers (GWA-I4): every console tab holds one controller, so an
 * unbounded Set is a memory-exhaustion lever for anyone with a session. Past the cap we refuse the
 * new stream with a 503 the console can back off from, instead of quietly growing.
 */
export function maxClients(): number {
  return Math.max(1, envInt("ADMIN_MAX_SSE", MAX_SSE_SUBSCRIBERS));
}

/** Who opened a stream. A revoked or expired session must lose its stream, not only its next request (AUD-M02, AUD-V20-L16). */
export interface StreamOwner {
  sessionId: string;
  userId: string;
  /** Optional session expiry timestamp (ISO string or epoch ms) enforced in the keepalive loop and on publish. */
  expiresAt?: string | number;
}

/** Answers whether the session that opened a stream still exists. Injected so tests need no database. */
export type SessionVerifier = (sessionId: string) => Promise<boolean>;

export interface Hub {
  stream(req: Request, owner: StreamOwner): Response;
  /** Re-checks matching subscribers' sessions and delivers strictly to `owner.userId === event.ownerUserId`. */
  publish(event: InternalEvent): Promise<void>;
  /** Alias for `publish`: delivers strictly to subscribers owned by `event.ownerUserId` (never cross-tenant). */
  broadcast(event: InternalEvent): Promise<void>;
  /** Ends the streams of matching sessions (logout, password change); returns how many it closed. */
  closeMatching(predicate: (owner: StreamOwner) => boolean): number;
  /** Ends every active stream owned by `userId` (deactivation or deletion); returns how many it closed. */
  closeSubscribersForUser(userId: string): number;
  clientCount(): number;
}

interface Subscriber {
  owner: StreamOwner;
  expiresAtMs: number | null;
  controller: ReadableStreamDefaultController<Uint8Array>;
  close(): void;
}

function normalizeUserId(userId: string): string {
  return userId.trim().toLowerCase();
}

function parseExpiresAtMs(expiresAt: string | number | undefined): number | null {
  if (expiresAt === undefined) return null;
  if (typeof expiresAt === "number") return Number.isFinite(expiresAt) ? expiresAt : null;
  const parsed = Date.parse(expiresAt);
  return Number.isFinite(parsed) ? parsed : null;
}

export function createHub(
  limit: number = maxClients(),
  verifySession: SessionVerifier = sessionIsLive,
  perSessionLimit: number = MAX_SSE_PER_SESSION,
  perUserLimit: number = MAX_SSE_PER_USER,
  keepaliveMs: number = KEEPALIVE_MS,
): Hub {
  const subscribers = new Set<Subscriber>();

  function isExpired(subscriber: Subscriber, now: number = Date.now()): boolean {
    return subscriber.expiresAtMs !== null && subscriber.expiresAtMs <= now;
  }

  function sweepExpired(now: number = Date.now()): void {
    for (const existing of [...subscribers]) {
      if (isExpired(existing, now)) existing.close();
    }
  }

  function send(subscriber: Subscriber, text: string): void {
    try {
      subscriber.controller.enqueue(encoder.encode(text));
    } catch {
      subscriber.close();
    }
  }

  /**
   * Session re-check policy: every subscriber's session row is verified once per broadcast, before
   * the frame is queued — approval.request carries a codeSnippet, so a revoked tab must not receive
   * even one more. The events are human-scale (an approval, a status change), so one indexed lookup
   * per subscriber per event is cheap. A failed lookup closes the stream instead of guessing: the
   * browser's EventSource reconnects and the normal auth gate answers 401.
   */
  async function isLive(subscriber: Subscriber): Promise<boolean> {
    try {
      return await verifySession(subscriber.owner.sessionId);
    } catch {
      return false;
    }
  }

  function stream(req: Request, owner: StreamOwner): Response {
    const now = Date.now();
    const expiresAtMs = parseExpiresAtMs(owner.expiresAt);
    if (expiresAtMs !== null && expiresAtMs <= now) {
      return jsonError(401, "unauthenticated", "invalid or expired session");
    }
    sweepExpired(now);

    if (subscribers.size >= limit) {
      return jsonError(503, "too_many_streams", "Live update limit reached; close another console tab and retry.");
    }
    let sessionStreams = 0;
    let userStreams = 0;
    const targetUser = normalizeUserId(owner.userId);
    for (const existing of subscribers) {
      if (existing.owner.sessionId === owner.sessionId) sessionStreams += 1;
      if (normalizeUserId(existing.owner.userId) === targetUser) userStreams += 1;
    }
    if (sessionStreams >= perSessionLimit) {
      return jsonError(
        503,
        "too_many_streams",
        "Too many live update streams open for this session; close another console tab and retry.",
      );
    }
    if (userStreams >= perUserLimit) {
      return jsonError(
        503,
        "too_many_streams",
        "Too many live update streams open for this account; close another console tab and retry.",
      );
    }

    let subscriber: Subscriber | null = null;
    let keepalive: ReturnType<typeof setInterval> | null = null;

    const close = (): void => {
      const current = subscriber;
      if (!current) return;
      subscriber = null;
      subscribers.delete(current);
      // Always detach the abort listener on normal close so long-lived AbortSignals never retain
      // closed subscribers (AUD-V15-L09).
      req.signal.removeEventListener("abort", close);
      if (keepalive) {
        clearInterval(keepalive);
        keepalive = null;
      }
      try {
        current.controller.close();
      } catch {
        // Already closed, or the client cancelled first.
      }
    };

    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        const created: Subscriber = { owner, expiresAtMs, controller, close };
        subscriber = created;
        subscribers.add(created);
        send(created, ": connected\n\n");
        keepalive = setInterval(() => {
          if (!subscriber) return;
          if (isExpired(subscriber)) {
            subscriber.close();
            return;
          }
          send(subscriber, ": keepalive\n\n");
        }, keepaliveMs);
        keepalive.unref?.();
      },
      cancel() {
        close();
      },
    });

    if (req.signal.aborted) {
      close();
    } else {
      req.signal.addEventListener("abort", close, { once: true });
    }

    return new Response(body, {
      headers: {
        ...API_SECURITY_HEADERS,
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-store",
        connection: "keep-alive",
        "x-accel-buffering": "no",
      },
    });
  }

  async function publish(event: InternalEvent): Promise<void> {
    // Invariant 14: fail closed if an event has no ownerUserId, and deliver strictly to matching user streams.
    const eventOwner = typeof event.ownerUserId === "string" ? normalizeUserId(event.ownerUserId) : "";
    if (eventOwner === "") return;

    const frame = `data: ${JSON.stringify(event)}\n\n`;
    const now = Date.now();
    for (const subscriber of [...subscribers]) {
      if (isExpired(subscriber, now)) {
        subscriber.close();
        continue;
      }
      if (normalizeUserId(subscriber.owner.userId) !== eventOwner) continue;
      if (!(await isLive(subscriber))) {
        subscriber.close();
        continue;
      }
      send(subscriber, frame);
    }
  }

  function closeMatching(predicate: (owner: StreamOwner) => boolean): number {
    let closed = 0;
    for (const subscriber of [...subscribers]) {
      if (!predicate(subscriber.owner)) continue;
      subscriber.close();
      closed += 1;
    }
    return closed;
  }

  function closeSubscribersForUser(userId: string): number {
    const target = normalizeUserId(userId);
    return closeMatching((owner) => normalizeUserId(owner.userId) === target);
  }

  return {
    stream,
    publish,
    broadcast: publish,
    closeMatching,
    closeSubscribersForUser,
    clientCount: () => subscribers.size,
  };
}

export const hub = createHub();

export function closeSubscribersForUser(userId: string): number {
  return hub.closeSubscribersForUser(userId);
}
