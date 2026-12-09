/**
 * GWA-I4: relay MCP sessions and admin SSE subscribers are bounded. The relay evicts the
 * least-recently-idle session (and closes it, so nothing leaks); the admin hub refuses the excess
 * subscriber with a 503 instead of growing.
 */
import { describe, expect, test } from "bun:test";
import { admitWithinCap, leastRecentlyIdle, SESSION_LIMIT } from "../packages/mcp-relay/src/mcp/transport.ts";
import { createHub, maxClients, type StreamOwner } from "../packages/admin-server/src/realtime/hub.ts";

interface FakeSession {
  lastSeen: number;
}

function eventsRequest(): Request {
  return new Request("http://127.0.0.1:8121/api/events", { headers: { accept: "text/event-stream" } });
}

function owner(sessionId: string, userId = "u1"): StreamOwner {
  return { sessionId, userId };
}

const decoder = new TextDecoder();

function reader(stream: Response): ReadableStreamDefaultReader<Uint8Array> {
  return stream.body!.getReader();
}

async function readChunk(source: ReadableStreamDefaultReader<Uint8Array>): Promise<{ done: boolean; text: string }> {
  const chunk = await source.read();
  return { done: chunk.done, text: chunk.value ? decoder.decode(chunk.value) : "" };
}

describe("relay MCP session cap", () => {
  test("defaults to 128 sessions", () => {
    expect(SESSION_LIMIT).toBe(128);
  });

  test("evicts the least recently idle session and hands it to the closer", () => {
    const sessions = new Map<string, FakeSession>();
    const closed: string[] = [];
    const dispose = (id: string): void => {
      closed.push(id);
    };
    admitWithinCap(sessions, 3, "a", { lastSeen: 100 }, dispose);
    admitWithinCap(sessions, 3, "b", { lastSeen: 10 }, dispose);
    admitWithinCap(sessions, 3, "c", { lastSeen: 50 }, dispose);
    expect(sessions.size).toBe(3);
    expect(closed).toEqual([]);

    admitWithinCap(sessions, 3, "d", { lastSeen: 200 }, dispose);

    expect(sessions.size).toBe(3);
    expect([...sessions.keys()].sort()).toEqual(["a", "c", "d"]);
    expect(closed).toEqual(["b"]);
    expect(leastRecentlyIdle(sessions)).toBe("c");
  });

  test("repeated churn never grows past the cap or leaks a counter", () => {
    const sessions = new Map<string, FakeSession>();
    const closed: string[] = [];
    const dispose = (id: string): void => {
      closed.push(id);
    };
    for (let index = 0; index < 50; index++) {
      admitWithinCap(sessions, 4, `s${index}`, { lastSeen: index }, dispose);
      expect(sessions.size).toBeLessThanOrEqual(4);
    }
    // 50 admissions, 4 live: every other session was closed exactly once.
    expect(closed.length).toBe(46);
    expect(new Set(closed).size).toBe(46);
    expect([...sessions.keys()]).toEqual(["s46", "s47", "s48", "s49"]);
    expect([...sessions.keys()].some((id) => closed.includes(id))).toBe(false);
  });
});

describe("admin SSE subscriber cap", () => {
  test("refuses the subscriber past the cap with a 503 JSON error", async () => {
    const hub = createHub(2);
    const first = hub.stream(eventsRequest(), owner("s1"));
    const second = hub.stream(eventsRequest(), owner("s2"));
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(hub.clientCount()).toBe(2);

    const refused = hub.stream(eventsRequest(), owner("s3"));
    expect(refused.status).toBe(503);
    expect(refused.headers.get("content-type")).toContain("application/json");
    expect(await refused.json()).toEqual({
      error: { code: "too_many_streams", message: expect.any(String) },
    });
    expect(hub.clientCount()).toBe(2);

    // A closed tab frees its slot.
    await first.body?.cancel();
    expect(hub.clientCount()).toBe(1);
    const reopened = hub.stream(eventsRequest(), owner("s3"));
    expect(reopened.status).toBe(200);
    expect(hub.clientCount()).toBe(2);

    await second.body?.cancel();
    await reopened.body?.cancel();
    expect(hub.clientCount()).toBe(0);
  });

  test("the default cap comes from ADMIN_MAX_SSE and defaults to 64", () => {
    expect(maxClients()).toBe(64);
    const previous = process.env.ADMIN_MAX_SSE;
    process.env.ADMIN_MAX_SSE = "1";
    try {
      const hub = createHub();
      expect(hub.stream(eventsRequest(), owner("s1")).status).toBe(200);
      expect(hub.stream(eventsRequest(), owner("s2")).status).toBe(503);
    } finally {
      if (previous === undefined) delete process.env.ADMIN_MAX_SSE;
      else process.env.ADMIN_MAX_SSE = previous;
    }
  });
});

describe("SSE streams follow their session (AUD-M02)", () => {
  test("a revoked session gets no approval payload and its stream ends", async () => {
    const live = new Set(["s-live"]);
    const hub = createHub(4, async (sessionId) => live.has(sessionId));
    const liveStream = hub.stream(eventsRequest(), owner("s-live", "u1"));
    const revokedStream = hub.stream(eventsRequest(), owner("s-revoked", "u1"));
    expect(hub.clientCount()).toBe(2);

    const liveReader = reader(liveStream);
    const revokedReader = reader(revokedStream);
    expect((await readChunk(liveReader)).text).toContain(": connected");
    expect((await readChunk(revokedReader)).text).toContain(": connected");

    // Logout, session expiry or a password change: the row is gone, the socket is not.
    live.delete("s-revoked");
    await hub.broadcast({ type: "approval.request", ownerUserId: "u1", payload: { codeSnippet: "process.exit(1)" } });

    const delivered = await readChunk(liveReader);
    expect(delivered.text).toContain("approval.request");
    expect(delivered.text).toContain("codeSnippet");

    expect((await readChunk(revokedReader)).done).toBe(true);
    expect(hub.clientCount()).toBe(1);
    await liveReader.cancel();
  });

  test("a failed session re-check closes the stream instead of leaking it", async () => {
    const hub = createHub(2, async () => {
      throw new Error("database down");
    });
    const stream = hub.stream(eventsRequest(), owner("s1", "u1"));
    expect(hub.clientCount()).toBe(1);

    const source = reader(stream);
    await readChunk(source);
    await hub.broadcast({
      type: "workstation.status",
      ownerUserId: "u1",
      payload: { workstationId: "w1", status: "online" },
    });

    expect((await readChunk(source)).done).toBe(true);
    expect(hub.clientCount()).toBe(0);
  });

  test("closeMatching ends exactly the sessions it is given", async () => {
    const hub = createHub(4, async () => true);
    const first = hub.stream(eventsRequest(), owner("s-a", "u1"));
    hub.stream(eventsRequest(), owner("s-b", "u1"));
    hub.stream(eventsRequest(), owner("s-c", "u2"));
    expect(hub.clientCount()).toBe(3);

    // Logout: only the caller's own stream.
    expect(hub.closeMatching((streamOwner) => streamOwner.sessionId === "s-a")).toBe(1);
    expect(hub.clientCount()).toBe(2);

    // Password change: every other session of the same user, and nobody else's.
    expect(hub.closeMatching((streamOwner) => streamOwner.userId === "u1" && streamOwner.sessionId !== "s-a")).toBe(1);
    expect(hub.clientCount()).toBe(1);
    expect(hub.closeMatching(() => false)).toBe(0);

    const source = reader(first);
    await readChunk(source);
    expect((await readChunk(source)).done).toBe(true);
  });

  test("the keepalive never keeps a closed stream alive", async () => {
    const hub = createHub(1, async () => false);
    const stream = hub.stream(eventsRequest(), owner("s1", "u1"));
    const source = reader(stream);
    await readChunk(source);
    await hub.broadcast({ type: "approval.closed", ownerUserId: "u1", payload: { id: "a1" } });
    expect(hub.clientCount()).toBe(0);
    expect((await readChunk(source)).done).toBe(true);
    expect(hub.stream(eventsRequest(), owner("s2")).status).toBe(200);
  });
});
