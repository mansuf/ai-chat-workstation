import { describe, expect, it } from "bun:test";
import type { AiReviewProbeRequest, ApprovalDecisionRequest, RelayAiReviewStatus } from "../packages/shared/src/internal-api.ts";
import {
  ADMIN_INTERNAL_EVENTS_PATH,
  createReplayGuard,
  INTERNAL_MAX_SKEW_MS,
  INTERNAL_NONCE_HEADER,
  INTERNAL_SIGNATURE_HEADER,
  INTERNAL_TIMESTAMP_HEADER,
  internalError,
  internalHeaders,
  internalOk,
  internalSignature,
  RELAY_INTERNAL_PATHS,
  REPLAY_GUARD_MAX_ENTRIES,
  verifyInternalRequest,
} from "../packages/shared/src/internal-api.ts";

const SECRET = "unit-test-secret";
const NOW = 1_700_000_000_000;
const METHOD = "POST";
const PATH = "/internal/workstations/ws-1/config";
const BODY = JSON.stringify({ config: { id: "ws-1", permissionMode: "auto" } });
const NONCE = "0123456789abcdef0123456789abcdef";
const SIGNATURE = internalSignature(SECRET, String(NOW), NONCE, METHOD, PATH, BODY);

function signedHeaders(now = NOW, body = BODY) {
  return internalHeaders(SECRET, METHOD, PATH, body, now, NONCE);
}

function verify(overrides: Partial<Parameters<typeof verifyInternalRequest>[1]> = {}) {
  return verifyInternalRequest(SECRET, {
    method: METHOD,
    pathWithQuery: PATH,
    headers: signedHeaders(),
    rawBody: BODY,
    now: NOW,
    ...overrides,
  });
}

describe("internalSignature", () => {
  it("is deterministic for identical inputs", () => {
    expect(internalSignature(SECRET, String(NOW), NONCE, METHOD, PATH, BODY)).toBe(
      internalSignature(SECRET, String(NOW), NONCE, METHOD, PATH, BODY),
    );
  });

  it("normalises the method casing", () => {
    expect(internalSignature(SECRET, String(NOW), NONCE, "post", PATH, BODY)).toBe(
      internalSignature(SECRET, String(NOW), NONCE, "POST", PATH, BODY),
    );
  });

  const variants: Array<[string, [string, string, string, string, string, string]]> = [
    ["body", [SECRET, String(NOW), NONCE, METHOD, PATH, BODY + " "]],
    ["method", [SECRET, String(NOW), NONCE, "PUT", PATH, BODY]],
    ["path", [SECRET, String(NOW), NONCE, METHOD, PATH + "?x=1", BODY]],
    ["timestamp", [SECRET, String(NOW + 1), NONCE, METHOD, PATH, BODY]],
    ["secret", [SECRET + "-other", String(NOW), NONCE, METHOD, PATH, BODY]],
    ["nonce", [SECRET, String(NOW), NONCE + "ff", METHOD, PATH, BODY]],
  ];
  for (const [label, args] of variants) {
    it("changes when the " + label + " changes", () => {
      expect(internalSignature(...args)).not.toBe(SIGNATURE);
    });
  }
});

describe("internalHeaders", () => {
  it("emits the documented header names and a matching signature", () => {
    const headers = signedHeaders();
    expect(Object.keys(headers)).toContain(INTERNAL_TIMESTAMP_HEADER);
    expect(Object.keys(headers)).toContain(INTERNAL_SIGNATURE_HEADER);
    expect(Object.keys(headers)).toContain(INTERNAL_NONCE_HEADER);
    expect(headers[INTERNAL_NONCE_HEADER]).toBe(NONCE);
    expect(headers[INTERNAL_TIMESTAMP_HEADER]).toBe(String(NOW));
    expect(headers[INTERNAL_SIGNATURE_HEADER]).toBe(SIGNATURE);
    expect(headers["content-type"]).toBe("application/json");
  });

  it("pins the wire contract the relay and admin server both depend on", () => {
    expect(INTERNAL_TIMESTAMP_HEADER).toBe("x-acw-timestamp");
    expect(INTERNAL_SIGNATURE_HEADER).toBe("x-acw-signature");
    expect(INTERNAL_MAX_SKEW_MS).toBe(60_000);
    expect(INTERNAL_NONCE_HEADER).toBe("x-acw-nonce");
  });
});

describe("verifyInternalRequest: accepts", () => {
  it("a freshly signed request", () => {
    const result = verify();
    expect(result.ok).toBe(true);
    expect(result.ok && result.nonce).toBe(NONCE);
  });

  it("a request built with a Headers instance", () => {
    expect(verify({ headers: new Headers(signedHeaders()) }).ok).toBe(true);
  });

  it("a plain object with mixed-case header keys", () => {
    expect(
      verify({
        headers: {
          "X-ACW-Timestamp": String(NOW),
          "X-ACW-Nonce": NONCE,
          "X-ACW-Signature": internalSignature(SECRET, String(NOW), NONCE, METHOD, PATH, BODY),
        },
      }),
    ).toMatchObject({ ok: true });
  });

  it("timestamps exactly at the edge of the replay window", () => {
    for (const edge of [NOW - INTERNAL_MAX_SKEW_MS, NOW + INTERNAL_MAX_SKEW_MS]) {
      expect(verify({ headers: signedHeaders(edge) }).ok).toBe(true);
    }
  });
});

describe("verifyInternalRequest: rejects", () => {
  it("a tampered body", () => {
    expect(verify({ rawBody: BODY.replace("auto", "full_access") })).toEqual({
      ok: false,
      reason: "signature mismatch",
    });
  });

  it("a wrong secret", () => {
    expect(
      verifyInternalRequest("wrong-secret", { method: METHOD, pathWithQuery: PATH, headers: signedHeaders(), rawBody: BODY, now: NOW }),
    ).toEqual({ ok: false, reason: "signature mismatch" });
  });

  it("a tampered path or method", () => {
    expect(verify({ pathWithQuery: PATH + "?tampered=1" })).toEqual({ ok: false, reason: "signature mismatch" });
    expect(verify({ method: "DELETE" })).toEqual({ ok: false, reason: "signature mismatch" });
  });

  it("missing headers", () => {
    expect(verify({ headers: {} })).toEqual({ ok: false, reason: "missing internal auth headers" });
    expect(verify({ headers: { [INTERNAL_TIMESTAMP_HEADER]: String(NOW) } })).toEqual({
      ok: false,
      reason: "missing internal auth headers",
    });
    expect(verify({ headers: { [INTERNAL_TIMESTAMP_HEADER]: undefined, [INTERNAL_SIGNATURE_HEADER]: "x" } })).toEqual({
      ok: false,
      reason: "missing internal auth headers",
    });
  });

  it("a non-numeric timestamp", () => {
    expect(
      verify({ headers: { [INTERNAL_TIMESTAMP_HEADER]: "", [INTERNAL_SIGNATURE_HEADER]: "deadbeef" } }),
    ).toEqual({ ok: false, reason: "missing internal auth headers" });
    for (const bad of ["not-a-number", "NaN", "1e999"]) {
      const headers = {
        [INTERNAL_TIMESTAMP_HEADER]: bad,
        [INTERNAL_NONCE_HEADER]: NONCE,
        [INTERNAL_SIGNATURE_HEADER]: "deadbeef",
      };
      expect(verify({ headers })).toEqual({ ok: false, reason: "invalid timestamp" });
    }
  });

  it("a missing, short or non-hex nonce", () => {
    const withoutNonce = {
      [INTERNAL_TIMESTAMP_HEADER]: String(NOW),
      [INTERNAL_SIGNATURE_HEADER]: internalSignature(SECRET, String(NOW), NONCE, METHOD, PATH, BODY),
    };
    expect(verify({ headers: withoutNonce })).toEqual({ ok: false, reason: "missing or malformed nonce" });
    for (const bad of ["short", "zzzzzzzzzzzzzzzzzzzz", ""]) {
      expect(verify({ headers: { ...signedHeaders(), [INTERNAL_NONCE_HEADER]: bad } })).toEqual({
        ok: false,
        reason: "missing or malformed nonce",
      });
    }
  });

  it("a nonce that does not match the signature", () => {
    expect(
      verify({ headers: { ...signedHeaders(), [INTERNAL_NONCE_HEADER]: "ffffffffffffffffffffffffffffffff" } }),
    ).toEqual({ ok: false, reason: "signature mismatch" });
  });

  it("a replayed request once the guard has seen its nonce", () => {
    const guard = createReplayGuard();
    const fresh = verify();
    expect(fresh.ok).toBe(true);
    if (!fresh.ok) return;
    expect(guard(fresh.nonce)).toBe(true);
    expect(guard(fresh.nonce)).toBe(false);
  });

  it("a stale timestamp outside the replay window", () => {
    const stale = NOW - INTERNAL_MAX_SKEW_MS - 1;
    expect(verify({ headers: signedHeaders(stale) })).toEqual({ ok: false, reason: "timestamp outside replay window" });
  });

  it("a future timestamp outside the replay window", () => {
    const future = NOW + INTERNAL_MAX_SKEW_MS + 1;
    expect(verify({ headers: signedHeaders(future) })).toEqual({ ok: false, reason: "timestamp outside replay window" });
  });

  it("everything when no secret is configured (fail closed)", () => {
    expect(
      verifyInternalRequest("", { method: METHOD, pathWithQuery: PATH, headers: signedHeaders(), rawBody: BODY, now: NOW }),
    ).toEqual({ ok: false, reason: "internal secret not configured" });
  });
});

describe("createReplayGuard: bounded memory (AUD-M14)", () => {
  it("keeps the map at or below the cap when thousands of unique nonces arrive", () => {
    const guard = createReplayGuard();
    for (let index = 0; index < REPLAY_GUARD_MAX_ENTRIES * 5; index += 1) {
      expect(guard("nonce-" + index)).toBe(true);
    }
    expect(guard.size()).toBeLessThanOrEqual(REPLAY_GUARD_MAX_ENTRIES);
    expect(guard.size()).toBe(REPLAY_GUARD_MAX_ENTRIES);
  });

  it("still rejects a nonce inside the window as a replay", () => {
    const guard = createReplayGuard();
    expect(guard(NONCE)).toBe(true);
    expect(guard(NONCE)).toBe(false);
    expect(guard.size()).toBe(1);
  });

  it("drops the oldest insertion at the cap instead of failing open or rejecting new traffic", () => {
    const guard = createReplayGuard();
    for (let index = 0; index < REPLAY_GUARD_MAX_ENTRIES; index += 1) guard("n" + index);
    expect(guard("fresh")).toBe(true); // a new nonce is still admitted
    expect(guard("n0")).toBe(true); // the oldest window is gone: bounded, not unbounded
    expect(guard("fresh")).toBe(false); // recent traffic is still replay-checked
  });

  it("prunes entries whose window has passed", () => {
    const guard = createReplayGuard(0);
    expect(guard("old")).toBe(true);
    expect(guard("new")).toBe(true);
    expect(guard.size()).toBe(1);
  });
});

describe("RELAY_INTERNAL_PATHS", () => {
  it("exposes the documented static relay path", () => {
    expect(RELAY_INTERNAL_PATHS.workstations).toBe("/internal/workstations");
    expect(RELAY_INTERNAL_PATHS.aiReviewTest).toBe("/internal/ai-review/test");
    expect(RELAY_INTERNAL_PATHS.aiReviewStatus).toBe("/internal/settings/ai-review-status");
    expect(RELAY_INTERNAL_PATHS.storageLimits).toBe("/internal/settings/storage-limits");
    expect(RELAY_INTERNAL_PATHS.settingsInvalidate).toBe("/internal/settings/invalidate");
    expect(ADMIN_INTERNAL_EVENTS_PATH).toBe("/internal/events");
  });

  it("URI-encodes non-traversal special characters in every parameterised path", () => {
    const id = "ws 1?#&";
    expect(RELAY_INTERNAL_PATHS.workstationConfig(id)).toBe(
      "/internal/workstations/" + encodeURIComponent(id) + "/config",
    );
    expect(RELAY_INTERNAL_PATHS.workstationBrowse(id)).toBe(
      "/internal/workstations/" + encodeURIComponent(id) + "/browse",
    );
    expect(RELAY_INTERNAL_PATHS.workstationDisconnect(id)).toBe(
      "/internal/workstations/" + encodeURIComponent(id) + "/disconnect",
    );
    expect(RELAY_INTERNAL_PATHS.approvalDecision(id)).toBe("/internal/approvals/" + encodeURIComponent(id) + "/decision");
  });

  it("rejects empty, dot, slash, backslash, and control-char segments in every path builder (AUD-V20-I01)", () => {
    const hostile = ["", "   ", ".", "..", "a/b", "a\\b", "../x?y#z", "id\u0000", "id\nnext", "id\u007f"];
    for (const bad of hostile) {
      expect(() => RELAY_INTERNAL_PATHS.workstationConfig(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationBrowse(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationDisconnect(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationProcesses(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationProcessStatus("ws-1", bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationProcessStop("ws-1", bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.workstationProcessKill("ws-1", bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.approvalDecision(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userGlobalSkills(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userGlobalSkill("user-1", bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userGlobalMcps(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userGlobalMcp("user-1", bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userRevoke(bad)).toThrow();
      expect(() => RELAY_INTERNAL_PATHS.userSettingsInvalidate(bad)).toThrow();
    }
  });

  it("leaves plain ids untouched", () => {
    expect(RELAY_INTERNAL_PATHS.workstationConfig("ws-1")).toBe("/internal/workstations/ws-1/config");
    expect(RELAY_INTERNAL_PATHS.approvalDecision("3f1c2a")).toBe("/internal/approvals/3f1c2a/decision");
  });

  it("requires ownerUserId on ApprovalDecisionRequest (AUD-V20-I02)", () => {
    const req: ApprovalDecisionRequest = { decision: "approved", decidedBy: "admin", ownerUserId: "user-1" };
    expect(req.ownerUserId).toBe("user-1");
  });

  it("exposes v2.2.0 AiReviewProbeRequest and extended RelayAiReviewStatus contracts", () => {
    const probe: AiReviewProbeRequest = { userId: "11111111-1111-4111-8111-111111111111" };
    const status: RelayAiReviewStatus = {
      envKeyConfigured: true,
      envBaseUrlConfigured: true,
      envModel: "jev-1.14.0",
      serverKeyConfigured: true,
      serverDefaultBaseUrl: "https://jev.example.com",
      serverDefaultEndpointPath: "/v1/systemone",
      serverDefaultModel: "jev-1.14.0",
      serverDefaultTimeoutMs: 30_000,
    };
    expect(probe.userId).toBe("11111111-1111-4111-8111-111111111111");
    expect(status.serverDefaultBaseUrl).toBe("https://jev.example.com");
    expect(status.serverDefaultEndpointPath).toBe("/v1/systemone");
    expect(status.serverDefaultTimeoutMs).toBe(30_000);
  });
});

describe("RELAY_INTERNAL_PATHS: background process admin", () => {
  const SAFE_ENCODABLE = "ws 1?#&";
  const SAFE_PROC = "proc 1?x=1#frag";
  const encode = encodeURIComponent;

  it("encodes the workstation id on the process collection", () => {
    const path = RELAY_INTERNAL_PATHS.workstationProcesses(SAFE_ENCODABLE);
    expect(path).toBe("/internal/workstations/" + encode(SAFE_ENCODABLE) + "/processes");
    expect(path.endsWith("/processes")).toBe(true);
  });

  it("keeps the encoded procId as its own segment after the collection", () => {
    expect(RELAY_INTERNAL_PATHS.workstationProcessStatus(SAFE_ENCODABLE, SAFE_PROC)).toBe(
      "/internal/workstations/" + encode(SAFE_ENCODABLE) + "/processes/" + encode(SAFE_PROC),
    );
  });

  it("appends /stop and /kill after the encoded procId", () => {
    const prefix = "/internal/workstations/" + encode(SAFE_ENCODABLE) + "/processes/" + encode(SAFE_PROC);
    expect(RELAY_INTERNAL_PATHS.workstationProcessStop(SAFE_ENCODABLE, SAFE_PROC)).toBe(prefix + "/stop");
    expect(RELAY_INTERNAL_PATHS.workstationProcessKill(SAFE_ENCODABLE, SAFE_PROC)).toBe(prefix + "/kill");
  });

  it("leaves plain ids untouched", () => {
    expect(RELAY_INTERNAL_PATHS.workstationProcesses("ws-1")).toBe("/internal/workstations/ws-1/processes");
    expect(RELAY_INTERNAL_PATHS.workstationProcessStatus("ws-1", "p-1")).toBe(
      "/internal/workstations/ws-1/processes/p-1",
    );
    expect(RELAY_INTERNAL_PATHS.workstationProcessStop("ws-1", "p-1")).toBe(
      "/internal/workstations/ws-1/processes/p-1/stop",
    );
    expect(RELAY_INTERNAL_PATHS.workstationProcessKill("ws-1", "p-1")).toBe(
      "/internal/workstations/ws-1/processes/p-1/kill",
    );
  });
});

describe("RELAY_INTERNAL_PATHS: per-user global skills, MCPs, and settings (v2.1.0)", () => {
  it("exposes per-user global skill and MCP builders and drops legacy unscoped builders", () => {
    expect(RELAY_INTERNAL_PATHS.userGlobalSkills("u-1")).toBe("/internal/users/u-1/skills/global");
    expect(RELAY_INTERNAL_PATHS.userGlobalSkill("u-1", "pdf-tools")).toBe("/internal/users/u-1/skills/global/pdf-tools");
    expect(RELAY_INTERNAL_PATHS.userGlobalMcps("u-1")).toBe("/internal/users/u-1/mcps/global");
    expect(RELAY_INTERNAL_PATHS.userGlobalMcp("u-1", "local-db")).toBe("/internal/users/u-1/mcps/global/local-db");
    expect(RELAY_INTERNAL_PATHS.aiReviewStatus).toBe("/internal/settings/ai-review-status");
    expect(RELAY_INTERNAL_PATHS.settingsInvalidate).toBe("/internal/settings/invalidate");
    expect("globalSkills" in RELAY_INTERNAL_PATHS).toBe(false);
    expect("globalSkill" in RELAY_INTERNAL_PATHS).toBe(false);
  });

  it("URI-encodes safe-but-special characters in user/skill/MCP names within one segment", () => {
    const built = RELAY_INTERNAL_PATHS.userGlobalSkill("u 1", "x ?#&");
    expect(built).toBe("/internal/users/" + encodeURIComponent("u 1") + "/skills/global/" + encodeURIComponent("x ?#&"));
    expect(built.split("/")).toHaveLength(7);
  });
});

describe("internal envelopes", () => {
  it("wraps success as { ok: true, data }", () => {
    expect(internalOk({ workstationId: "ws-1" })).toEqual({ ok: true, data: { workstationId: "ws-1" } });
    expect(internalOk(null)).toEqual({ ok: true, data: null });
  });

  it("wraps failure as { ok: false, error: { code, message } }", () => {
    expect(internalError("forbidden", "not allowed")).toEqual({
      ok: false,
      error: { code: "forbidden", message: "not allowed" },
    });
  });
});
