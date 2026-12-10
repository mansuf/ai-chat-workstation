import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseTrustedProxies, RELAY_INTERNAL_PATHS } from "@ai-chat-workstation/shared";
import { z } from "zod";
import { resolveApiClientIp } from "../packages/admin-server/src/index.ts";
import {
  applyClientPatch,
  REVOKE_ACTIVE_TOKENS_SQL,
  REVOKE_UNUSED_AUTH_CODES_SQL,
  revokeClientCredentials,
  ROTATE_CLIENT_SECRET_SQL,
  rotateClientSecretAndRevoke,
  type RevocationTransactionRunner,
} from "../packages/admin-server/src/routes/oauth-clients.ts";
import {
  API_SECURITY_HEADERS,
  ApiError,
  DEFAULT_MAX_BODY_BYTES,
  MAX_SKILL_BODY_BYTES,
  json,
  jsonError,
  parseBody,
  readRequestText,
  type Ctx,
} from "../packages/admin-server/src/http.ts";
import { createHub, MAX_SSE_PER_SESSION } from "../packages/admin-server/src/realtime/hub.ts";
import { assertSafeRelayPath, RelayError } from "../packages/admin-server/src/relay-client.ts";
import { invalidateRelaySettings } from "../packages/admin-server/src/routes/settings.ts";
import { configSyncStatusFrom } from "../packages/admin-server/src/routes/workstations.ts";
import { hashPassword, verifyPassword } from "../packages/admin-server/src/auth/password.ts";
import { passwordSchema } from "../packages/admin-server/src/routes/auth.ts";
import {
  assertAdminSecrets,
  assertOptionalSecret,
  assertSecret,
  credentialProblem,
  databaseUrlProblem,
  MIN_PASSWORD_LENGTH,
  MIN_SECRET_LENGTH,
  passwordProblem,
  PUBLISHED_PLACEHOLDERS,
  secretProblem,
} from "../packages/admin-server/src/secrets.ts";
import {
  resolveStaticAsset,
  SECURITY_HEADERS,
  serveStatic,
  withSecurityHeaders,
} from "../packages/admin-server/src/static.ts";
import type { AdminEnv } from "../packages/admin-server/src/env.ts";
import * as relaySecrets from "../packages/mcp-relay/src/secrets.ts";
import { csrfMatches, isPublicApiRoute, requiresCsrf } from "../packages/admin-server/src/auth/csrf.ts";
import {
  adminStatusForRelayError,
  clampPagination,
  extractAuthToken,
  extractBearerToken,
  FULL_ACCESS_PHRASE,
  isInsideDirectory,
  MAX_PAGE,
  parseCookies,
  randomToken,
  serializeSessionCookie,
  sha256Hex,
  SESSION_COOKIE,
  timingSafeStringEqual,
  validateFullAccessAck,
} from "../packages/admin-server/src/helpers.ts";

describe("csrf constant-time comparison", () => {
  test("accepts matching tokens", () => {
    expect(timingSafeStringEqual("b3f1c2", "b3f1c2")).toBe(true);
  });

  test("rejects mismatched or truncated tokens", () => {
    expect(timingSafeStringEqual("b3f1c2", "b3f1c3")).toBe(false);
    expect(timingSafeStringEqual("b3f1c2", "b3f1c2x")).toBe(false);
    expect(timingSafeStringEqual("", "b3f1c2")).toBe(false);
  });

  test("csrfMatches fails closed on missing values", () => {
    expect(csrfMatches("token", "token")).toBe(true);
    expect(csrfMatches("token", null)).toBe(false);
    expect(csrfMatches(null, "token")).toBe(false);
    expect(csrfMatches(undefined, undefined)).toBe(false);
    expect(csrfMatches("token", "")).toBe(false);
  });

  test("only mutating /api routes require CSRF, login and register exempt", () => {
    expect(requiresCsrf("POST", "/api/workstations")).toBe(true);
    expect(requiresCsrf("PATCH", "/api/workstations/x")).toBe(true);
    expect(requiresCsrf("PUT", "/api/settings")).toBe(true);
    expect(requiresCsrf("DELETE", "/api/oauth-clients/x")).toBe(true);
    expect(requiresCsrf("POST", "/api/auth/login")).toBe(false);
    expect(requiresCsrf("POST", "/api/auth/register")).toBe(false);
    expect(requiresCsrf("GET", "/api/workstations")).toBe(false);
    expect(requiresCsrf("POST", "/internal/events")).toBe(false);
    expect(isPublicApiRoute("POST", "/api/auth/login")).toBe(true);
    expect(isPublicApiRoute("POST", "/api/auth/register")).toBe(true);
    expect(isPublicApiRoute("POST", "/api/auth/logout")).toBe(false);
    expect(isPublicApiRoute("POST", "/api/auth/password")).toBe(false);
    expect(isPublicApiRoute("POST", "/api/auth/account/delete")).toBe(false);
    expect(requiresCsrf("POST", "/api/auth/account/delete")).toBe(true);
  });
});

describe("session cookie handling", () => {
  test("serializes without Secure when COOKIE_SECURE is off", () => {
    const cookie = serializeSessionCookie("abc123", 28800, false);
    expect(cookie.startsWith(`${SESSION_COOKIE}=abc123`)).toBe(true);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain("Max-Age=28800");
    expect(cookie).not.toContain("Secure");
  });

  test("adds the Secure flag when enabled", () => {
    expect(serializeSessionCookie("abc123", 60, true)).toContain("; Secure");
    expect(serializeSessionCookie("abc123", 60, true)).not.toBe(serializeSessionCookie("abc123", 60, false));
  });

  test("parses the session cookie out of a Cookie header", () => {
    const cookies = parseCookies("theme=dark; acw_session=token-value; other=1");
    expect(cookies[SESSION_COOKIE]).toBe("token-value");
    expect(cookies.theme).toBe("dark");
    expect(parseCookies(null)).toEqual({});
    expect(parseCookies("no-separator; also-none")).toEqual({});
    expect(parseCookies("a=1; =broken")).toEqual({ a: "1" });
  });

  test("round-trips a serialized cookie through the parser", () => {
    const token = randomToken(32);
    const parsed = parseCookies(serializeSessionCookie(token, 60, false));
    expect(parsed[SESSION_COOKIE]).toBe(token);
  });
});

describe("token extraction", () => {
  test("reads bearer tokens", () => {
    expect(extractBearerToken("Bearer abc.def")).toBe("abc.def");
    expect(extractBearerToken("bearer abc.def")).toBe("abc.def");
    expect(extractBearerToken("Basic abc")).toBeNull();
    expect(extractBearerToken(null)).toBeNull();
    expect(extractBearerToken("Bearer ")).toBeNull();
  });

  test("prefers the cookie and falls back to bearer", () => {
    expect(extractAuthToken("acw_session=cookie-token", "Bearer header-token")).toBe("cookie-token");
    expect(extractAuthToken("other=1", "Bearer header-token")).toBe("header-token");
    expect(extractAuthToken(null, null)).toBeNull();
  });
});

describe("password hashing", () => {
  test("argon2id round-trip accepts the right password only", async () => {
    const hash = await hashPassword("correct horse battery staple");
    expect(hash.startsWith("$argon2id$")).toBe(true);
    expect(await verifyPassword("correct horse battery staple", hash)).toBe(true);
    expect(await verifyPassword("wrong password", hash)).toBe(false);
  });

  test("a malformed hash never authenticates", async () => {
    expect(await verifyPassword("whatever", "not-a-hash")).toBe(false);
    expect(await verifyPassword("whatever", "")).toBe(false);
  });
});

describe("pagination clamping", () => {
  test("keeps page >= 1", () => {
    expect(clampPagination("0", "50").page).toBe(1);
    expect(clampPagination("-3", "50").page).toBe(1);
    expect(clampPagination("abc", "50").page).toBe(1);
    expect(clampPagination(null, null).page).toBe(1);
    expect(clampPagination("4", "10")).toEqual({ page: 4, pageSize: 10, limit: 10, offset: 30 });
  });

  test("caps page so OFFSET stays a number MySQL accepts", () => {
    // page=1e30 used to reach the SQL as "OFFSET 2e+31" and answered 500.
    expect(clampPagination("1e30", "50").page).toBe(MAX_PAGE);
    expect(clampPagination("1e30", "50").offset).toBe((MAX_PAGE - 1) * 50);
    expect(clampPagination("Infinity", "50").page).toBe(1);
    expect(clampPagination("9007199254740993", "20").page).toBe(MAX_PAGE);
    expect(clampPagination(String(MAX_PAGE - 1), "20").page).toBe(MAX_PAGE - 1);
    expect(Number.isSafeInteger(clampPagination("1e30", "100").offset)).toBe(true);
  });

  test("keeps pageSize within 1..100", () => {
    expect(clampPagination("1", "0").pageSize).toBe(20);
    expect(clampPagination("1", "-10").pageSize).toBe(20);
    expect(clampPagination("1", "1").pageSize).toBe(1);
    expect(clampPagination("1", "100").pageSize).toBe(100);
    expect(clampPagination("1", "1000").pageSize).toBe(100);
    expect(clampPagination("1", "250").offset).toBe(0);
    expect(clampPagination("2", "250").pageSize).toBe(100);
    expect(clampPagination("2", "250").offset).toBe(100);
  });
});

describe("full access acknowledgement", () => {
  test("rejects missing, incomplete or inexact confirmations", () => {
    expect(validateFullAccessAck(undefined)).toBe(false);
    expect(validateFullAccessAck(null)).toBe(false);
    expect(validateFullAccessAck("ENABLE FULL ACCESS")).toBe(false);
    expect(validateFullAccessAck({})).toBe(false);
    expect(validateFullAccessAck({ acknowledge: FULL_ACCESS_PHRASE })).toBe(false);
    expect(validateFullAccessAck({ iUnderstand: true })).toBe(false);
    expect(validateFullAccessAck({ acknowledge: FULL_ACCESS_PHRASE, iUnderstand: "true" })).toBe(false);
    expect(validateFullAccessAck({ acknowledge: FULL_ACCESS_PHRASE, iUnderstand: 1 })).toBe(false);
    expect(validateFullAccessAck({ acknowledge: "enable full access", iUnderstand: true })).toBe(false);
    expect(validateFullAccessAck({ acknowledge: ` ${FULL_ACCESS_PHRASE}`, iUnderstand: true })).toBe(false);
    expect(validateFullAccessAck({ acknowledge: "I AGREE", iUnderstand: true })).toBe(false);
  });

  test("accepts the exact phrase plus iUnderstand", () => {
    expect(validateFullAccessAck({ acknowledge: FULL_ACCESS_PHRASE, iUnderstand: true })).toBe(true);
    expect(validateFullAccessAck({ name: "pc", acknowledge: FULL_ACCESS_PHRASE, iUnderstand: true })).toBe(true);
  });
});

describe("relay error status mapping", () => {
  test("keeps meaningful relay 4xx, masks relay auth faults as upstream 502", () => {
    expect(adminStatusForRelayError(409)).toBe(409); // offline workstation / already decided
    expect(adminStatusForRelayError(404)).toBe(404);
    expect(adminStatusForRelayError(422)).toBe(422);
    expect(adminStatusForRelayError(401)).toBe(502); // our shared secret is wrong, not the admin session
    expect(adminStatusForRelayError(403)).toBe(502);
    expect(adminStatusForRelayError(500)).toBe(502);
    expect(adminStatusForRelayError(502)).toBe(502);
    expect(adminStatusForRelayError(0)).toBe(502); // unreachable relay
  });
});

describe("misc helpers", () => {
  test("sha256Hex is stable and 64 hex chars", () => {
    expect(sha256Hex("token")).toMatch(/^[0-9a-f]{64}$/);
    expect(sha256Hex("token")).toBe(sha256Hex("token"));
    expect(sha256Hex("token")).not.toBe(sha256Hex("token2"));
  });

  test("randomToken is url-safe and unique", () => {
    const token = randomToken(32);
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken(32)).not.toBe(token);
  });

  test("directory containment works for posix and windows paths", () => {
    expect(isInsideDirectory("/srv/app/src", "/srv/app")).toBe(true);
    expect(isInsideDirectory("/srv/app", "/srv/app")).toBe(true);
    expect(isInsideDirectory("/srv/application", "/srv/app")).toBe(false);
    expect(isInsideDirectory("/etc", "/srv/app")).toBe(false);
    expect(isInsideDirectory("C:\\Work\\proj\\src", "C:\\Work\\proj")).toBe(true);
    expect(isInsideDirectory("c:/work/proj", "C:\\Work\\proj")).toBe(true);
    expect(isInsideDirectory("C:\\Work\\other", "C:\\Work\\proj")).toBe(false);
    // dot segments resolve, so '..' can no longer walk out of an allowed directory
    expect(isInsideDirectory("/srv/app/../etc", "/srv/app")).toBe(false);
    expect(isInsideDirectory("C:\\Work\\..\\..\\Windows", "C:\\Work")).toBe(false);
    expect(isInsideDirectory("C:\\Work\\sub\\..\\src", "C:\\Work")).toBe(true);
  });
});

/** Secret-named values from a shipped .env.example: the documented deploy flow copies them verbatim. */
async function exampleSecrets(file: string): Promise<Map<string, string>> {
  const values = new Map<string, string>();
  for (const line of (await Bun.file(join(import.meta.dir, "..", file)).text()).split("\n")) {
    const match = /^([A-Z0-9_]*(?:SECRET|PASSWORD|API_KEY|DATABASE_URL))=(.*)$/.exec(line.trim());
    if (match) values.set(match[1], match[2]);
  }
  return values;
}

describe("secret gate (GWA-M4)", () => {
  test("refuses empty, short and placeholder values", () => {
    expect(secretProblem("INTERNAL_API_SECRET", "")).not.toBeNull();
    expect(secretProblem("INTERNAL_API_SECRET", undefined)).not.toBeNull();
    expect(secretProblem("INTERNAL_API_SECRET", "   ")).not.toBeNull();
    expect(secretProblem("INTERNAL_API_SECRET", "x".repeat(MIN_SECRET_LENGTH - 1))).not.toBeNull();
    expect(secretProblem("INTERNAL_API_SECRET", "x".repeat(MIN_SECRET_LENGTH))).toBeNull();
    for (const placeholder of PUBLISHED_PLACEHOLDERS) {
      expect(secretProblem("INTERNAL_API_SECRET", placeholder)).not.toBeNull();
    }
    // A placeholder buried inside a DSN is still the published secret.
    expect(
      secretProblem("DATABASE_URL", "mysql://acw:CHANGE_ME_DB_PASSWORD@198.51.100.52:3306/ai_chat_workstation"),
    ).not.toBeNull();
  });

  test("assertSecret throws, assertOptionalSecret allows unset only", () => {
    expect(() => assertSecret("INTERNAL_API_SECRET", "")).toThrow();
    expect(() => assertSecret("INTERNAL_API_SECRET", "REPLACE_WITH_openssl_rand_hex_32")).toThrow();
    expect(assertSecret("INTERNAL_API_SECRET", "a".repeat(32))).toBe("a".repeat(32));
    expect(assertOptionalSecret("BOOTSTRAP_ADMIN_PASSWORD", null)).toBeNull();
    expect(assertOptionalSecret("BOOTSTRAP_ADMIN_PASSWORD", "")).toBeNull();
    expect(() => assertOptionalSecret("BOOTSTRAP_ADMIN_PASSWORD", "CHANGE_ME_BEFORE_FIRST_START")).toThrow();
  });

  test("the documented deploy flow can no longer boot the admin server", () => {
    expect(() =>
      assertAdminSecrets({
        port: 8121,
        host: "127.0.0.1",
        adminBaseUrl: "http://127.0.0.1:8121",
        relayInternalUrl: "http://127.0.0.1:8120",
        internalSecret: "REPLACE_WITH_openssl_rand_hex_32",
        cookieSecure: false,
        bootstrapUser: "admin",
        bootstrapPassword: "CHANGE_ME_BEFORE_FIRST_START",
        sessionTtlHours: 8,
        relayAgentUrl: "",
      }),
    ).toThrow();
  });

  test("every secret value in both .env.example files is rejected", async () => {
    const relay = await exampleSecrets("deploy/mcp-relay/.env.example");
    const admin = await exampleSecrets("deploy/mcp-admin/.env.example");
    expect(relay.size).toBeGreaterThan(0);
    expect(admin.size).toBeGreaterThan(0);
    for (const values of [relay, admin]) {
      for (const [name, value] of values) expect(secretProblem(name, value)).not.toBeNull();
    }
    // The value both examples share (INTERNAL_API_SECRET, DATABASE_URL) is rejected too.
    const repeated = [...relay].filter(([name, value]) => admin.get(name) === value);
    expect(repeated.length).toBeGreaterThan(0);
    for (const [name, value] of repeated) expect(secretProblem(name, value)).not.toBeNull();
  });

  test("the relay and admin copies of the gate stay identical", () => {
    expect(relaySecrets.PUBLISHED_PLACEHOLDERS).toEqual(PUBLISHED_PLACEHOLDERS);
    expect(relaySecrets.MIN_SECRET_LENGTH).toBe(MIN_SECRET_LENGTH);
    expect(relaySecrets.MIN_PASSWORD_LENGTH).toBe(MIN_PASSWORD_LENGTH);
    for (const value of ["", "short", "x".repeat(32), "REPLACE_WITH_openssl_rand_hex_32", "mysql://u:CHANGE_ME_DB_PASSWORD@h/db"]) {
      expect(relaySecrets.secretProblem("X", value)).toBe(secretProblem("X", value));
    }
    for (const value of ["", "short", "correct-horse", "x".repeat(32), "CHANGE_ME_BEFORE_FIRST_START"]) {
      expect(relaySecrets.passwordProblem("X", value)).toBe(passwordProblem("X", value));
      expect(relaySecrets.credentialProblem("X", value)).toBe(credentialProblem("X", value));
    }
    for (const dsn of ["", "mysql://acw:real@127.0.0.1:3306/db", "mysql://u:CHANGE_ME_DB_PASSWORD@h/db"]) {
      expect(relaySecrets.databaseUrlProblem(dsn, true)).toBe(databaseUrlProblem(dsn, true));
      expect(relaySecrets.databaseUrlProblem(dsn, false)).toBe(databaseUrlProblem(dsn, false));
    }
  });
});

/** A minimal AdminEnv for the boot gate; the secret gate only reads the fields it names. */
function adminConfig(overrides: Partial<AdminEnv> = {}): AdminEnv {
  return {
    port: 8121,
    host: "127.0.0.1",
    adminBaseUrl: "http://127.0.0.1:8121",
    relayInternalUrl: "http://127.0.0.1:8120",
    internalSecret: "a".repeat(MIN_SECRET_LENGTH),
    cookieSecure: false,
    bootstrapUser: "admin",
    bootstrapPassword: null,
    sessionTtlHours: 8,
    relayAgentUrl: "",
    ...overrides,
  };
}

const LIVE_DSN = "mysql://acw:real-db-password@198.51.100.52:3306/ai_chat_workstation";
const PLACEHOLDER_DSN = "mysql://acw:CHANGE_ME_DB_PASSWORD@198.51.100.52:3306/ai_chat_workstation";

describe("secret policy per secret (AUD-H05)", () => {
  test("an operator admin password only has to reach MIN_PASSWORD_LENGTH", () => {
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    expect(passwordProblem("BOOTSTRAP_ADMIN_PASSWORD", "correct-horse")).toBeNull();
    expect(passwordProblem("BOOTSTRAP_ADMIN_PASSWORD", "x".repeat(MIN_PASSWORD_LENGTH - 1))).not.toBeNull();
    expect(passwordProblem("BOOTSTRAP_ADMIN_PASSWORD", "")).not.toBeNull();
    // Placeholder rejection is unchanged for the password.
    for (const placeholder of PUBLISHED_PLACEHOLDERS) {
      expect(passwordProblem("BOOTSTRAP_ADMIN_PASSWORD", placeholder)).not.toBeNull();
    }
    // The HMAC key between the two servers keeps the strong minimum.
    expect(MIN_SECRET_LENGTH).toBe(32);
    expect(secretProblem("INTERNAL_API_SECRET", "x".repeat(MIN_SECRET_LENGTH - 1))).not.toBeNull();
  });

  test("an AI reviewer API key is a bearer credential: only 'configured' matters", () => {
    expect(credentialProblem("AI_REVIEW_API_KEY", "sk-local-key")).toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "abc")).toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "")).not.toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "  ")).not.toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "sk-REPLACE_WITH_9ROUTER_KEY")).not.toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "sk-REPLACE_WITH_SUMOPOD_KEY")).not.toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "sk-REPLACE_WITH_AI_REVIEW_KEY")).not.toBeNull();
    expect(credentialProblem("AI_REVIEW_API_KEY", "sk-REPLACE_WITH_JEV_KEY")).not.toBeNull();
    // The relay copy still applies the 32-character rule here; see secrets.ts for the mirroring edit.
    expect(secretProblem("AI_REVIEW_API_KEY", "sk-local-key")).not.toBeNull();
  });

  test("the boot gate accepts a normal 16-character admin password", () => {
    expect(() =>
      assertAdminSecrets(adminConfig({ bootstrapPassword: "correct-horse-42" }), {
        databaseUrl: LIVE_DSN,
        production: true,
      }),
    ).not.toThrow();
    expect(() =>
      assertAdminSecrets(adminConfig({ bootstrapPassword: "too-short" }), { databaseUrl: LIVE_DSN, production: true }),
    ).toThrow();
    // Unset stays allowed: the console can still be seeded by hand.
    expect(() => assertAdminSecrets(adminConfig(), { databaseUrl: LIVE_DSN, production: true })).not.toThrow();
  });

  test("DATABASE_URL is refused when missing, and when it is a published placeholder in production", () => {
    expect(databaseUrlProblem("")).not.toBeNull();
    expect(databaseUrlProblem(undefined)).not.toBeNull();
    expect(databaseUrlProblem("   ")).not.toBeNull();
    expect(databaseUrlProblem(LIVE_DSN, true)).toBeNull();
    expect(databaseUrlProblem(PLACEHOLDER_DSN, false)).toBeNull();
    expect(databaseUrlProblem(PLACEHOLDER_DSN, true)).not.toBeNull();

    const config = adminConfig();
    expect(() => assertAdminSecrets(config, { databaseUrl: "", production: false })).toThrow(/DATABASE_URL/);
    expect(() => assertAdminSecrets(config, { databaseUrl: PLACEHOLDER_DSN, production: true })).toThrow(/placeholder/);
    expect(() => assertAdminSecrets(config, { databaseUrl: PLACEHOLDER_DSN, production: false })).not.toThrow();
  });
});

describe("password change floor (AUD-NEW-L03)", () => {
  test("a new password may not be shorter than MIN_PASSWORD_LENGTH", () => {
    // The console mirror hard-codes 12; a floor that quietly dropped to 8 would still look valid here.
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    const request = { currentPassword: "correct-horse", newPassword: "x".repeat(MIN_PASSWORD_LENGTH) };
    expect(passwordSchema.safeParse(request).success).toBe(true);
    expect(passwordSchema.safeParse({ ...request, newPassword: "x".repeat(MIN_PASSWORD_LENGTH - 1) }).success).toBe(false);
    expect(passwordSchema.safeParse({ ...request, newPassword: "x".repeat(1025) }).success).toBe(false);
    expect(passwordSchema.safeParse({ ...request, currentPassword: "" }).success).toBe(false);
  });
});

describe("console security headers (AUD-M18)", () => {
  test("every response the console loads carries frame, sniffing, referrer and CSP headers", async () => {
    const guarded = withSecurityHeaders(
      Response.json({ ok: true }, { status: 500, headers: { "cache-control": "no-store" } }),
    );
    expect(guarded.status).toBe(500);
    expect(guarded.headers.get("cache-control")).toBe("no-store");
    expect(guarded.headers.get("x-frame-options")).toBe("DENY");
    expect(guarded.headers.get("x-content-type-options")).toBe("nosniff");
    expect(guarded.headers.get("referrer-policy")).toBe("no-referrer");

    const csp = SECURITY_HEADERS["content-security-policy"] ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain("script-src 'self' 'unsafe-inline'");
    expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
  });

  test("the static layer applies them to what it actually serves", async () => {
    const url = new URL("http://admin.local/");
    const response = await serveStatic(new Request(url, { method: "DELETE" }), url);
    expect(response.status).toBe(405);
    expect(response.headers.get("x-frame-options")).toBe("DENY");

    // Only when the console has been built; dist/ is git-ignored.
    if (await Bun.file(join(import.meta.dir, "..", "packages/admin-web/dist/index.html")).exists()) {
      const page = await serveStatic(new Request(url), url);
      expect(page.status).toBe(200);
      expect(page.headers.get("x-frame-options")).toBe("DENY");
      expect(page.headers.get("content-security-policy")).toContain("default-src 'none'");
      await page.body?.cancel();
    }
  });
});

describe("static asset path guard (GWA-L1)", () => {
  test("a NUL byte in a static path is refused instead of throwing", async () => {
    const url = new URL("http://admin.local/..%00/package.json");
    const response = await serveStatic(new Request(url), url);
    expect(response.status).not.toBe(500);
    expect(await response.text()).not.toContain('"workspaces"');
  });
});

/** The clock the revocation lane accepts: one injected instant, so nothing here depends on Date.now(). */
const NOW = new Date("2026-01-02T03:04:05.000Z");
const AT = "2026-01-02 03:04:05";

interface FakeTransaction {
  runner: RevocationTransactionRunner;
  /** Every statement the transaction carried, in order. */
  statements: { sql: string; params: unknown[] }[];
  /** What each revoke reports: MySQL's affectedRows, which is what the response counts. */
  counts: { tokens: number; codes: number };
  committed: boolean;
}

function fakeTransaction(): FakeTransaction {
  const fake = {
    statements: [],
    counts: { tokens: 2, codes: 1 },
    committed: false,
  } as unknown as FakeTransaction;
  fake.runner = async (work) => {
    await work(async (sql, params) => {
      fake.statements.push({ sql, params });
      if (sql === REVOKE_ACTIVE_TOKENS_SQL) return fake.counts.tokens;
      if (sql === REVOKE_UNUSED_AUTH_CODES_SQL) return fake.counts.codes;
      return 1;
    });
    fake.committed = true;
  };
  return fake;
}

describe("OAuth revocation statements (v1.5.0 Item 2)", () => {
  test("both revokes are guarded updates on the OAuth client id, run in one order", async () => {
    const run = fakeTransaction();
    const statements: { sql: string; params: unknown[] }[] = [];

    const counts = await revokeClientCredentials(
      async (sql, params) => {
        statements.push({ sql, params });
        return sql === REVOKE_ACTIVE_TOKENS_SQL ? 4 : 3;
      },
      "acw-abc123",
      AT,
    );

    expect(counts).toEqual({ revokedTokens: 4, usedAuthCodes: 3 });
    // The exact statements: the client_id filter and the NULL guards are what make a revoke idempotent,
    // and the counters the response reports are these statements' affectedRows.
    expect(REVOKE_ACTIVE_TOKENS_SQL).toBe("UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL");
    expect(REVOKE_UNUSED_AUTH_CODES_SQL).toBe(
      "UPDATE oauth_auth_codes SET used_at = ? WHERE client_id = ? AND used_at IS NULL",
    );
    expect(statements.map((statement) => statement.sql)).toEqual([REVOKE_ACTIVE_TOKENS_SQL, REVOKE_UNUSED_AUTH_CODES_SQL]);
    for (const statement of statements) expect(statement.params).toEqual([AT, "acw-abc123"]);
  });

  test("a rotation stamps the hash and both revokes with one instant, hash first", async () => {
    const run = fakeTransaction();
    const closed: string[] = [];
    let committedWhenClosed: boolean | null = null;

    const result = await rotateClientSecretAndRevoke(
      {
        id: "client-row-id",
        clientId: "acw-abc123",
        clientSecretHash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA",
        now: NOW,
      },
      {
        runTransaction: run.runner,
        closeSessions: async (clientId) => {
          committedWhenClosed = run.committed;
          closed.push(clientId);
          return true;
        },
      },
    );

    expect(result).toEqual({ revokedTokens: 2, usedAuthCodes: 1, sessionsClosed: true, closedSessions: null });
    expect(ROTATE_CLIENT_SECRET_SQL).toBe("UPDATE oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE id = ?");
    expect(run.statements.map((statement) => statement.sql)).toEqual([
      ROTATE_CLIENT_SECRET_SQL,
      REVOKE_ACTIVE_TOKENS_SQL,
      REVOKE_UNUSED_AUTH_CODES_SQL,
    ]);
    // Order is load-bearing: a client still holding the old secret must already fail when its tokens die.
    expect(run.statements[0].params).toEqual(["$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA", AT, "client-row-id"]);
    for (const statement of run.statements.slice(1)) expect(statement.params).toEqual([AT, "acw-abc123"]);
    expect(run.committed).toBe(true);
    // Sessions are dropped after the commit, by the OAuth client id rather than the row id.
    expect(committedWhenClosed).toBe(true);
    expect(closed).toEqual(["acw-abc123"]);
  });

  test("a close that fails is reported and never undoes the committed rotation", async () => {
    const run = fakeTransaction();

    const result = await rotateClientSecretAndRevoke(
      { id: "client-row-id", clientId: "acw-abc123", clientSecretHash: "hash", now: NOW },
      { runTransaction: run.runner, closeSessions: async () => false },
    );

    expect(result).toEqual({ revokedTokens: 2, usedAuthCodes: 1, sessionsClosed: false, closedSessions: null });
    expect(run.committed).toBe(true);
  });

  test("a detailed close verdict forwards numeric closedSessions and failure states (AUD-V15-L01)", async () => {
    const okRun = fakeTransaction();
    const okResult = await rotateClientSecretAndRevoke(
      { id: "client-row-id", clientId: "acw-abc123", clientSecretHash: "hash", now: NOW },
      { runTransaction: okRun.runner, closeSessions: async () => ({ ok: true, closed: 3 }) },
    );
    expect(okResult).toEqual({ revokedTokens: 2, usedAuthCodes: 1, sessionsClosed: true, closedSessions: 3 });
    expect(okRun.committed).toBe(true);

    const failedRun = fakeTransaction();
    const failedResult = await rotateClientSecretAndRevoke(
      { id: "client-row-id", clientId: "acw-abc123", clientSecretHash: "hash", now: NOW },
      { runTransaction: failedRun.runner, closeSessions: async () => ({ ok: false, closed: null }) },
    );
    expect(failedResult).toEqual({ revokedTokens: 2, usedAuthCodes: 1, sessionsClosed: false, closedSessions: null });
    expect(failedRun.committed).toBe(true);
  });

  test("a deactivation busts both tables inside the same transaction as the row update", async () => {
    const run = fakeTransaction();

    const result = await applyClientPatch(
      {
        id: "client-row-id",
        clientId: "acw-abc123",
        sets: ["is_active = ?", "updated_at = ?"],
        params: [0, AT],
        revokesSessions: true,
        now: NOW,
      },
      run.runner,
    );

    expect(result).toEqual({ revokedTokens: 2, usedAuthCodes: 1 });
    expect(run.statements.map((statement) => statement.sql)).toEqual([
      "UPDATE oauth_clients SET is_active = ?, updated_at = ? WHERE id = ?",
      REVOKE_ACTIVE_TOKENS_SQL,
      REVOKE_UNUSED_AUTH_CODES_SQL,
    ]);
    // The patch keeps its own placeholder order and appends the row id last.
    expect(run.statements[0].params).toEqual([0, AT, "client-row-id"]);
    for (const statement of run.statements.slice(1)) expect(statement.params).toEqual([AT, "acw-abc123"]);
    expect(run.committed).toBe(true);
  });
});

describe("relay settings cache invalidation (v1.5.0 Item 6)", () => {
  test("one save fires exactly one invalidation at the relay's own path", async () => {
    const calls: { method: string; path: string; body: unknown }[] = [];

    const delivered = await invalidateRelaySettings(async (method, path, body) => {
      calls.push({ method, path, body });
      return {};
    });

    expect(delivered).toBe(true);
    expect(calls).toEqual([{ method: "POST", path: RELAY_INTERNAL_PATHS.settingsInvalidate, body: {} }]);
    expect(RELAY_INTERNAL_PATHS.settingsInvalidate).toBe("/internal/settings/invalidate");
  });

  test("an unreachable relay or a 401 is a log line, never a failed save", async () => {
    const failures = [
      new RelayError("relay_unreachable", "connect ECONNREFUSED"),
      new RelayError("unauthorized", "signature mismatch", 401),
      new Error("boom"),
    ];
    for (const failure of failures) {
      let delivered: boolean | null = null;
      let caught: unknown = null;
      try {
        delivered = await invalidateRelaySettings(async () => {
          throw failure;
        });
      } catch (err) {
        caught = err;
      }
      // Unlike disconnectAgentAfterRotation this one owes no promise: the save is already committed.
      expect(caught).toBeNull();
      expect(delivered).toBe(false);
    }
  });
});

describe("config sync status from a relay answer (v1.5.0 Item 7)", () => {
  const DIRS = ["/data/skills"];

  test("a legacy relay only says delivered:true, and that is not a failure", () => {
    // No acknowledgement simply means the agent never confirmed; the roots we asked for stand in.
    expect(configSyncStatusFrom({ delivered: true }, DIRS)).toEqual({
      delivered: true,
      acknowledged: false,
      localSkillsDirs: DIRS,
    });
    expect(configSyncStatusFrom({ delivered: true }, DIRS).reason).toBeUndefined();
  });

  test("an acknowledged push reports both flags and the roots the agent reports", () => {
    expect(configSyncStatusFrom({ delivered: true, acknowledged: true, localSkillsDirs: ["/srv/skills"] }, DIRS)).toEqual({
      delivered: true,
      acknowledged: true,
      localSkillsDirs: ["/srv/skills"],
    });
    // A malformed root list falls back to the requested ones instead of dropping the field.
    expect(configSyncStatusFrom({ delivered: true, localSkillsDirs: ["/srv/skills", 7] }, DIRS).localSkillsDirs).toEqual(DIRS);
    expect(configSyncStatusFrom({ delivered: true, localSkillsDirs: "/srv/skills" }, DIRS).localSkillsDirs).toEqual(DIRS);
    // Only a literal true acknowledges: "yes" or 1 is not an agent confirmation.
    expect(configSyncStatusFrom({ delivered: true, acknowledged: "yes" }, DIRS).acknowledged).toBe(false);
  });

  test("a not-delivered answer keeps the relay's reason and invents one when it sends none", () => {
    expect(configSyncStatusFrom({ delivered: false, acknowledged: false, reason: "agent is offline" }, DIRS)).toEqual({
      delivered: false,
      acknowledged: false,
      reason: "agent is offline",
      localSkillsDirs: DIRS,
    });
    expect(configSyncStatusFrom({ delivered: false }, DIRS).reason).toBe("relay reported the config was not delivered");
    expect(configSyncStatusFrom({ delivered: false, reason: "" }, DIRS).reason).toBe(
      "relay reported the config was not delivered",
    );
  });

  test("garbage is not delivered, and says why", () => {
    for (const garbage of [null, undefined, [], "delivered", 42, true]) {
      const status = configSyncStatusFrom(garbage, DIRS);
      expect(status.delivered).toBe(false);
      expect(status.acknowledged).toBe(false);
      expect(status.reason).toBe("relay returned an unexpected config sync status");
      expect(status.localSkillsDirs).toEqual(DIRS);
    }
  });
});

function bodyCtx(req: Request): Ctx {
  return { req, url: new URL(req.url), params: {}, session: null, ip: "127.0.0.1" };
}

async function expectApiError(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(ApiError);
    return err as ApiError;
  }
  throw new Error("expected ApiError");
}

describe("parseBody content-type and byte cap (AUD-V15-M01, AUD-V15-M15)", () => {
  const schema = z.object({ name: z.string() });

  test("default and skill body limits match the documented caps", () => {
    expect(DEFAULT_MAX_BODY_BYTES).toBe(1 * 1024 * 1024);
    expect(MAX_SKILL_BODY_BYTES).toBe(16 * 1024 * 1024);
  });

  test("accepts application/json with or without charset parameters", async () => {
    for (const contentType of ["application/json", "application/json; charset=utf-8", "APPLICATION/JSON; Charset=UTF-8"]) {
      const req = new Request("http://admin.local/api/test", {
        method: "POST",
        headers: { "content-type": contentType },
        body: JSON.stringify({ name: "ok" }),
      });
      expect(await parseBody(bodyCtx(req), schema)).toEqual({ name: "ok" });
    }
  });

  test("rejects missing or non-JSON Content-Type with 415 unsupported_media_type", async () => {
    const cases: Array<Record<string, string>> = [
      {},
      { "content-type": "text/plain" },
      { "content-type": "text/plain; charset=utf-8" },
      { "content-type": "application/x-www-form-urlencoded" },
      { "content-type": "multipart/form-data; boundary=abc" },
    ];
    for (const headers of cases) {
      const req = new Request("http://admin.local/api/test", {
        method: "POST",
        headers,
        body: JSON.stringify({ name: "ok" }),
      });
      const err = await expectApiError(parseBody(bodyCtx(req), schema));
      expect(err.status).toBe(415);
      expect(err.code).toBe("unsupported_media_type");
    }
  });

  test("rejects oversized bodies via Content-Length and via streaming read with 413 payload_too_large", async () => {
    const declared = new Request("http://admin.local/api/test", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": "500" },
      body: JSON.stringify({ name: "a".repeat(20) }),
    });
    const declaredErr = await expectApiError(parseBody(bodyCtx(declared), schema, { maxBytes: 100 }));
    expect(declaredErr.status).toBe(413);
    expect(declaredErr.code).toBe("payload_too_large");

    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode('{"name":"'));
        controller.enqueue(encoder.encode("x".repeat(80)));
        controller.enqueue(encoder.encode('"}'));
        controller.close();
      },
    });
    const streamed = new Request("http://admin.local/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
    });
    const streamErr = await expectApiError(parseBody(bodyCtx(streamed), schema, { maxBytes: 64 }));
    expect(streamErr.status).toBe(413);
    expect(streamErr.code).toBe("payload_too_large");

    // Multi-byte UTF-8 counts bytes, not JS string length.
    const multibytePayload = JSON.stringify({ name: "€".repeat(20) }); // 60 UTF-8 bytes + JSON wrapper
    const multibyteReq = new Request("http://admin.local/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: multibytePayload,
    });
    const byteErr = await expectApiError(parseBody(bodyCtx(multibyteReq), schema, { maxBytes: 50 }));
    expect(byteErr.status).toBe(413);

    // Exact boundary succeeds.
    const exactPayload = JSON.stringify({ name: "abc" });
    const exactBytes = Buffer.byteLength(exactPayload, "utf8");
    const exactReq = new Request("http://admin.local/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: exactPayload,
    });
    expect(await readRequestText(exactReq, exactBytes)).toBe(exactPayload);
  });
});

describe("API security headers on JSON, error, and SSE responses (AUD-V15-L10)", () => {
  test("json() and jsonError() attach all API_SECURITY_HEADERS plus no-store", () => {
    for (const res of [json({ ok: true }), jsonError(400, "bad_request", "nope")]) {
      for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
        expect(res.headers.get(name)).toBe(value);
      }
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
  });

  test("SSE responses carry all API_SECURITY_HEADERS", async () => {
    const hub = createHub(16, async () => true, MAX_SSE_PER_SESSION);
    const ac = new AbortController();
    const res = hub.stream(new Request("http://admin.local/api/events", { signal: ac.signal }), {
      sessionId: "sess-hdr",
      userId: "u1",
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/event-stream; charset=utf-8");
    expect(res.headers.get("cache-control")).toBe("no-store");
    for (const [name, value] of Object.entries(API_SECURITY_HEADERS)) {
      expect(res.headers.get(name)).toBe(value);
    }
    ac.abort();
    await res.body?.cancel();
  });
});

describe("static asset canonicalization and traversal guard (AUD-V15-L10)", () => {
  test("canonical assets/ resolves as assets/, while /assets/../index.html resolves to index.html and escapes fail", () => {
    const root = mkdtempSync(join(tmpdir(), "acw-static-test-"));
    const dist = join(root, "dist");
    const assets = join(dist, "assets");
    try {
      mkdirSync(assets, { recursive: true });
      writeFileSync(join(dist, "index.html"), "<!doctype html><title>admin</title>");
      writeFileSync(join(assets, "app-abc123.js"), "console.log('ok');");
      writeFileSync(join(root, "outside.txt"), "secret");

      const asset = resolveStaticAsset("/assets/app-abc123.js", dist);
      expect(asset).not.toBeNull();
      expect(asset?.relativePath).toBe("assets/app-abc123.js");
      expect(asset?.relativePath.startsWith("assets/")).toBe(true);

      // Decoded form of /assets/%2e%2e/index.html must normalize to index.html, NEVER assets/... (no immutable cache).
      const collapsed = resolveStaticAsset("/assets/../index.html", dist);
      expect(collapsed).not.toBeNull();
      expect(collapsed?.relativePath).toBe("index.html");
      expect(collapsed?.relativePath.startsWith("assets/")).toBe(false);

      // Traversal outside dist, directories, and control chars all return null.
      expect(resolveStaticAsset("/../outside.txt", dist)).toBeNull();
      expect(resolveStaticAsset("/assets/../../outside.txt", dist)).toBeNull();
      expect(resolveStaticAsset("/assets", dist)).toBeNull();
      expect(resolveStaticAsset("/", dist)).toBeNull();
      expect(resolveStaticAsset("/index.html\u0000", dist)).toBeNull();
      expect(resolveStaticAsset("/assets/\napp-abc123.js", dist)).toBeNull();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("serveStatic never gives /assets/%2e%2e/index.html an immutable cache header", async () => {
    const url = new URL("http://admin.local/assets/%2e%2e/index.html");
    const res = await serveStatic(new Request(url), url);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    await res.body?.cancel();
  });

  test("serveStatic returns 404 for missing /assets/* files, keeps /assets/%2e%2e/index.html no-store, and serves SPA fallback for client routes", async () => {
    const root = mkdtempSync(join(tmpdir(), "acw-static-spa-"));
    const dist = join(root, "dist");
    const assets = join(dist, "assets");
    try {
      mkdirSync(assets, { recursive: true });
      const html = "<!doctype html><html><head><title>AI Chat Workstation</title></head><body><div id='root'></div></body></html>";
      writeFileSync(join(dist, "index.html"), html);
      writeFileSync(join(assets, "app-abc123.js"), "console.log('bundle');");

      // Existing hashed asset gets immutable cache + security headers.
      const existingUrl = new URL("http://admin.local/assets/app-abc123.js");
      const existing = await serveStatic(new Request(existingUrl), existingUrl, dist);
      expect(existing.status).toBe(200);
      expect(existing.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
      expect(existing.headers.get("x-content-type-options")).toBe("nosniff");
      expect(await existing.text()).toBe("console.log('bundle');");

      // Missing /assets/* returns JSON 404 (never index.html) with no-store + security headers.
      const missingUrl = new URL("http://admin.local/assets/missing.js");
      const missing = await serveStatic(new Request(missingUrl), missingUrl, dist);
      expect(missing.status).toBe(404);
      expect(missing.headers.get("cache-control")).toBe("no-store");
      expect(missing.headers.get("content-type")).toContain("application/json");
      expect(missing.headers.get("x-frame-options")).toBe("DENY");
      expect(await missing.json()).toEqual({ error: { code: "not_found", message: "static asset not found" } });

      // Traversal /assets/%2e%2e/index.html stays no-store.
      const traversalUrl = new URL("http://admin.local/assets/%2e%2e/index.html");
      const traversal = await serveStatic(new Request(traversalUrl), traversalUrl, dist);
      expect(traversal.status).toBe(200);
      expect(traversal.headers.get("cache-control")).toBe("no-store");
      expect(await traversal.text()).toBe(html);

      // SPA fallback serves index.html for public landing, auth, and console deep links.
      for (const routePath of ["/", "/login", "/register", "/app", "/app/settings", "/app/workstations/ws-1"]) {
        const spaUrl = new URL(`http://admin.local${routePath}`);
        const res = await serveStatic(new Request(spaUrl), spaUrl, dist);
        expect(res.status).toBe(200);
        expect(res.headers.get("cache-control")).toBe("no-store");
        expect(res.headers.get("content-type")).toBe("text/html; charset=utf-8");
        expect(res.headers.get("x-frame-options")).toBe("DENY");
        expect(await res.text()).toBe(html);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("admin-server TRUSTED_PROXIES client IP resolution", () => {
  test("honors X-Forwarded-For rightmost untrusted hop only when the socket peer is trusted", () => {
    const trusted = parseTrustedProxies("127.0.0.1, ::1, 10.0.0.10");
    const reqA = new Request("http://admin.local/api/auth/login", {
      headers: { "x-forwarded-for": "198.51.100.77, 203.0.113.10" },
    });
    const reqB = new Request("http://admin.local/api/auth/login", {
      headers: { "x-forwarded-for": "203.0.113.20, 10.0.0.10" },
    });

    // Trusted proxy peers resolve distinct client IPs rather than colliding on 127.0.0.1.
    expect(resolveApiClientIp("127.0.0.1", reqA, trusted)).toBe("203.0.113.10");
    expect(resolveApiClientIp("::ffff:127.0.0.1", reqB, trusted)).toBe("203.0.113.20");

    // Untrusted peer or empty TRUSTED_PROXIES ignores spoofed X-Forwarded-For.
    expect(resolveApiClientIp("198.51.100.99", reqA, trusted)).toBe("198.51.100.99");
    expect(resolveApiClientIp("127.0.0.1", reqA, new Set())).toBe("127.0.0.1");
  });
});

describe("SSE hub per-session cap and abort-listener cleanup (AUD-V15-L09)", () => {
  test("enforces MAX_SSE_PER_SESSION per session while permitting other sessions, and respects global cap", async () => {
    expect(MAX_SSE_PER_SESSION).toBe(8);
    const hub = createHub(64, async () => true, MAX_SSE_PER_SESSION);
    const controllers: AbortController[] = [];
    const responses: Response[] = [];

    for (let i = 0; i < MAX_SSE_PER_SESSION; i += 1) {
      const ac = new AbortController();
      controllers.push(ac);
      const res = hub.stream(new Request("http://admin.local/api/events", { signal: ac.signal }), {
        sessionId: "sess-a",
        userId: "u1",
      });
      expect(res.status).toBe(200);
      responses.push(res);
    }
    expect(hub.clientCount()).toBe(MAX_SSE_PER_SESSION);

    // 9th stream for sess-a is rejected with 503 too_many_streams.
    const rejected = hub.stream(new Request("http://admin.local/api/events"), { sessionId: "sess-a", userId: "u1" });
    expect(rejected.status).toBe(503);
    expect(((await rejected.json()) as { error: { code: string } }).error.code).toBe("too_many_streams");

    // Another session still succeeds while sess-a is capped.
    const otherAc = new AbortController();
    const otherRes = hub.stream(new Request("http://admin.local/api/events", { signal: otherAc.signal }), {
      sessionId: "sess-b",
      userId: "u2",
    });
    expect(otherRes.status).toBe(200);
    expect(hub.clientCount()).toBe(MAX_SSE_PER_SESSION + 1);

    // Clean up all streams.
    otherAc.abort();
    for (const ac of controllers) ac.abort();
    await otherRes.body?.cancel();
    for (const res of responses) await res.body?.cancel();
    expect(hub.clientCount()).toBe(0);

    // Global cap still applies across distinct sessions.
    const smallHub = createHub(2, async () => true, MAX_SSE_PER_SESSION);
    const a1 = new AbortController();
    const a2 = new AbortController();
    const r1 = smallHub.stream(new Request("http://admin.local/api/events", { signal: a1.signal }), {
      sessionId: "s1",
      userId: "u1",
    });
    const r2 = smallHub.stream(new Request("http://admin.local/api/events", { signal: a2.signal }), {
      sessionId: "s2",
      userId: "u2",
    });
    const r3 = smallHub.stream(new Request("http://admin.local/api/events"), { sessionId: "s3", userId: "u3" });
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r3.status).toBe(503);
    a1.abort();
    a2.abort();
    await r1.body?.cancel();
    await r2.body?.cancel();
  });

  test("closing a stream removes its abort listener from req.signal and frees the slot", async () => {
    const hub = createHub(16, async () => true, 1);
    const req = new Request("http://admin.local/api/events");
    let removedAbortListeners = 0;
    const origRemove = req.signal.removeEventListener.bind(req.signal);
    req.signal.removeEventListener = ((
      type: string,
      listener: EventListenerOrEventListenerObject,
      options?: boolean | EventListenerOptions,
    ) => {
      if (type === "abort") removedAbortListeners += 1;
      return origRemove(type, listener, options);
    }) as typeof req.signal.removeEventListener;

    const res = hub.stream(req, { sessionId: "sess-cleanup", userId: "u1" });
    expect(res.status).toBe(200);
    expect(hub.clientCount()).toBe(1);

    // Closing via closeMatching detaches the abort listener and frees the per-session slot.
    expect(hub.closeMatching((owner) => owner.sessionId === "sess-cleanup")).toBe(1);
    expect(hub.clientCount()).toBe(0);
    expect(removedAbortListeners).toBe(1);
    await res.body?.cancel();

    // Slot is immediately reusable for the same session.
    const nextAc = new AbortController();
    const nextRes = hub.stream(new Request("http://admin.local/api/events", { signal: nextAc.signal }), {
      sessionId: "sess-cleanup",
      userId: "u1",
    });
    expect(nextRes.status).toBe(200);
    nextAc.abort();
    await nextRes.body?.cancel();
  });
});

describe("assertSafeRelayPath (AUD-V15-L10)", () => {
  const BASE = "http://127.0.0.1:8120";

  test("accepts canonical loopback internal paths with encoded query strings", () => {
    for (const path of [
      "/internal/workstations",
      "/internal/workstations/ws-1/processes/proc-1?tailLines=200",
      "/internal/skills/global/pdf-tools?filePath=references%2FREFERENCE.md",
      "/internal/oauth-clients/acw-abc123/close-sessions",
    ]) {
      expect(() => assertSafeRelayPath(path, BASE)).not.toThrow();
    }
  });

  test("rejects dot segments, encoded dot segments, backslashes, NUL bytes, fragments, and non-canonical paths", () => {
    const badPaths = [
      "internal/workstations",
      "//evil.example/internal",
      "/internal/./workstations",
      "/internal/../etc",
      "/internal/workstations/..",
      "/internal/%2e/workstations",
      "/internal/%2e%2e/secret",
      "/internal/%2E%2E/secret",
      "/internal/%ZZ",
      "/internal/foo\\bar",
      "/internal/foo\u0000bar",
      "/internal/foo\r\nbar",
      "/internal/workstations#frag",
      "/internal/a b",
    ];
    for (const path of badPaths) {
      let caught: unknown = null;
      try {
        assertSafeRelayPath(path, BASE);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(RelayError);
      expect((caught as RelayError).status).toBe(400);
      expect((caught as RelayError).code).toBe("invalid_path");
    }
  });
});
