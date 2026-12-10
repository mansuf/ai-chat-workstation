/**
 * Unit tests for the zero-dependency History API router in packages/admin-web/src/router.ts:
 *  - parseRoute / routeToPath / normalizePathname across landing, auth, console, trailing slashes, and 404
 *  - sanitizeReturnPath open-redirect, protocol, backslash, dot-segment, control-char, and non-/app rejections
 *  - buildLoginRedirectPath, isConsoleRoute, isAuthRoute, and per-route documentTitleForRoute
 */
import { describe, expect, test } from "bun:test";
import {
  buildLoginRedirectPath,
  DEFAULT_CONSOLE_PATH,
  documentTitleForRoute,
  isAuthRoute,
  isConsoleRoute,
  normalizePathname,
  parseRoute,
  routeToPath,
  sanitizeReturnPath,
  type AppRoute,
} from "../packages/admin-web/src/router.ts";

describe("router.ts: normalizePathname", () => {
  test("normalizes trailing slashes, missing leading slashes, and control characters", () => {
    expect(normalizePathname("/")).toBe("/");
    expect(normalizePathname("///")).toBe("/");
    expect(normalizePathname("/app/")).toBe("/app");
    expect(normalizePathname("/app/settings///")).toBe("/app/settings");
    expect(normalizePathname("app/settings")).toBe("/app/settings");
    expect(normalizePathname("")).toBe("/");
    expect(normalizePathname("/app\n/evil")).toBe("/");
    expect(normalizePathname("/app\u0000")).toBe("/");
    expect(normalizePathname("/app\u007f")).toBe("/");
  });
});

describe("router.ts: parseRoute and routeToPath", () => {
  test("parses landing, auth, and every console view with trailing-slash tolerance", () => {
    expect(parseRoute("/")).toEqual({ kind: "landing" });
    expect(parseRoute("///")).toEqual({ kind: "landing" });

    expect(parseRoute("/login")).toEqual({ kind: "login", next: null, expired: false });
    expect(parseRoute("/login/")).toEqual({ kind: "login", next: null, expired: false });
    expect(parseRoute("/login", "?next=%2Fapp%2Fsettings&expired=1")).toEqual({
      kind: "login",
      next: "/app/settings",
      expired: true,
    });
    expect(parseRoute("/login", "?next=https%3A%2F%2Fevil.example%2Fphish")).toEqual({
      kind: "login",
      next: DEFAULT_CONSOLE_PATH,
      expired: false,
    });

    expect(parseRoute("/register")).toEqual({ kind: "register", next: null });
    expect(parseRoute("/register/", "?next=%2Fapp%2Fskills")).toEqual({
      kind: "register",
      next: "/app/skills",
    });

    expect(parseRoute("/app")).toEqual({ kind: "overview" });
    expect(parseRoute("/app/")).toEqual({ kind: "overview" });
    expect(parseRoute("/app/workstations")).toEqual({ kind: "overview" });
    expect(parseRoute("/app/workstations/")).toEqual({ kind: "overview" });
    expect(parseRoute("/app/workstations/ws-123")).toEqual({ kind: "workstation", id: "ws-123" });
    expect(parseRoute("/app/workstations/ws-123/")).toEqual({ kind: "workstation", id: "ws-123" });
    expect(parseRoute("/app/workstations/ws%20with%20space")).toEqual({ kind: "workstation", id: "ws with space" });

    expect(parseRoute("/app/processes")).toEqual({ kind: "processes" });
    expect(parseRoute("/app/processes/", "?workstation=ws-9")).toEqual({
      kind: "processes",
      workstationId: "ws-9",
    });
    expect(parseRoute("/app/processes", "?workstation=%20%20")).toEqual({ kind: "processes" });

    expect(parseRoute("/app/skills")).toEqual({ kind: "skills" });
    expect(parseRoute("/app/skills/")).toEqual({ kind: "skills" });
    expect(parseRoute("/app/mcps")).toEqual({ kind: "mcps" });
    expect(parseRoute("/app/oauth")).toEqual({ kind: "oauth" });
    expect(parseRoute("/app/history")).toEqual({ kind: "history" });
    expect(parseRoute("/app/settings")).toEqual({ kind: "settings" });
    expect(parseRoute("/app/settings///")).toEqual({ kind: "settings" });
    expect(parseRoute("/app/account")).toEqual({ kind: "account" });
    expect(parseRoute("/app/account/")).toEqual({ kind: "account" });
  });

  test("returns not_found for unknown routes, nested workstation paths, or bad workstation segments", () => {
    expect(parseRoute("/does-not-exist")).toEqual({ kind: "not_found", path: "/does-not-exist" });
    expect(parseRoute("/app/users")).toEqual({ kind: "not_found", path: "/app/users" });
    expect(parseRoute("/app/workstations/ws-1/extra")).toEqual({
      kind: "not_found",
      path: "/app/workstations/ws-1/extra",
    });
    expect(parseRoute("/app/workstations/%ZZ")).toEqual({
      kind: "not_found",
      path: "/app/workstations/%ZZ",
    });
    expect(parseRoute("/app/workstations/ws%2Fescape")).toEqual({
      kind: "not_found",
      path: "/app/workstations/ws%2Fescape",
    });
    expect(parseRoute("/app/workstations/ws%5Cescape")).toEqual({
      kind: "not_found",
      path: "/app/workstations/ws%5Cescape",
    });
    expect(parseRoute("/app/workstations/ws%00null")).toEqual({
      kind: "not_found",
      path: "/app/workstations/ws%00null",
    });
  });

  test("routeToPath serializes every route cleanly and drops default /app next parameter", () => {
    const cases: Array<[AppRoute, string]> = [
      [{ kind: "landing" }, "/"],
      [{ kind: "login", next: null, expired: false }, "/login"],
      [{ kind: "login", next: "/app", expired: false }, "/login"],
      [{ kind: "login", next: "/app/settings", expired: false }, "/login?next=%2Fapp%2Fsettings"],
      [{ kind: "login", next: "/app/settings", expired: true }, "/login?next=%2Fapp%2Fsettings&expired=1"],
      [{ kind: "login", next: "https://evil.example", expired: true }, "/login?expired=1"],
      [{ kind: "register", next: null }, "/register"],
      [{ kind: "register", next: "/app/mcps" }, "/register?next=%2Fapp%2Fmcps"],
      [{ kind: "overview" }, "/app"],
      [{ kind: "workstation", id: "ws-1" }, "/app/workstations/ws-1"],
      [{ kind: "workstation", id: "ws 1" }, "/app/workstations/ws%201"],
      [{ kind: "processes" }, "/app/processes"],
      [{ kind: "processes", workstationId: "ws-1" }, "/app/processes?workstation=ws-1"],
      [{ kind: "skills" }, "/app/skills"],
      [{ kind: "mcps" }, "/app/mcps"],
      [{ kind: "oauth" }, "/app/oauth"],
      [{ kind: "history" }, "/app/history"],
      [{ kind: "settings" }, "/app/settings"],
      [{ kind: "account" }, "/app/account"],
      [{ kind: "not_found", path: "/unknown/" }, "/unknown"],
    ];

    for (const [route, expectedPath] of cases) {
      expect(routeToPath(route)).toBe(expectedPath);
    }
  });
});

describe("router.ts: sanitizeReturnPath open-redirect defense", () => {
  test("accepts same-origin /app and /app/... paths with optional query strings", () => {
    expect(sanitizeReturnPath("/app")).toBe("/app");
    expect(sanitizeReturnPath("/app/")).toBe("/app");
    expect(sanitizeReturnPath("/app/settings")).toBe("/app/settings");
    expect(sanitizeReturnPath("/app/settings/")).toBe("/app/settings");
    expect(sanitizeReturnPath("/app/account")).toBe("/app/account");
    expect(sanitizeReturnPath("/app/processes?workstation=ws-1")).toBe("/app/processes?workstation=ws-1");
    expect(sanitizeReturnPath("  /app/workstations/ws-1  ")).toBe("/app/workstations/ws-1");
  });

  test("rejects open redirects, protocols, backslashes, dot segments, control chars, and non-/app paths", () => {
    const rejected: Array<string | null | undefined> = [
      null,
      undefined,
      "",
      "   ",
      "/",
      "/login",
      "/register",
      "/application",
      "/app-evil",
      "//evil.example/app",
      "///evil.example/app",
      "https://evil.example/app",
      "http://evil.example/app/settings",
      "javascript:alert(1)",
      "data:text/html,hi",
      "/\\evil.example",
      "/app\\evil.example",
      "/app/../login",
      "/app/settings/../../evil",
      "/app/settings\nSet-Cookie: a=1",
      "/app/settings\r\nHost: evil",
      "/app/settings\u0000",
      "/app/settings\u001f",
      "/app/settings\u007f",
    ];
    for (const raw of rejected) {
      expect(sanitizeReturnPath(raw)).toBe(DEFAULT_CONSOLE_PATH);
    }
    // Single-dot segment within /app normalizes safely inside /app without escaping.
    expect(sanitizeReturnPath("/app/./settings")).toBe("/app/settings");
  });

  test("buildLoginRedirectPath sanitizes next and encodes expired flag", () => {
    expect(buildLoginRedirectPath("/app")).toBe("/login");
    expect(buildLoginRedirectPath("/app/settings")).toBe("/login?next=%2Fapp%2Fsettings");
    expect(buildLoginRedirectPath("/app/settings", true)).toBe("/login?next=%2Fapp%2Fsettings&expired=1");
    expect(buildLoginRedirectPath("//evil.example/phish", true)).toBe("/login?expired=1");
  });
});

describe("router.ts: route predicates and document titles", () => {
  test("classifies console vs auth routes and returns non-empty titles without em/en dashes", () => {
    const routes: AppRoute[] = [
      { kind: "landing" },
      { kind: "login", next: null, expired: false },
      { kind: "register", next: null },
      { kind: "overview" },
      { kind: "workstation", id: "ws-1" },
      { kind: "processes" },
      { kind: "skills" },
      { kind: "mcps" },
      { kind: "oauth" },
      { kind: "history" },
      { kind: "settings" },
      { kind: "account" },
      { kind: "not_found", path: "/nope" },
    ];

    expect(isAuthRoute(routes[0])).toBe(false);
    expect(isAuthRoute(routes[1])).toBe(true);
    expect(isAuthRoute(routes[2])).toBe(true);
    expect(isConsoleRoute(routes[0])).toBe(false);
    expect(isConsoleRoute(routes[1])).toBe(false);
    for (const r of routes.slice(3, 12)) {
      expect(isConsoleRoute(r)).toBe(true);
      expect(isAuthRoute(r)).toBe(false);
    }
    expect(isConsoleRoute(routes[12])).toBe(false);

    expect(documentTitleForRoute({ kind: "landing" })).toBe("AI Chat Workstation");
    expect(documentTitleForRoute({ kind: "workstation", id: "ws-1" }, "dev-box")).toBe(
      "dev-box | Workstations | AI Chat Workstation",
    );
    for (const r of routes) {
      const title = documentTitleForRoute(r);
      expect(title.length).toBeGreaterThan(0);
      expect(title).not.toContain("\u2014");
      expect(title).not.toContain("\u2013");
    }
  });
});
