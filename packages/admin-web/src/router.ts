/**
 * Zero-dependency History API router for the public landing page, auth pages, and console views.
 * Pure parsing and return-path validation stay side-effect free so bun:test can cover every rule.
 */
import { useCallback, useEffect, useState } from "react";
import type { MouseEvent } from "react";

export type ConsoleNavKind =
  | "overview"
  | "processes"
  | "skills"
  | "mcps"
  | "oauth"
  | "history"
  | "settings"
  | "account";

export type ConsoleRoute =
  | { kind: "overview" }
  | { kind: "workstation"; id: string }
  | { kind: "processes"; workstationId?: string }
  | { kind: "skills" }
  | { kind: "mcps" }
  | { kind: "oauth" }
  | { kind: "history" }
  | { kind: "settings" }
  | { kind: "account" };

export type AppRoute =
  | { kind: "landing" }
  | { kind: "login"; next: string | null; expired: boolean }
  | { kind: "register"; next: string | null }
  | ConsoleRoute
  | { kind: "not_found"; path: string };

export const DEFAULT_CONSOLE_PATH = "/app";

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

/** Normalizes trailing slashes while preserving "/" and rejecting control characters. */
export function normalizePathname(raw: string): string {
  if (!raw || CONTROL_CHARS_RE.test(raw)) return "/";
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/")) return `/${trimmed}`;
  if (trimmed === "/") return "/";
  const withoutTrailing = trimmed.replace(/\/+$/, "");
  return withoutTrailing === "" ? "/" : withoutTrailing;
}

/**
 * Strictly validates post-auth return destinations: only same-origin `/app` or `/app/...` paths
 * pass; open-redirect shapes (`//evil`, `https:`, backslashes, dot segments, non-`/app` paths)
 * always fall back to `/app`.
 */
export function sanitizeReturnPath(raw: string | null | undefined): string {
  if (typeof raw !== "string") return DEFAULT_CONSOLE_PATH;
  const trimmed = raw.trim();
  if (trimmed === "" || CONTROL_CHARS_RE.test(trimmed)) return DEFAULT_CONSOLE_PATH;
  if (!trimmed.startsWith("/app")) return DEFAULT_CONSOLE_PATH;
  if (trimmed.startsWith("//") || trimmed.includes("\\")) return DEFAULT_CONSOLE_PATH;

  const charAfterPrefix = trimmed.charAt(4);
  if (charAfterPrefix !== "" && charAfterPrefix !== "/" && charAfterPrefix !== "?") {
    return DEFAULT_CONSOLE_PATH;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed, "https://acw.invalid");
  } catch {
    return DEFAULT_CONSOLE_PATH;
  }

  if (parsed.origin !== "https://acw.invalid") return DEFAULT_CONSOLE_PATH;
  if (parsed.username !== "" || parsed.password !== "") return DEFAULT_CONSOLE_PATH;

  const cleanPath = normalizePathname(parsed.pathname);
  if (cleanPath !== "/app" && !cleanPath.startsWith("/app/")) return DEFAULT_CONSOLE_PATH;
  if (cleanPath.split("/").some((segment) => segment === "." || segment === "..")) {
    return DEFAULT_CONSOLE_PATH;
  }

  return `${cleanPath}${parsed.search}`;
}

function safeDecodeSegment(segment: string): string | null {
  try {
    const decoded = decodeURIComponent(segment);
    if (!decoded || decoded.includes("/") || decoded.includes("\\") || CONTROL_CHARS_RE.test(decoded)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function optionalReturnParam(params: URLSearchParams): string | null {
  const raw = params.get("next");
  if (!raw) return null;
  return sanitizeReturnPath(raw);
}

export function parseRoute(pathname: string, search = ""): AppRoute {
  const clean = normalizePathname(pathname);
  const params = new URLSearchParams(search);

  if (clean === "/") {
    return { kind: "landing" };
  }
  if (clean === "/login") {
    return {
      kind: "login",
      next: optionalReturnParam(params),
      expired: params.get("expired") === "1",
    };
  }
  if (clean === "/register") {
    return {
      kind: "register",
      next: optionalReturnParam(params),
    };
  }
  if (clean === "/app" || clean === "/app/workstations") {
    return { kind: "overview" };
  }
  if (clean.startsWith("/app/workstations/")) {
    const rest = clean.slice("/app/workstations/".length);
    if (!rest.includes("/")) {
      const id = safeDecodeSegment(rest);
      if (id) return { kind: "workstation", id };
    }
    return { kind: "not_found", path: clean };
  }
  if (clean === "/app/processes") {
    const workstationId = params.get("workstation")?.trim() || undefined;
    return workstationId ? { kind: "processes", workstationId } : { kind: "processes" };
  }
  if (clean === "/app/skills") return { kind: "skills" };
  if (clean === "/app/mcps") return { kind: "mcps" };
  if (clean === "/app/oauth") return { kind: "oauth" };
  if (clean === "/app/history") return { kind: "history" };
  if (clean === "/app/settings") return { kind: "settings" };
  if (clean === "/app/account") return { kind: "account" };

  return { kind: "not_found", path: clean };
}

export function routeToPath(route: AppRoute): string {
  switch (route.kind) {
    case "landing":
      return "/";
    case "login": {
      const params = new URLSearchParams();
      if (route.next) {
        const safe = sanitizeReturnPath(route.next);
        if (safe !== DEFAULT_CONSOLE_PATH) params.set("next", safe);
      }
      if (route.expired) params.set("expired", "1");
      const query = params.toString();
      return query ? `/login?${query}` : "/login";
    }
    case "register": {
      const params = new URLSearchParams();
      if (route.next) {
        const safe = sanitizeReturnPath(route.next);
        if (safe !== DEFAULT_CONSOLE_PATH) params.set("next", safe);
      }
      const query = params.toString();
      return query ? `/register?${query}` : "/register";
    }
    case "overview":
      return "/app";
    case "workstation":
      return `/app/workstations/${encodeURIComponent(route.id)}`;
    case "processes":
      return route.workstationId
        ? `/app/processes?workstation=${encodeURIComponent(route.workstationId)}`
        : "/app/processes";
    case "skills":
      return "/app/skills";
    case "mcps":
      return "/app/mcps";
    case "oauth":
      return "/app/oauth";
    case "history":
      return "/app/history";
    case "settings":
      return "/app/settings";
    case "account":
      return "/app/account";
    case "not_found":
      return normalizePathname(route.path);
  }
}

export function isConsoleRoute(route: AppRoute): route is ConsoleRoute {
  return (
    route.kind === "overview" ||
    route.kind === "workstation" ||
    route.kind === "processes" ||
    route.kind === "skills" ||
    route.kind === "mcps" ||
    route.kind === "oauth" ||
    route.kind === "history" ||
    route.kind === "settings" ||
    route.kind === "account"
  );
}

export function isAuthRoute(route: AppRoute): route is Extract<AppRoute, { kind: "login" | "register" }> {
  return route.kind === "login" || route.kind === "register";
}

export function buildLoginRedirectPath(returnPath: string, expired = false): string {
  const safe = sanitizeReturnPath(returnPath);
  const params = new URLSearchParams();
  if (safe !== DEFAULT_CONSOLE_PATH) params.set("next", safe);
  if (expired) params.set("expired", "1");
  const query = params.toString();
  return query ? `/login?${query}` : "/login";
}

export function documentTitleForRoute(route: AppRoute, workstationName?: string | null): string {
  switch (route.kind) {
    case "landing":
      return "AI Chat Workstation";
    case "login":
      return "Sign in | AI Chat Workstation";
    case "register":
      return "Create account | AI Chat Workstation";
    case "overview":
      return "Workstations | AI Chat Workstation";
    case "workstation":
      return workstationName
        ? `${workstationName} | Workstations | AI Chat Workstation`
        : "Workstation | AI Chat Workstation";
    case "processes":
      return "Processes | AI Chat Workstation";
    case "skills":
      return "Global skills | AI Chat Workstation";
    case "mcps":
      return "Global MCPs | AI Chat Workstation";
    case "oauth":
      return "OAuth clients | AI Chat Workstation";
    case "history":
      return "History | AI Chat Workstation";
    case "settings":
      return "Settings | AI Chat Workstation";
    case "account":
      return "Account | AI Chat Workstation";
    case "not_found":
      return "Page not found | AI Chat Workstation";
  }
}

/** True when a click should open in a new tab/window rather than SPA-navigating in place. */
export function isModifiedClick(event: MouseEvent<HTMLAnchorElement>): boolean {
  return (
    event.defaultPrevented ||
    event.button !== 0 ||
    event.metaKey ||
    event.altKey ||
    event.ctrlKey ||
    event.shiftKey
  );
}

export interface NavigationOptions {
  replace?: boolean;
  hash?: string;
}

interface LocationSnapshot {
  pathname: string;
  search: string;
  hash: string;
}

function readBrowserLocation(): LocationSnapshot {
  if (typeof window === "undefined") {
    return { pathname: "/", search: "", hash: "" };
  }
  return {
    pathname: window.location.pathname || "/",
    search: window.location.search || "",
    hash: window.location.hash || "",
  };
}

export function useRoute(): {
  route: AppRoute;
  pathname: string;
  search: string;
  hash: string;
  navigate: (target: string | AppRoute, options?: NavigationOptions) => void;
} {
  const [loc, setLoc] = useState<LocationSnapshot>(readBrowserLocation);

  useEffect(() => {
    const onPopState = () => {
      setLoc(readBrowserLocation());
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((target: string | AppRoute, options?: NavigationOptions) => {
    const raw = typeof target === "string" ? target : routeToPath(target);
    let url: URL;
    try {
      url = new URL(raw, window.location.origin);
    } catch {
      return;
    }
    const nextPathname = normalizePathname(url.pathname);
    const nextSearch = url.search;
    const nextHash = options?.hash !== undefined ? options.hash : url.hash;
    const full = `${nextPathname}${nextSearch}${nextHash}`;
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    const pathChanged = normalizePathname(window.location.pathname) !== nextPathname;

    if (full !== current) {
      if (options?.replace) {
        window.history.replaceState(null, "", full);
      } else {
        window.history.pushState(null, "", full);
      }
    }
    setLoc({ pathname: nextPathname, search: nextSearch, hash: nextHash });

    if (nextHash) {
      const id = nextHash.replace(/^#/, "");
      if (id) {
        window.requestAnimationFrame(() => {
          document.getElementById(id)?.scrollIntoView();
        });
      }
    } else if (pathChanged) {
      window.scrollTo(0, 0);
    }
  }, []);

  const route = parseRoute(loc.pathname, loc.search);
  return {
    route,
    pathname: loc.pathname,
    search: loc.search,
    hash: loc.hash,
    navigate,
  };
}
