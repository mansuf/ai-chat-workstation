import { useEffect, useRef, useState } from "react";
import type {
  AiReviewTestResult,
  DeleteAccountResult,
  GlobalMcpDeleteResult,
  GlobalMcpWriteResult,
  GlobalMcpsListResponse,
  GlobalSkillDeleteResult,
  GlobalSkillDetail,
  GlobalSkillWriteResult,
  GlobalSkillsListResponse,
  LoginResponse,
  McpDetail,
  McpFileMap,
  McpSummary,
  PublicBootstrapResponse,
  SettingsView,
  SkillFileMap,
  SkillSummary,
  SseEvent,
  UpdateSettingsBody,
} from "./types.ts";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Wired once by the app shell: any 401 drops the session and returns to login. */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["x-csrf-token"] = csrfToken;

  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      credentials: "include",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network_error", "Server unreachable. Check your connection and try again.");
  }

  if (
    response.status === 401 &&
    !(method === "GET" && path === "/public/bootstrap") &&
    !(method === "POST" && (path === "/auth/login" || path === "/auth/register"))
  ) {
    csrfToken = null;
    unauthorizedHandler?.();
    throw new ApiError(401, "unauthorized", "Session expired. Sign in again.");
  }

  if (!response.ok) {
    let code = `http_${response.status}`;
    let message = response.statusText || "Request failed.";
    try {
      const payload = (await response.json()) as {
        error?: { code?: string; message?: string };
      };
      if (payload.error?.code) code = payload.error.code;
      if (payload.error?.message) message = payload.error.message;
    } catch {
      // Non-JSON error body: keep the status-derived defaults.
    }
    throw new ApiError(response.status, code, message);
  }

  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
  patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};

/* Typed endpoint wrappers */

export function publicBootstrap(): Promise<PublicBootstrapResponse> {
  return api.get<PublicBootstrapResponse>("/public/bootstrap");
}

export function register(payload: {
  username: string;
  email: string;
  password: string;
}): Promise<LoginResponse> {
  return api.post<LoginResponse>("/auth/register", payload);
}

export function changePassword(payload: {
  currentPassword: string;
  newPassword: string;
}): Promise<{ ok: boolean }> {
  return api.post<{ ok: boolean }>("/auth/password", payload);
}

export function deleteAccount(payload: {
  currentPassword: string;
  confirmPhrase: string;
}): Promise<DeleteAccountResult> {
  return api.post<DeleteAccountResult>("/auth/account/delete", payload);
}

export function listGlobalSkills(): Promise<GlobalSkillsListResponse> {
  return api.get<GlobalSkillsListResponse>("/skills/global");
}

export function readGlobalSkill(name: string, filePath?: string): Promise<GlobalSkillDetail> {
  const base = `/skills/global/${encodeURIComponent(name)}`;
  return api.get<GlobalSkillDetail>(filePath ? `${base}?filePath=${encodeURIComponent(filePath)}` : base);
}

export function addGlobalSkill(body: {
  name: string;
  content: string;
  files?: SkillFileMap;
}): Promise<SkillSummary> {
  return api.post<SkillSummary>("/skills/global", body);
}

export function updateGlobalSkill(
  name: string,
  body: { content?: string; files?: SkillFileMap; deleteFiles?: string[] },
): Promise<GlobalSkillWriteResult> {
  return api.put<GlobalSkillWriteResult>(`/skills/global/${encodeURIComponent(name)}`, body);
}

export function deleteGlobalSkill(name: string): Promise<GlobalSkillDeleteResult> {
  return api.del<GlobalSkillDeleteResult>(`/skills/global/${encodeURIComponent(name)}`);
}

export function listGlobalMcps(): Promise<GlobalMcpsListResponse> {
  return api.get<GlobalMcpsListResponse>("/mcps/global");
}

export function readGlobalMcp(name: string, filePath?: string): Promise<McpDetail> {
  const base = `/mcps/global/${encodeURIComponent(name)}`;
  return api.get<McpDetail>(filePath ? `${base}?filePath=${encodeURIComponent(filePath)}` : base);
}

export function addGlobalMcp(body: {
  name: string;
  manifest: string;
  files?: McpFileMap;
}): Promise<McpSummary> {
  return api.post<McpSummary>("/mcps/global", body);
}

export function updateGlobalMcp(
  name: string,
  body: { manifest?: string; files?: McpFileMap; deleteFiles?: string[] },
): Promise<GlobalMcpWriteResult> {
  return api.put<GlobalMcpWriteResult>(`/mcps/global/${encodeURIComponent(name)}`, body);
}

export function deleteGlobalMcp(name: string): Promise<GlobalMcpDeleteResult> {
  return api.del<GlobalMcpDeleteResult>(`/mcps/global/${encodeURIComponent(name)}`);
}

export function removeGlobalMcp(name: string): Promise<GlobalMcpDeleteResult> {
  return deleteGlobalMcp(name);
}

export function getSettings(): Promise<SettingsView> {
  return api.get<SettingsView>("/settings");
}

export function updateSettings(body: UpdateSettingsBody): Promise<SettingsView> {
  return api.put<SettingsView>("/settings", body);
}

export function testAiReview(): Promise<AiReviewTestResult> {
  return api.post<AiReviewTestResult>("/settings/test-ai-review");
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Unexpected error.";
}

/**
 * Server-sent events with capped exponential backoff. EventSource reconnects on its own,
 * but we rebuild the source so a closed or expired session does not hammer the endpoint.
 */
export function useEventStream(
  onEvent: (event: SseEvent) => void,
  enabled: boolean,
): { connected: boolean } {
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }
    let source: EventSource | null = null;
    let retryTimer: number | undefined;
    let attempts = 0;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      source = new EventSource("/api/events", { withCredentials: true });
      source.onopen = () => {
        attempts = 0;
        setConnected(true);
      };
      source.onmessage = (message: MessageEvent<string>) => {
        if (!message.data) return;
        try {
          handlerRef.current(JSON.parse(message.data) as SseEvent);
        } catch {
          // Malformed frame: ignore rather than break the stream.
        }
      };
      source.onerror = () => {
        setConnected(false);
        source?.close();
        source = null;
        if (disposed) return;
        const delay = Math.min(30_000, 1_000 * 2 ** Math.min(attempts, 5));
        attempts += 1;
        retryTimer = window.setTimeout(connect, delay);
      };
    };

    connect();
    return () => {
      disposed = true;
      if (retryTimer !== undefined) window.clearTimeout(retryTimer);
      source?.close();
      setConnected(false);
    };
  }, [enabled]);

  return { connected };
}
