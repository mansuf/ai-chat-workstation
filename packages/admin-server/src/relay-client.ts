/** Typed client for the relay's loopback control API (HMAC-signed, fail closed). */
import {
  RELAY_INTERNAL_PATHS,
  clampUserStorageLimits,
  internalHeaders,
  normalizeUserStorageLimits,
  type AdminProcInfo,
  type AdminProcStatusResult,
  type AiReviewProbeRequest,
  type AiReviewTestResult,
  type ApprovalDecisionRequest,
  type BrowseRequest,
  type ConfigPushRequest,
  type GlobalMcpDeleteResult,
  type GlobalMcpsListResponse,
  type GlobalMcpWriteResult,
  type GlobalSkillDeleteResult,
  type GlobalSkillsListResponse,
  type GlobalSkillWriteResult,
  type InternalResponse,
  type LiveWorkstation,
  type McpDetail,
  type McpFileMap,
  type McpSummary,
  type RelayAiReviewStatus,
  type SkillDetail,
  type SkillFileMap,
  type SkillSummary,
  type StorageLimitsHostCaps,
  type UserRevokeRequest,
  type UserRevokeResult,
} from "@ai-chat-workstation/shared";
import { adminEnv } from "./env.ts";

export class RelayError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 0) {
    super(message);
    this.name = "RelayError";
    this.code = code;
    this.status = status;
  }
}

/**
 * Must exceed the relay's own internal browse timeout (15 s, packages/mcp-relay/src/internal/routes.ts)
 * or an fs.browse that the relay is still waiting on gets cut off here as "relay_unreachable" (AUD-M17).
 * Every other internal call answers in milliseconds, so one generous constant covers them all.
 */
export const RELAY_TIMEOUT_MS = 20_000;

/**
 * Rejects path traversal segments, backslashes, control characters, and paths that URL-normalize to
 * a different string or origin. Without this gate, a decoded ".." segment (such as `%2e%2e`) is
 * signed verbatim into the HMAC header and then collapsed by fetch(), surfacing as a 502 signature
 * mismatch instead of a 400 (AUD-V15-L10).
 */
export function assertSafeRelayPath(path: string, baseUrl: string): void {
  if (!path.startsWith("/") || path.startsWith("//") || /[\\\u0000-\u001f\u007f]/.test(path)) {
    throw new RelayError("invalid_path", "invalid relay request path", 400);
  }
  const queryStart = path.indexOf("?");
  const pathname = queryStart >= 0 ? path.slice(0, queryStart) : path;
  if (pathname.includes("#")) {
    throw new RelayError("invalid_path", "invalid relay request path", 400);
  }
  for (const segment of pathname.split("/")) {
    if (segment === "." || segment === "..") {
      throw new RelayError("invalid_path", "relay request path must not contain dot segments", 400);
    }
    try {
      const decoded = decodeURIComponent(segment);
      if (decoded === "." || decoded === "..") {
        throw new RelayError("invalid_path", "relay request path must not contain dot segments", 400);
      }
    } catch (err) {
      if (err instanceof RelayError) throw err;
      throw new RelayError("invalid_path", "relay request path contains malformed percent-encoding", 400);
    }
  }
  let base: URL;
  let target: URL;
  try {
    base = new URL(baseUrl);
    target = new URL(path, base);
  } catch {
    throw new RelayError("invalid_path", "invalid relay request path", 400);
  }
  if (target.origin !== base.origin || `${target.pathname}${target.search}` !== path) {
    throw new RelayError("invalid_path", "relay request path did not survive canonicalization", 400);
  }
}

export async function relayCall<T>(
  method: string,
  path: string,
  body?: unknown,
  timeoutMs: number = RELAY_TIMEOUT_MS,
): Promise<T> {
  const config = adminEnv();
  if (!config.internalSecret) {
    throw new RelayError("relay_not_configured", "INTERNAL_API_SECRET is not configured");
  }
  assertSafeRelayPath(path, config.relayInternalUrl);

  const rawBody = body === undefined ? "" : JSON.stringify(body);
  let response: Response;
  try {
    response = await fetch(`${config.relayInternalUrl}${path}`, {
      method,
      headers: internalHeaders(config.internalSecret, method, path, rawBody),
      body: rawBody === "" ? undefined : rawBody,
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw new RelayError("relay_unreachable", `relay request failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  const text = await response.text();
  let envelope: InternalResponse<T> | null = null;
  try {
    envelope = text ? (JSON.parse(text) as InternalResponse<T>) : null;
  } catch {
    envelope = null;
  }
  if (!envelope) {
    throw new RelayError("relay_bad_response", `relay returned a non-JSON response (HTTP ${response.status})`, response.status);
  }
  if (!envelope.ok) throw new RelayError(envelope.error.code, envelope.error.message, response.status);
  return envelope.data;
}

export type RelayCallFn = <T>(method: string, path: string, body?: unknown, timeoutMs?: number) => Promise<T>;

/**
 * Appends query parameters with WHATWG `URLSearchParams` so characters like single quotes (`'`)
 * encode identically to `new URL(path, base).search` and survive `assertSafeRelayPath` (AUD-V20-L16).
 */
function appendQuery(basePath: string, params: Record<string, string | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, value);
  }
  const query = search.toString();
  return query === "" ? basePath : `${basePath}?${query}`;
}

export function userGlobalSkillPath(userId: string, name: string, filePath?: string): string {
  const basePath = RELAY_INTERNAL_PATHS.userGlobalSkill(userId, name);
  return appendQuery(basePath, { filePath: filePath?.trim() });
}

export function userGlobalMcpPath(userId: string, name: string, filePath?: string): string {
  const basePath = RELAY_INTERNAL_PATHS.userGlobalMcp(userId, name);
  return appendQuery(basePath, { filePath: filePath?.trim() });
}

export interface AddGlobalSkillBody {
  name: string;
  content: string;
  files?: SkillFileMap;
}

export interface UpdateGlobalSkillBody {
  content?: string;
  files?: SkillFileMap;
  deleteFiles?: string[];
}

export interface AddGlobalMcpBody {
  name: string;
  manifest: string;
  files?: McpFileMap;
}

export interface UpdateGlobalMcpBody {
  manifest?: string;
  files?: McpFileMap;
  deleteFiles?: string[];
}

/**
 * Typed facade over `relayCall` covering every loopback route in `RELAY_INTERNAL_PATHS`.
 * Each method accepts an optional `call` override defaulting to `relayCall` so route handlers can
 * pass their live imported `relayCall` binding (preserving `mock.module` interception in tests).
 */
export const relayClient = {
  listLiveWorkstations(ownerUserId?: string, call: RelayCallFn = relayCall): Promise<LiveWorkstation[]> {
    return call<LiveWorkstation[]>(
      "GET",
      appendQuery(RELAY_INTERNAL_PATHS.workstations, { ownerUserId: ownerUserId?.trim() }),
    );
  },

  pushConfig(workstationId: string, body: ConfigPushRequest, call: RelayCallFn = relayCall): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.workstationConfig(workstationId), body);
  },

  browseWorkstation(workstationId: string, body: BrowseRequest, call: RelayCallFn = relayCall): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.workstationBrowse(workstationId), body);
  },

  disconnectWorkstation(workstationId: string, call: RelayCallFn = relayCall): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.workstationDisconnect(workstationId), {});
  },

  listProcesses(workstationId: string, call: RelayCallFn = relayCall): Promise<{ procs?: AdminProcInfo[] }> {
    return call<{ procs?: AdminProcInfo[] }>("GET", RELAY_INTERNAL_PATHS.workstationProcesses(workstationId));
  },

  processStatus(
    workstationId: string,
    procId: string,
    tailLines: number,
    call: RelayCallFn = relayCall,
  ): Promise<AdminProcStatusResult> {
    return call<AdminProcStatusResult>(
      "GET",
      appendQuery(RELAY_INTERNAL_PATHS.workstationProcessStatus(workstationId, procId), {
        tailLines: String(tailLines),
      }),
    );
  },

  processStop(
    workstationId: string,
    procId: string,
    body: { graceMs?: number },
    timeoutMs?: number,
    call: RelayCallFn = relayCall,
  ): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.workstationProcessStop(workstationId, procId), body, timeoutMs);
  },

  processKill(
    workstationId: string,
    procId: string,
    body: { signal?: "SIGKILL" | "SIGTERM" },
    call: RelayCallFn = relayCall,
  ): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.workstationProcessKill(workstationId, procId), body);
  },

  decideApproval(
    id: string,
    req: ApprovalDecisionRequest,
    call: RelayCallFn = relayCall,
  ): Promise<{ status?: string }> {
    return call<{ status?: string }>("POST", RELAY_INTERNAL_PATHS.approvalDecision(id), req);
  },

  testAiReview(
    timeoutMs?: number,
    call: RelayCallFn = relayCall,
    userId?: string,
  ): Promise<AiReviewTestResult> {
    const body: AiReviewProbeRequest = userId ? { userId } : {};
    return call<AiReviewTestResult>("POST", RELAY_INTERNAL_PATHS.aiReviewTest, body, timeoutMs);
  },

  getAiReviewStatus(call: RelayCallFn = relayCall): Promise<RelayAiReviewStatus> {
    return call<RelayAiReviewStatus>("GET", RELAY_INTERNAL_PATHS.aiReviewStatus);
  },

  async getStorageLimitsCaps(call: RelayCallFn = relayCall): Promise<StorageLimitsHostCaps> {
    try {
      const raw = await call<unknown>("GET", RELAY_INTERNAL_PATHS.storageLimits);
      return normalizeUserStorageLimits(raw);
    } catch {
      return clampUserStorageLimits(undefined);
    }
  },

  async invalidateSettings(call: RelayCallFn = relayCall): Promise<void> {
    await call<unknown>("POST", RELAY_INTERNAL_PATHS.settingsInvalidate, {});
  },

  async invalidateUserSettings(userId: string, call: RelayCallFn = relayCall): Promise<void> {
    await call<unknown>("POST", RELAY_INTERNAL_PATHS.userSettingsInvalidate(userId), {});
  },

  revokeUser(
    userId: string,
    body: UserRevokeRequest = { purgeStorage: true },
    call: RelayCallFn = relayCall,
  ): Promise<UserRevokeResult> {
    return call<UserRevokeResult>("POST", RELAY_INTERNAL_PATHS.userRevoke(userId), body);
  },

  closeOAuthClientSessions(clientId: string, call: RelayCallFn = relayCall): Promise<unknown> {
    return call<unknown>("POST", RELAY_INTERNAL_PATHS.oauthClientCloseSessions(clientId), {});
  },

  listUserGlobalSkills(userId: string, call: RelayCallFn = relayCall): Promise<GlobalSkillsListResponse> {
    return call<GlobalSkillsListResponse>("GET", RELAY_INTERNAL_PATHS.userGlobalSkills(userId));
  },

  readUserGlobalSkill(
    userId: string,
    name: string,
    filePath?: string,
    call: RelayCallFn = relayCall,
  ): Promise<SkillDetail> {
    return call<SkillDetail>("GET", userGlobalSkillPath(userId, name, filePath));
  },

  addUserGlobalSkill(
    userId: string,
    body: AddGlobalSkillBody,
    call: RelayCallFn = relayCall,
  ): Promise<SkillSummary> {
    return call<SkillSummary>("POST", RELAY_INTERNAL_PATHS.userGlobalSkills(userId), body);
  },

  updateUserGlobalSkill(
    userId: string,
    name: string,
    body: UpdateGlobalSkillBody,
    call: RelayCallFn = relayCall,
  ): Promise<GlobalSkillWriteResult> {
    return call<GlobalSkillWriteResult>("PUT", RELAY_INTERNAL_PATHS.userGlobalSkill(userId, name), body);
  },

  removeUserGlobalSkill(
    userId: string,
    name: string,
    call: RelayCallFn = relayCall,
  ): Promise<GlobalSkillDeleteResult> {
    return call<GlobalSkillDeleteResult>("DELETE", RELAY_INTERNAL_PATHS.userGlobalSkill(userId, name));
  },

  listUserGlobalMcps(userId: string, call: RelayCallFn = relayCall): Promise<GlobalMcpsListResponse> {
    return call<GlobalMcpsListResponse>("GET", RELAY_INTERNAL_PATHS.userGlobalMcps(userId));
  },

  readUserGlobalMcp(
    userId: string,
    name: string,
    filePath?: string,
    call: RelayCallFn = relayCall,
  ): Promise<McpDetail> {
    return call<McpDetail>("GET", userGlobalMcpPath(userId, name, filePath));
  },

  addUserGlobalMcp(
    userId: string,
    body: AddGlobalMcpBody,
    call: RelayCallFn = relayCall,
  ): Promise<McpSummary> {
    return call<McpSummary>("POST", RELAY_INTERNAL_PATHS.userGlobalMcps(userId), body);
  },

  updateUserGlobalMcp(
    userId: string,
    name: string,
    body: UpdateGlobalMcpBody,
    call: RelayCallFn = relayCall,
  ): Promise<GlobalMcpWriteResult> {
    return call<GlobalMcpWriteResult>("PUT", RELAY_INTERNAL_PATHS.userGlobalMcp(userId, name), body);
  },

  removeUserGlobalMcp(
    userId: string,
    name: string,
    call: RelayCallFn = relayCall,
  ): Promise<GlobalMcpDeleteResult> {
    return call<GlobalMcpDeleteResult>("DELETE", RELAY_INTERNAL_PATHS.userGlobalMcp(userId, name));
  },
};
