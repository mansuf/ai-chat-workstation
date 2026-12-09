/** Pure helpers (cookies, tokens, pagination, full-access confirmation). No DB, no env reads. */
import { createHash, timingSafeEqual } from "node:crypto";
import { isPathInside } from "@ai-chat-workstation/shared";

export const SESSION_COOKIE = "acw_session";
export const FULL_ACCESS_PHRASE = "ENABLE FULL ACCESS";

const encoder = new TextEncoder();

/** Hashing both sides first keeps the comparison constant-time even for different lengths. */
export function timingSafeStringEqual(a: string, b: string): boolean {
  const left = createHash("sha256").update(encoder.encode(a)).digest();
  const right = createHash("sha256").update(encoder.encode(b)).digest();
  return timingSafeEqual(left, right) && a.length === b.length;
}

export function sha256Hex(input: string): string {
  return createHash("sha256").update(encoder.encode(input)).digest("hex");
}

export function randomToken(bytes = 32): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url");
}

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 1) continue;
    const name = part.slice(0, separator).trim();
    if (!name) continue;
    const value = part.slice(separator + 1).trim();
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      // A malformed cookie must not blank out the rest of the header.
      cookies[name] = value;
    }
  }
  return cookies;
}

export function extractBearerToken(header: string | null | undefined): string | null {
  const match = header ? /^Bearer\s+(\S+)$/i.exec(header.trim()) : null;
  return match?.[1] ?? null;
}

/** Session cookie first; `Authorization: Bearer` as the fallback for scripted clients (AUD-V20-L16). */
export function extractAuthToken(
  cookieHeader: string | null | undefined,
  authorizationHeader: string | null | undefined,
): string | null {
  const cookieToken = parseCookies(cookieHeader)[SESSION_COOKIE]?.trim() ?? "";
  return cookieToken || extractBearerToken(authorizationHeader);
}

export function serializeSessionCookie(token: string, maxAgeSeconds: number, secure: boolean): string {
  const parts = [
    `${SESSION_COOKIE}=${token}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(secure: boolean): string {
  return serializeSessionCookie("", 0, secure);
}

export interface Pagination {
  page: number;
  pageSize: number;
  limit: number;
  offset: number;
}

/**
 * Upper bound on `page`. OFFSET is inlined into the SQL, and a caller-supplied page=1e30 used to
 * produce "OFFSET 2e+31", which MySQL rejects with a parse error → HTTP 500 (AUD-M11). At the largest
 * page size this caps OFFSET just under 1e6 rows, far past any real history page.
 */
export const MAX_PAGE = 10_000;

export function clampPagination(page: unknown, pageSize: unknown, defaultPageSize = 20): Pagination {
  const requestedPage = Math.floor(Number(page));
  const requestedSize = Math.floor(Number(pageSize));
  const safePage = Number.isFinite(requestedPage) && requestedPage >= 1 ? Math.min(MAX_PAGE, requestedPage) : 1;
  const safeSize = Number.isFinite(requestedSize) && requestedSize >= 1 ? Math.min(100, requestedSize) : defaultPageSize;
  return { page: safePage, pageSize: safeSize, limit: safeSize, offset: (safePage - 1) * safeSize };
}

export function validateFullAccessAck(body: unknown): boolean {
  if (!body || typeof body !== "object") return false;
  const candidate = body as { acknowledge?: unknown; iUnderstand?: unknown };
  return candidate.acknowledge === FULL_ACCESS_PHRASE && candidate.iUnderstand === true;
}

/**
 * Relay 4xx answers (offline workstation 409, conflict 409, unknown id 404) are meaningful to the
 * caller, but its 401/403 mean our shared secret or config is wrong: that must surface as a 502 so
 * the admin UI does not treat it as an expired admin session.
 */
export function adminStatusForRelayError(relayStatus: number): number {
  if (relayStatus >= 400 && relayStatus < 500 && relayStatus !== 401 && relayStatus !== 403) return relayStatus;
  return 502;
}

/**
 * Delegates to shared's path guard: it already compares foreign-style paths (Windows paths
 * produced by an agent while this server runs on Linux) and resolves "." / ".." segments,
 * which the previous local normaliser did not resolve.
 */
export function isInsideDirectory(child: string, parent: string): boolean {
  return isPathInside(child, parent);
}
