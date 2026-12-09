/** Gate for every /api route: session cookie (or bearer token) plus per-session CSRF. */
import { ApiError } from "../http.ts";
import { extractAuthToken } from "../helpers.ts";
import { csrfMatches, csrfTokenFrom, isPublicApiRoute, requiresCsrf } from "./csrf.ts";
import { loadSession, type AdminSession } from "./session.ts";

export async function authenticateRequest(req: Request, pathname: string): Promise<AdminSession | null> {
  if (isPublicApiRoute(req.method, pathname)) return null;

  const token = extractAuthToken(req.headers.get("cookie"), req.headers.get("authorization"));
  if (!token) throw new ApiError(401, "unauthenticated", "login required");

  const session = await loadSession(token);
  if (!session) throw new ApiError(401, "unauthenticated", "invalid or expired session");

  if (requiresCsrf(req.method, pathname) && !csrfMatches(session.csrfToken, csrfTokenFrom(req))) {
    throw new ApiError(403, "csrf_failed", "missing or invalid x-csrf-token header");
  }
  return session;
}
