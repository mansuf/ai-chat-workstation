/** Per-session CSRF token, echoed by the client in the `x-csrf-token` header. */
import { timingSafeStringEqual } from "../helpers.ts";

export const CSRF_HEADER = "x-csrf-token";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Login, self-registration, and non-sensitive public bootstrap/config endpoints run before a session exists. */
const PUBLIC_API_ROUTES = new Set([
  "GET /api/auth/config",
  "GET /api/public/bootstrap",
  "POST /api/auth/login",
  "POST /api/auth/register",
]);

export function csrfTokenFrom(req: Request): string | null {
  return req.headers.get(CSRF_HEADER);
}

export function csrfMatches(expected: string | null | undefined, provided: string | null | undefined): boolean {
  if (!expected || !provided) return false;
  return timingSafeStringEqual(expected, provided);
}

export function isPublicApiRoute(method: string, pathname: string): boolean {
  return PUBLIC_API_ROUTES.has(`${method.toUpperCase()} ${pathname}`);
}

export function requiresCsrf(method: string, pathname: string): boolean {
  if (!MUTATING_METHODS.has(method.toUpperCase())) return false;
  // /internal/* is HMAC-authenticated by the relay, never by an admin cookie.
  if (!pathname.startsWith("/api/")) return false;
  return !isPublicApiRoute(method, pathname);
}
