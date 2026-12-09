/** Bearer -> session context for /mcp. Any lookup, clock, scope or binding problem denies the request. */
import { MCP_RESOURCE_URL } from "../env.ts";
import { getTokenByHash, type TokenRow } from "../db/oauth.repo.ts";
import { sha256Hex } from "./hashing.ts";
import { wwwAuthenticateHeader } from "./metadata.ts";

export interface AccessContext {
  token: string;
  clientId: string;
  userId: string | null;
  /** Tenant owner id for every scoped lookup (userId for user-authorized tokens, client owner for client_credentials). */
  ownerUserId: string;
  tokenId: string;
  scope: string;
  scopes: string[];
  expiresAt: number | null;
}

export const REQUIRED_MCP_SCOPE = "mcp";

const BEARER_RE = /^Bearer ([^\s]+)$/i;

/**
 * The resource a token row is bound to. A row issued before the binding existed stores NULL; it is
 * bound to the current MCP resource URL rather than to nothing, so the binding is defined for every
 * row and a stored resource that differs from this relay's is still refused (AUD-L12).
 */
export function resourceBindingAllows(stored: string | null, current: string): boolean {
  return (stored ?? current) === current;
}

/** Splits a space-delimited OAuth scope string into non-empty scope tokens. */
export function parseScopes(scope: string): string[] {
  return scope.split(/\s+/).filter(Boolean);
}

/** AUD-V15-H03: every bearer token unlocking /mcp must explicitly carry the `mcp` scope. */
export function hasRequiredMcpScope(scopes: readonly string[]): boolean {
  return scopes.includes(REQUIRED_MCP_SCOPE);
}

export function bearerToken(req: Request): string | null {
  const header = req.headers.get("authorization");
  if (!header) return null;
  const match = BEARER_RE.exec(header.trim());
  return match ? match[1] : null;
}

export async function authenticateBearer(
  req: Request,
  lookupToken: (tokenHash: string) => Promise<TokenRow | null> = getTokenByHash,
): Promise<AccessContext | null> {
  const token = bearerToken(req);
  if (!token) return null;
  try {
    const row = await lookupToken(sha256Hex(token));
    if (!row || row.tokenType !== "access") return null;
    if (row.revokedAt) return null;
    // Deactivating a client or its owning user must cut off already-issued tokens immediately.
    if (!row.clientActive || !row.userActive) return null;
    // AUD-V20-L12 / Invariant 14: every OAuth client must have a non-empty ownerUserId, and
    // user-authorized tokens must belong to that exact client owner (case-insensitive UUID match).
    const clientOwner = row.clientOwnerUserId?.trim().toLowerCase() ?? "";
    if (clientOwner === "") return null;
    const tokenUser = row.userId === null ? null : row.userId.trim().toLowerCase();
    if (tokenUser !== null && (tokenUser === "" || tokenUser !== clientOwner)) return null;
    const ownerUserId = clientOwner;
    if (!row.expiresAt) return null;
    const expiresAt = Date.parse(row.expiresAt);
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return null;
    // RFC 8707: a token issued for another resource must not unlock this one.
    if (!resourceBindingAllows(row.resource, MCP_RESOURCE_URL)) return null;
    const scopes = parseScopes(row.scope);
    if (!hasRequiredMcpScope(scopes)) return null;
    return {
      token,
      clientId: row.clientId,
      userId: tokenUser,
      ownerUserId,
      tokenId: row.id,
      scope: row.scope,
      scopes,
      expiresAt,
    };
  } catch {
    return null;
  }
}

export function unauthorizedResponse(message = "invalid_token"): Response {
  return new Response(JSON.stringify({ error: "invalid_token", error_description: message }), {
    status: 401,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "www-authenticate": wwwAuthenticateHeader(),
    },
  });
}
