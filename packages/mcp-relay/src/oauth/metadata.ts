/** RFC 9728 (protected resource) and RFC 8414 (authorization server) metadata. */
import { MCP_RESOURCE_URL, PUBLIC_BASE_URL } from "../env.ts";

export const SUPPORTED_SCOPES: string[] = ["mcp"];

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported: string[];
  scopes_supported: string[];
}

export interface AuthorizationServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  revocation_endpoint: string;
  scopes_supported: string[];
  response_types_supported: string[];
  grant_types_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  revocation_endpoint_auth_methods_supported: string[];
  code_challenge_methods_supported: string[];
}

export function protectedResourceMetadata(
  baseUrl: string = PUBLIC_BASE_URL,
  resource: string = MCP_RESOURCE_URL,
): ProtectedResourceMetadata {
  return {
    resource,
    authorization_servers: [baseUrl],
    bearer_methods_supported: ["header"],
    scopes_supported: SUPPORTED_SCOPES,
  };
}

export function authorizationServerMetadata(baseUrl: string = PUBLIC_BASE_URL): AuthorizationServerMetadata {
  return {
    issuer: baseUrl,
    authorization_endpoint: `${baseUrl}/oauth/authorize`,
    token_endpoint: `${baseUrl}/oauth/token`,
    revocation_endpoint: `${baseUrl}/oauth/revoke`,
    scopes_supported: SUPPORTED_SCOPES,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    code_challenge_methods_supported: ["S256"],
  };
}

/** Exactly what a 401 from /mcp must advertise so clients can discover the metadata. */
export function wwwAuthenticateHeader(baseUrl: string = PUBLIC_BASE_URL): string {
  return `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`;
}
