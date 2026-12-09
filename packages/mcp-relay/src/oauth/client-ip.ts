/**
 * Re-exported from `@ai-chat-workstation/shared` so mcp-relay and admin-server share one
 * client-address resolution implementation.
 */
export {
  isTrustedProxy,
  normalizeAddress,
  parseTrustedProxies,
  resolveClientAddress,
} from "@ai-chat-workstation/shared";
