import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { AccessContext } from "../oauth/middleware.ts";
import { registerTools, type SessionIdSource } from "./tools.ts";

const INSTRUCTIONS = [
  "This server executes TypeScript in a sandbox on the user's own workstation.",
  "Use execute_code for filesystem work, code edits, searches, shell commands and process management.",
  "Use list_skills/read_skill/add_skill/update_skill/remove_skill for global and local skills, and list_mcps/read_mcp/add_mcp/update_mcp/remove_mcp/list_mcp_tools/call_mcp_tool for global and local MCP servers.",
  "MCP servers are always executed on the user's connected PC-Agent, never on the relay.",
  "Every execution and mutation call is gated by the workstation's permission mode and recorded in the audit history.",
  "Use get_workspace_info before assuming a folder layout, and list_workstations when several machines are registered.",
].join("\n");

/**
 * One McpServer per transport. The session id is a resolver, not a snapshot: the SDK assigns it
 * while it handles initialize, after these tools are registered (AUD-H13).
 */
export function createMcpServer(ctx: AccessContext, mcpSessionId: SessionIdSource): McpServer {
  const server = new McpServer(
    { name: "ai-chat-workstation", version: "1.0.0" },
    { instructions: INSTRUCTIONS },
  );
  registerTools(server, ctx, mcpSessionId);
  return server;
}
