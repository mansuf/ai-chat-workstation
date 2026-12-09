#!/usr/bin/env bun
/**
 * CLI entrypoint for `@mansuf/ai-chat-workstation-relay`.
 * Supports running the MCP relay server (`acw-relay` / `acw-relay start`) and schema migrations
 * (`acw-relay migrate`).
 */
import pkg from "../package.json";

const VERSION = typeof pkg.version === "string" ? pkg.version : "1.0.0";
const args = process.argv.slice(2);
const command = args[0] ?? "start";

function printHelp(): void {
  console.log(
    [
      `AI Chat Workstation: MCP Relay Server (v${VERSION})`,
      "",
      "Usage:",
      "  bunx @mansuf/ai-chat-workstation-relay [start|migrate]",
      "  acw-relay [start|migrate]",
      "",
      "Commands:",
      "  start       Start the public OAuth 2.1 + MCP Streamable HTTP + agent WSS relay (default)",
      "  migrate     Apply idempotent MySQL schema migrations against DATABASE_URL and exit",
      "",
      "Options:",
      "  -v, --version   Show version and exit",
      "  -h, --help      Show this help and exit",
      "",
      "Required environment variables:",
      "  DATABASE_URL           MySQL 8 DSN (mysql://user:pass@host:3306/ai_chat_workstation)",
      "  INTERNAL_API_SECRET    Shared HMAC-SHA256 secret (>= 32 chars, same as admin server)",
      "  PUBLIC_BASE_URL        Public HTTPS origin in production (e.g. https://relay.example.com)",
      "",
      "Documentation: https://github.com/mansuf/ai-chat-workstation",
    ].join("\n"),
  );
}

if (command === "-h" || command === "--help" || command === "help") {
  printHelp();
  process.exit(0);
}
if (command === "-v" || command === "--version" || command === "version") {
  console.log(`@mansuf/ai-chat-workstation-relay v${VERSION}`);
  process.exit(0);
}
if (command === "migrate") {
  const { closePool, runMigrations } = await import("@ai-chat-workstation/shared");
  try {
    const applied = await runMigrations();
    if (applied.length === 0) {
      console.log("[migrate] database is already up to date");
    } else {
      console.log(`[migrate] applied ${applied.length} migration(s): ${applied.join(", ")}`);
    }
  } finally {
    await closePool();
  }
  process.exit(0);
}
if (command === "start") {
  await import("./index.ts");
} else {
  console.error(`acw-relay: unknown command "${command}" (run with --help)`);
  process.exit(2);
}
