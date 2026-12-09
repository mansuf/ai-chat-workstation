#!/usr/bin/env bun
/**
 * CLI entrypoint for `@mansuf/ai-chat-workstation-admin`.
 * Supports running the Admin API, landing page, and Control Console (`acw-admin` / `acw-admin start`) and
 * schema migrations (`acw-admin migrate`).
 */
import pkg from "../package.json";

const VERSION = typeof pkg.version === "string" ? pkg.version : "1.0.0";
const args = process.argv.slice(2);
const command = args[0] ?? "start";

function printHelp(): void {
  console.log(
    [
      `AI Chat Workstation: Admin Server & Control Console (v${VERSION})`,
      "",
      "Usage:",
      "  bunx @mansuf/ai-chat-workstation-admin [start|migrate]",
      "  acw-admin [start|migrate]",
      "",
      "Commands:",
      "  start       Start the Admin API, landing page, and Control Console (default, 127.0.0.1:8121)",
      "  migrate     Apply idempotent MySQL schema migrations against DATABASE_URL and exit",
      "",
      "Options:",
      "  -v, --version   Show version and exit",
      "  -h, --help      Show this help and exit",
      "",
      "Required environment variables:",
      "  DATABASE_URL           MySQL 8 DSN (mysql://user:pass@host:3306/ai_chat_workstation)",
      "  INTERNAL_API_SECRET    Shared HMAC-SHA256 secret (>= 32 chars, same as relay server)",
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
  console.log(`@mansuf/ai-chat-workstation-admin v${VERSION}`);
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
  console.error(`acw-admin: unknown command "${command}" (run with --help)`);
  process.exit(2);
}
