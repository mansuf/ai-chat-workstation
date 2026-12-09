#!/usr/bin/env bun
/**
 * PC Agent entry point. Manual foreground process only: it binds to the terminal it was
 * started from and exits on Ctrl+C, taking every background child with it.
 */
import { CLI_VERSION, prepareCliEnv } from "./cli.ts";
import { loadEnvOrExit } from "./env.ts";
import { RelayClient } from "./relay-client.ts";

const shouldRun = await prepareCliEnv(process.argv.slice(2));
if (!shouldRun) {
  process.exit(0);
}

const env = loadEnvOrExit();
const client = new RelayClient(env);

console.log(
  [
    `AI Chat Workstation — PC Agent (v${CLI_VERSION})`,
    `  workstation : ${env.workstationId}`,
    `  relay       : ${env.relayUrl}`,
    `  sandbox     : ${env.sandboxMemoryMb} MB / ${env.sandboxTimeoutMs} ms`,
    "",
    "MANUAL MODE ONLY — this process runs in the foreground and stops when you close",
    "this terminal or press Ctrl+C. No service manager, scheduled task, login item or",
    "any other auto-start entry is installed, by design.",
    "",
  ].join("\n"),
);

let shuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[pc-agent] ${signal} received: stopping background processes and closing the relay connection`);
  try {
    await client.stop(`${signal} shutdown`);
  } catch (err) {
    console.error(`[pc-agent] shutdown error: ${err instanceof Error ? err.message : String(err)}`);
  }
  process.exit(0);
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
// Invariant 2: closing a terminal sends SIGHUP on POSIX and SIGBREAK on Windows;
// catch both so detached children, pooled MCP servers, and temp caches never survive as orphans.
if (process.platform === "win32") {
  process.on("SIGBREAK", () => void shutdown("SIGBREAK"));
} else {
  process.on("SIGHUP", () => void shutdown("SIGHUP"));
}

client.connect();
