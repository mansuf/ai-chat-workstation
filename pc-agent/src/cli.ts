/**
 * Manual-mode CLI flag parser, `.env` loader, and TTY interactive prompt for the PC Agent.
 *
 * Security notes:
 * - Never accepts `AGENT_TOKEN` as a CLI argument (so secrets never land in `ps` / `/proc/cmdline`).
 * - Environment variables already set in the shell always win over `.env` files.
 * - Strictly manual foreground operation: installs nothing and creates no background service.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import pkg from "../package.json";

export const CLI_VERSION = typeof pkg.version === "string" ? pkg.version : "1.0.0";

export interface ParsedCliArgs {
  help: boolean;
  version: boolean;
  envFile: string | null;
  overrides: Record<string, string>;
}

export class CliArgError extends Error {}

export function formatCliHelp(): string {
  return [
    `AI Chat Workstation: PC Agent (v${CLI_VERSION})`,
    "",
    "Usage:",
    "  bunx @mansuf/ai-chat-workstation-agent [options]",
    "  acw-agent [options]",
    "",
    "Options:",
    "  --env-file <path>           Load variables from an explicit .env file (default: ./.env if present)",
    "  --relay-url <url>           Relay WebSocket URL (overrides RELAY_URL)",
    "  --workstation-id <id>       Workstation UUID (overrides WORKSTATION_ID)",
    "  --sandbox-memory-mb <mb>    QuickJS memory cap in MB, 8..1024 (overrides SANDBOX_MEMORY_MB)",
    "  --sandbox-timeout-ms <ms>   Sandbox execution timeout in ms (overrides SANDBOX_TIMEOUT_MS)",
    "  -v, --version               Show version and exit",
    "  -h, --help                  Show this help and exit",
    "",
    "Environment variables:",
    "  RELAY_URL                   Required. WebSocket endpoint, e.g. wss://relay.example.com/ws/agent",
    "  WORKSTATION_ID              Required. Workstation UUID from the control console",
    "  AGENT_TOKEN                 Required. Agent secret token (never passed via CLI flag)",
    "  SANDBOX_MEMORY_MB           Optional. Default: 64",
    "  SANDBOX_TIMEOUT_MS          Optional. Default: 60000 (max 1800000)",
    "",
    "Manual mode only: runs in this foreground terminal and stops on Ctrl+C or terminal close.",
  ].join("\n");
}

function takeValue(argv: readonly string[], index: number, flag: string): { value: string; nextIndex: number } {
  const eq = flag.indexOf("=");
  if (eq >= 0) return { value: flag.slice(eq + 1), nextIndex: index };
  const next = argv[index + 1];
  if (next === undefined || next.startsWith("-")) {
    throw new CliArgError(`missing value for ${flag}`);
  }
  return { value: next, nextIndex: index + 1 };
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    help: false,
    version: false,
    envFile: null,
    overrides: {},
  };

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i]!;
    const flagName = raw.includes("=") ? raw.slice(0, raw.indexOf("=")) : raw;

    if (flagName === "-h" || flagName === "--help") {
      result.help = true;
      continue;
    }
    if (flagName === "-v" || flagName === "--version") {
      result.version = true;
      continue;
    }
    if (flagName === "--token" || flagName === "--agent-token") {
      throw new CliArgError(
        "Refusing --token/--agent-token on the command line so secrets never leak into process lists. " +
          "Set AGENT_TOKEN in the environment, place it in a chmod-600 .env file (--env-file), or let the interactive prompt ask for it.",
      );
    }
    if (flagName === "--env-file") {
      const { value, nextIndex } = takeValue(argv, i, raw);
      if (value.trim() === "") throw new CliArgError("--env-file cannot be empty");
      result.envFile = value;
      i = nextIndex;
      continue;
    }
    if (flagName === "--relay-url") {
      const { value, nextIndex } = takeValue(argv, i, raw);
      result.overrides.RELAY_URL = value;
      i = nextIndex;
      continue;
    }
    if (flagName === "--workstation-id") {
      const { value, nextIndex } = takeValue(argv, i, raw);
      result.overrides.WORKSTATION_ID = value;
      i = nextIndex;
      continue;
    }
    if (flagName === "--sandbox-memory-mb") {
      const { value, nextIndex } = takeValue(argv, i, raw);
      result.overrides.SANDBOX_MEMORY_MB = value;
      i = nextIndex;
      continue;
    }
    if (flagName === "--sandbox-timeout-ms") {
      const { value, nextIndex } = takeValue(argv, i, raw);
      result.overrides.SANDBOX_TIMEOUT_MS = value;
      i = nextIndex;
      continue;
    }

    throw new CliArgError(`unknown argument: ${raw} (run with --help to see supported options)`);
  }

  return result;
}

/** Parses KEY=VALUE lines from a `.env` file without executing shell syntax. */
export function parseDotEnv(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const line = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eq = line.indexOf("=");
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"') && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    if (value !== "") out[key] = value;
  }
  return out;
}

function loadEnvFileIntoProcess(filePath: string, required: boolean): void {
  const resolved = resolve(filePath);
  if (!existsSync(resolved)) {
    if (required) throw new CliArgError(`env file not found: ${resolved}`);
    return;
  }
  const parsed = parseDotEnv(readFileSync(resolved, "utf8"));
  for (const [key, value] of Object.entries(parsed)) {
    if ((process.env[key] ?? "").trim() === "") {
      process.env[key] = value;
    }
  }
}

async function promptLine(label: string, hidden: boolean): Promise<string> {
  process.stdout.write(label);
  if (!hidden || !process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    return await new Promise<string>((resolveLine) => {
      let buf = "";
      const onData = (chunk: Buffer | string) => {
        const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
        const nl = text.search(/\r?\n/);
        if (nl >= 0) {
          buf += text.slice(0, nl);
          process.stdin.off("data", onData);
          process.stdin.pause();
          resolveLine(buf.trim());
        } else {
          buf += text;
        }
      };
      process.stdin.resume();
      process.stdin.on("data", onData);
    });
  }

  return await new Promise<string>((resolveLine) => {
    let buf = "";
    const wasRaw = process.stdin.isRaw;
    process.stdin.setRawMode(true);
    process.stdin.resume();
    const cleanup = () => {
      process.stdin.off("data", onData);
      try {
        process.stdin.setRawMode(Boolean(wasRaw));
      } catch {
        // Ignore TTY teardown errors.
      }
      process.stdin.pause();
    };
    const onData = (chunk: Buffer) => {
      for (const byte of chunk) {
        if (byte === 3) {
          cleanup();
          process.stdout.write("\n");
          process.exit(130);
        }
        if (byte === 13 || byte === 10) {
          cleanup();
          process.stdout.write("\n");
          resolveLine(buf.trim());
          return;
        }
        if (byte === 127 || byte === 8) {
          buf = buf.slice(0, -1);
          continue;
        }
        if (byte >= 32 && byte <= 126) {
          buf += String.fromCharCode(byte);
        }
      }
    };
    process.stdin.on("data", onData);
  });
}

/**
 * Applies CLI flags, loads `.env` (explicit `--env-file` or `./.env`), and interactively prompts for
 * missing required values when attached to a TTY. Returns `false` when `--help` or `--version` was
 * handled and the process should exit cleanly with code 0.
 */
export async function prepareCliEnv(argv: readonly string[]): Promise<boolean> {
  let parsed: ParsedCliArgs;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    console.error(`acw-agent: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  if (parsed.help) {
    console.log(formatCliHelp());
    return false;
  }
  if (parsed.version) {
    console.log(`@mansuf/ai-chat-workstation-agent v${CLI_VERSION}`);
    return false;
  }

  try {
    if (parsed.envFile) {
      loadEnvFileIntoProcess(parsed.envFile, true);
    } else {
      loadEnvFileIntoProcess(".env", false);
    }
  } catch (err) {
    console.error(`acw-agent: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }

  for (const [key, value] of Object.entries(parsed.overrides)) {
    process.env[key] = value;
  }

  if (process.stdin.isTTY && process.stdout.isTTY) {
    if ((process.env.RELAY_URL ?? "").trim() === "") {
      const val = await promptLine("RELAY_URL (wss://...): ", false);
      if (val) process.env.RELAY_URL = val;
    }
    if ((process.env.WORKSTATION_ID ?? "").trim() === "") {
      const val = await promptLine("WORKSTATION_ID: ", false);
      if (val) process.env.WORKSTATION_ID = val;
    }
    if ((process.env.AGENT_TOKEN ?? "").trim() === "") {
      const val = await promptLine("AGENT_TOKEN (hidden): ", true);
      if (val) process.env.AGENT_TOKEN = val;
    }
  }

  return true;
}
