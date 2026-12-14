/**
 * Stages clean, publish-ready npm package directories under `.npm-stage/<pkg>` for:
 *   - `@mansuf/ai-chat-workstation-agent`
 *   - `@mansuf/ai-chat-workstation-relay`
 *   - `@mansuf/ai-chat-workstation-admin`
 *
 * Each staged package strips internal `workspace:*` dependencies (already bundled into `dist/`)
 * and copies `LICENSE` and a package-focused `README.md`, so `npm publish --access public` or
 * `bun publish --access public` works cleanly in CI with zero workspace leakage.
 */
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const repoRoot = resolve(import.meta.dir, "..");
const stageRoot = join(repoRoot, ".npm-stage");
const rootPkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as { version?: unknown };
const rootVersion = typeof rootPkg.version === "string" ? rootPkg.version.trim() : "";
if (!rootVersion) {
  console.error("Root package.json is missing a valid version.");
  process.exit(1);
}
const rawExpected = process.env.EXPECTED_VERSION?.trim() ?? "";
const expectedVersion = rawExpected ? rawExpected.replace(/^v/, "") : rootVersion;
if (rootVersion !== expectedVersion) {
  console.error(
    `Version mismatch: root package.json is "${rootVersion}" but EXPECTED_VERSION is "${expectedVersion}".`,
  );
  process.exit(1);
}
rmSync(stageRoot, { recursive: true, force: true });
mkdirSync(stageRoot, { recursive: true });

interface PackageSpec {
  dir: string;
  stageName: string;
  requiredPaths: readonly string[];
  copyPaths: readonly string[];
  keepExternalDeps: readonly string[];
  readme: string;
}

const PACKAGES: readonly PackageSpec[] = [
  {
    dir: "pc-agent",
    stageName: "agent",
    requiredPaths: ["dist/pc-agent.js", "dist/grep-worker.js", "dist/emscripten-module.wasm"],
    copyPaths: [
      "dist/pc-agent.js",
      "dist/grep-worker.js",
      "dist/emscripten-module.wasm",
      "scripts/start-agent.sh",
      "scripts/start-agent.ps1",
      ".env.example",
    ],
    // `quickjs-emscripten` JS is inlined into dist/pc-agent.js and WASM is shipped beside it.
    keepExternalDeps: [],
    readme: [
      "# @mansuf/ai-chat-workstation-agent",
      "",
      "Foreground PC agent for AI Chat Workstation. It opens an outbound WebSocket connection to your relay and runs tools inside a QuickJS WASM sandbox on your machine.",
      "",
      "## Quick start",
      "",
      "Requires Bun 1.4.0 or newer.",
      "",
      "```bash",
      "export RELAY_URL=\"wss://relay.example.com/ws/agent\"",
      "export WORKSTATION_ID=\"<workstation-uuid>\"",
      "export AGENT_TOKEN=\"<one-time-agent-token>\"",
      "bunx @mansuf/ai-chat-workstation-agent",
      "```",
      "",
      "To install the `acw-agent` command globally:",
      "",
      "```bash",
      "bun install -g @mansuf/ai-chat-workstation-agent",
      "acw-agent --env-file ./agent.env",
      "```",
      "",
      "## Runtime behavior",
      "",
      "The agent stays attached to your terminal and registers no background service or startup item. Press `Ctrl+C` or close the terminal to disconnect and stop every spawned process.",
      "",
      "Repository and documentation: https://github.com/mansuf/ai-chat-workstation",
      "",
    ].join("\n"),
  },
  {
    dir: "packages/mcp-relay",
    stageName: "relay",
    requiredPaths: ["dist/cli.js"],
    copyPaths: ["dist/cli.js"],
    keepExternalDeps: ["@modelcontextprotocol/sdk", "mysql2", "zod"],
    readme: [
      "# @mansuf/ai-chat-workstation-relay",
      "",
      "Public MCP relay server for AI Chat Workstation. It handles OAuth 2.1 authorization, Streamable HTTP sessions at `/mcp`, and outbound PC agent WebSocket connections at `/ws/agent`.",
      "",
      "## Quick start",
      "",
      "Requires Bun 1.4.0 or newer and MySQL 8.",
      "",
      "```bash",
      "export DATABASE_URL=\"mysql://acw:password@127.0.0.1:3306/ai_chat_workstation\"",
      "export INTERNAL_API_SECRET=\"$(openssl rand -hex 32)\"",
      "export PUBLIC_BASE_URL=\"https://relay.example.com\"",
      "",
      "# Apply database migrations first",
      "bunx @mansuf/ai-chat-workstation-relay migrate",
      "",
      "# Start the relay server (default 127.0.0.1:8120)",
      "bunx @mansuf/ai-chat-workstation-relay",
      "```",
      "",
      "Put the relay behind an HTTPS reverse proxy that blocks `/internal` with HTTP 404.",
      "",
      "Repository and documentation: https://github.com/mansuf/ai-chat-workstation",
      "",
    ].join("\n"),
  },
  {
    dir: "packages/admin-server",
    stageName: "admin",
    requiredPaths: ["dist/cli.js", "dist/web/index.html"],
    copyPaths: ["dist/cli.js", "dist/web"],
    keepExternalDeps: ["mysql2", "zod"],
    readme: [
      "# @mansuf/ai-chat-workstation-admin",
      "",
      "Admin API, public landing page, and Control Console for AI Chat Workstation.",
      "",
      "## Quick start",
      "",
      "Requires Bun 1.4.0 or newer and MySQL 8.",
      "",
      "```bash",
      "export DATABASE_URL=\"mysql://acw:password@127.0.0.1:3306/ai_chat_workstation\"",
      "export INTERNAL_API_SECRET=\"<same-32+-char-secret-as-relay>\"",
      "export PUBLIC_BASE_URL=\"https://relay.example.com\"",
      "",
      "# Start the admin server and web console (default http://127.0.0.1:8121)",
      "bunx @mansuf/ai-chat-workstation-admin",
      "```",
      "",
      "## Hosting options",
      "",
      "Run the admin server locally on `127.0.0.1:8121`, or publish it behind an HTTPS reverse proxy on its own origin with `COOKIE_SECURE=true` and `TRUSTED_PROXIES` configured. Keep the raw port `8121` bound to loopback and block `/internal` with HTTP 404 at the proxy.",
      "",
      "Repository and documentation: https://github.com/mansuf/ai-chat-workstation",
      "",
    ].join("\n"),
  },
];

for (const spec of PACKAGES) {
  const pkgRoot = join(repoRoot, spec.dir);
  for (const rel of spec.requiredPaths) {
    const full = join(pkgRoot, rel);
    if (!existsSync(full)) {
      console.error(`Missing built artifact: ${full}. Run "bun run build:all" first.`);
      process.exit(1);
    }
  }

  const outDir = join(stageRoot, spec.stageName);
  mkdirSync(outDir, { recursive: true });

  for (const rel of spec.copyPaths) {
    const src = join(pkgRoot, rel);
    const dst = join(outDir, rel);
    mkdirSync(resolve(dst, ".."), { recursive: true });
    cpSync(src, dst, { recursive: true });
  }

  copyFileSync(join(repoRoot, "LICENSE"), join(outDir, "LICENSE"));
  writeFileSync(join(outDir, "README.md"), spec.readme, "utf8");

  const pkgJson = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8")) as Record<string, unknown>;
  if (pkgJson.version !== expectedVersion) {
    console.error(
      `Version mismatch: ${spec.dir}/package.json is "${String(pkgJson.version)}" but expected "${expectedVersion}".`,
    );
    process.exit(1);
  }
  const rawDeps = (pkgJson.dependencies ?? {}) as Record<string, string>;
  const cleanDeps: Record<string, string> = {};
  for (const dep of spec.keepExternalDeps) {
    if (typeof rawDeps[dep] === "string") cleanDeps[dep] = rawDeps[dep];
  }

  const stagedManifest: Record<string, unknown> = {
    name: pkgJson.name,
    version: pkgJson.version,
    description: pkgJson.description,
    license: pkgJson.license,
    author: pkgJson.author,
    homepage: pkgJson.homepage,
    repository: pkgJson.repository,
    bugs: pkgJson.bugs,
    keywords: pkgJson.keywords,
    type: pkgJson.type,
    bin: pkgJson.bin,
    files: pkgJson.files,
    publishConfig: pkgJson.publishConfig,
    engines: pkgJson.engines,
    ...(Object.keys(cleanDeps).length > 0 ? { dependencies: cleanDeps } : {}),
  };

  writeFileSync(join(outDir, "package.json"), `${JSON.stringify(stagedManifest, null, 2)}\n`, "utf8");
  console.log(`staged ${String(pkgJson.name)}@${String(pkgJson.version)} -> ${outDir}`);
}
