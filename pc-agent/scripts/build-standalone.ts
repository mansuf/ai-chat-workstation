/**
 * Standalone bundle build for npmjs (`@mansuf/ai-chat-workstation-agent`) and Bun users without the
 * monorepo: produces a runnable `dist/pc-agent.js` (with `#!/usr/bin/env bun`), the ReDoS-isolated
 * `dist/grep-worker.js`, and `dist/emscripten-module.wasm` side-by-side.
 *
 *   bun run --cwd pc-agent build:standalone
 */
import { chmodSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const dist = join(root, "dist");
mkdirSync(dist, { recursive: true });

async function buildBundle(entrypoint: string, naming: string): Promise<void> {
  const result = await Bun.build({
    entrypoints: [entrypoint],
    target: "bun",
    outdir: dist,
    naming,
  });
  if (!result.success) {
    for (const log of result.logs) console.error(String(log));
    process.exit(1);
  }
}

await buildBundle(join(root, "src", "index.ts"), "pc-agent.js");
await buildBundle(join(root, "src", "tools", "grep-worker.ts"), "grep-worker.js");

const entryOut = join(dist, "pc-agent.js");
const raw = readFileSync(entryOut, "utf8");
if (!raw.startsWith("#!/usr/bin/env bun")) {
  writeFileSync(entryOut, `#!/usr/bin/env bun\n${raw}`, "utf8");
}
if (process.platform !== "win32") {
  chmodSync(entryOut, 0o755);
}

const wasm = Bun.resolveSync("@jitl/quickjs-wasmfile-release-sync/wasm", import.meta.dir);
copyFileSync(wasm, join(dist, "emscripten-module.wasm"));

console.log(`standalone artifact ready in ${dist}`);
