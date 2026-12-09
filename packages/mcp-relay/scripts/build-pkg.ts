/**
 * Builds the publishable npm bundle for `@mansuf/ai-chat-workstation-relay`.
 * Inlines `@ai-chat-workstation/shared` while keeping third-party runtime dependencies external so
 * the published package installs cleanly from npmjs without monorepo workspace links.
 */
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const dist = join(root, "dist");
mkdirSync(dist, { recursive: true });

const result = await Bun.build({
  entrypoints: [join(root, "src", "cli.ts")],
  target: "bun",
  outdir: dist,
  naming: "cli.js",
  external: ["mysql2", "mysql2/*", "@modelcontextprotocol/sdk", "@modelcontextprotocol/sdk/*", "zod"],
});

if (!result.success) {
  for (const log of result.logs) console.error(String(log));
  process.exit(1);
}

const out = join(dist, "cli.js");
const raw = readFileSync(out, "utf8");
if (!raw.startsWith("#!/usr/bin/env bun")) {
  writeFileSync(out, `#!/usr/bin/env bun\n${raw}`, "utf8");
}
if (process.platform !== "win32") {
  chmodSync(out, 0o755);
}

console.log(`relay CLI bundle ready in ${out}`);
