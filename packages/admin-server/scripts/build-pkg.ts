/**
 * Builds the publishable npm bundle for `@mansuf/ai-chat-workstation-admin`.
 * Inlines `@ai-chat-workstation/shared` while keeping `mysql2` and `zod` external, and copies the
 * built Control Console static assets (`packages/admin-web/dist`) into `dist/web` so the npm
 * package serves the web UI out of the box.
 */
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = join(import.meta.dir, "..");
const dist = join(root, "dist");
const webSrc = resolve(root, "../admin-web/dist");
const webOut = join(dist, "web");

mkdirSync(dist, { recursive: true });

if (!existsSync(join(webSrc, "index.html"))) {
  console.error(`admin-web build missing at ${webSrc}. Run "bun run build:web" first.`);
  process.exit(1);
}

const result = await Bun.build({
  entrypoints: [join(root, "src", "cli.ts")],
  target: "bun",
  outdir: dist,
  naming: "cli.js",
  external: ["mysql2", "mysql2/*", "zod"],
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

rmSync(webOut, { recursive: true, force: true });
cpSync(webSrc, webOut, { recursive: true });

console.log(`admin CLI bundle + static console ready in ${dist}`);
