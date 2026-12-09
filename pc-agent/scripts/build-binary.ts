/**
 * Builds a self-contained native executable bundle of the PC Agent for GitHub Releases (Linux and
 * Windows) using `bun build --compile`. Produces a ready-to-archive directory in
 * `pc-agent/dist/release/<artifactName>/` containing:
 *   - `acw-agent` (or `acw-agent.exe` on Windows)
 *   - `grep-worker.js` (ReDoS-isolated search worker loaded beside the executable)
 *   - `emscripten-module.wasm` (QuickJS sandbox WASM loaded beside the executable)
 *   - `.env.example`
 *   - `README.txt`
 *
 * Usage:
 *   bun run --cwd pc-agent build:binary
 *   bun run --cwd pc-agent build:binary --target bun-linux-x64
 *   bun run --cwd pc-agent build:binary --target bun-windows-x64
 */
import { chmodSync, copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dir, "..");
const args = process.argv.slice(2);
const targetIdx = args.indexOf("--target");
const explicitTarget = targetIdx >= 0 ? args[targetIdx + 1] : undefined;

const inferredPlatform = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "macos" : "linux";
const inferredArch = process.arch === "arm64" ? "arm64" : "x64";

const isWindows = explicitTarget ? explicitTarget.includes("windows") : process.platform === "win32";
const label = explicitTarget
  ? explicitTarget.replace(/^bun-/, "")
  : `${inferredPlatform}-${inferredArch}`;

const releaseBase = join(root, "dist", "release");
const artifactDir = join(releaseBase, `ai-chat-workstation-agent-${label}`);
rmSync(artifactDir, { recursive: true, force: true });
mkdirSync(artifactDir, { recursive: true });

const binaryName = isWindows ? "acw-agent.exe" : "acw-agent";
const binaryOut = join(artifactDir, binaryName);

// 1. Compile main executable
const compileCmd = [
  "bun",
  "build",
  join(root, "src", "index.ts"),
  "--compile",
  "--outfile",
  binaryOut,
  ...(explicitTarget ? ["--target", explicitTarget] : []),
];
const compileProc = Bun.spawnSync(compileCmd, { cwd: root, stdout: "inherit", stderr: "inherit" });
if (compileProc.exitCode !== 0) {
  process.exit(compileProc.exitCode ?? 1);
}
if (!isWindows && process.platform !== "win32") {
  chmodSync(binaryOut, 0o755);
}

// 2. Build ReDoS-isolated grep worker beside the executable
const workerResult = await Bun.build({
  entrypoints: [join(root, "src", "tools", "grep-worker.ts")],
  target: "bun",
  outdir: artifactDir,
  naming: "grep-worker.js",
});
if (!workerResult.success) {
  for (const log of workerResult.logs) console.error(String(log));
  process.exit(1);
}

// 3. Copy QuickJS WASM + .env.example + README.txt beside the executable
const wasm = Bun.resolveSync("@jitl/quickjs-wasmfile-release-sync/wasm", import.meta.dir);
copyFileSync(wasm, join(artifactDir, "emscripten-module.wasm"));
copyFileSync(join(root, ".env.example"), join(artifactDir, ".env.example"));

writeFileSync(
  join(artifactDir, "README.txt"),
  [
    "AI Chat Workstation — Standalone PC Agent",
    "=========================================",
    "",
    "Keep these three files together in the same folder:",
    `  - ${binaryName}`,
    "  - grep-worker.js",
    "  - emscripten-module.wasm",
    "",
    "Quick start:",
    "  1. Copy .env.example to .env and fill in RELAY_URL, WORKSTATION_ID, and AGENT_TOKEN",
    "     (or omit AGENT_TOKEN to be prompted interactively in the terminal).",
    isWindows
      ? "  2. Run:  .\\acw-agent.exe"
      : "  2. Run:  ./acw-agent",
    "",
    "Manual mode only: runs in the foreground and exits cleanly on Ctrl+C or terminal close.",
    "Documentation: https://github.com/mansuf/ai-chat-workstation",
    "",
  ].join("\n"),
  "utf8",
);

console.log(`standalone binary bundle ready in ${artifactDir}`);
