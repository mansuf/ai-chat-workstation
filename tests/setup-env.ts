/**
 * Test preload (bunfig.toml [test] preload). The suite must not depend on whatever the developer
 * happens to export in their shell: config modules read these values at import time, and the
 * production secret gate refuses placeholders, so tests seed long, non-placeholder dummies.
 */
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const DEFAULTS: Record<string, string> = {
  INTERNAL_API_SECRET: "test-internal-secret-0123456789abcdef0123456789", // gitleaks:allow
  DATABASE_URL: "mysql://acw_test:acw_test@127.0.0.1:3306/acw_test",
  PUBLIC_BASE_URL: "https://relay.test",
  ADMIN_SERVER_INTERNAL_URL: "http://127.0.0.1:8121",
  RELAY_INTERNAL_URL: "http://127.0.0.1:8120",
  ADMIN_BASE_URL: "http://127.0.0.1:8121",
  BOOTSTRAP_ADMIN_USER: "admin",
  BOOTSTRAP_ADMIN_PASSWORD: "test-bootstrap-password-0123456789abcdef",
  RELAY_URL: "wss://relay.test/ws/agent",
  WORKSTATION_ID: "00000000-0000-4000-8000-000000000000",
  AGENT_TOKEN: "test-agent-token-0123456789abcdef0123456789",
};

for (const [key, value] of Object.entries(DEFAULTS)) {
  if (!process.env[key]) process.env[key] = value;
}

const SKILLS_ROOT_PREFIX = "acw-global-skills-";
const MCPS_ROOT_PREFIX = "acw-global-mcps-";
/**
 * `bun test` runs no exit hook - measured on bun 1.4.4, neither "exit" nor "beforeExit" fires - so a
 * per-run root can never be removed when the run ends. Instead every run clears the roots earlier
 * runs left behind: one that is already ten minutes old belongs to a process that is gone, while a
 * concurrent run is seconds old, so this prunes the litter without ever deleting a live root.
 */
const STALE_ROOT_MS = 10 * 60_000;
for (const prefix of [SKILLS_ROOT_PREFIX, MCPS_ROOT_PREFIX]) {
  for (const entry of new Bun.Glob(prefix + "*").scanSync({ cwd: tmpdir(), onlyFiles: false })) {
    const full = path.join(tmpdir(), entry);
    try {
      if (Date.now() - statSync(full).mtimeMs > STALE_ROOT_MS) rmSync(full, { recursive: true, force: true });
    } catch {
      // Being removed by another process right now, or gone already: nothing to do.
    }
  }
}

/**
 * Global skills & MCP roots. `packages/mcp-relay/src/env.ts` resolves GLOBAL_SKILLS_DIR and
 * GLOBAL_MCPS_DIR at import time and the stores freeze their absolute roots one line later, so this
 * has to be decided in the preload: a test that assigns them in a body is too late. Overridden
 * unconditionally on purpose - honouring a developer's shell would point the stores at real data
 * directories - and rooted in the OS temp dir, so a run can never create `./data/*` inside the repo.
 *
 * One root per run, not per file: the module registry (and therefore that frozen root) is shared by
 * every test file in the run. Files that write skills/MCPs use their own slug/user namespaces and clean up.
 */
export const TEST_GLOBAL_SKILLS_DIR = mkdtempSync(path.join(tmpdir(), SKILLS_ROOT_PREFIX));
process.env.GLOBAL_SKILLS_DIR = TEST_GLOBAL_SKILLS_DIR;

export const TEST_GLOBAL_MCPS_DIR = mkdtempSync(path.join(tmpdir(), MCPS_ROOT_PREFIX));
process.env.GLOBAL_MCPS_DIR = TEST_GLOBAL_MCPS_DIR;
