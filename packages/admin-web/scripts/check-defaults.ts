/**
 * Bun check: the admin UI's copy of the blocked-command presets must equal the shared engine's.
 * Run with `bun run --cwd packages/admin-web check`.
 */
import { DEFAULT_BLOCKED_COMMANDS as uiDefaults } from "../src/defaults.ts";
import { DEFAULT_BLOCKED_COMMANDS as sharedDefaults } from "../../shared/src/blocked-commands.ts";

const drift = uiDefaults.length !== sharedDefaults.length ||
  uiDefaults.some((pattern, index) => pattern !== sharedDefaults[index]);

if (drift) {
  console.error("src/defaults.ts drifted from packages/shared/src/blocked-commands.ts");
  for (let index = 0; index < Math.max(uiDefaults.length, sharedDefaults.length); index += 1) {
    if (uiDefaults[index] !== sharedDefaults[index]) {
      console.error(`  [${index}] ui     : ${JSON.stringify(uiDefaults[index])}`);
      console.error(`  [${index}] shared : ${JSON.stringify(sharedDefaults[index])}`);
    }
  }
  process.exit(1);
}

console.log(`blocked-command presets in sync (${uiDefaults.length} patterns)`);
