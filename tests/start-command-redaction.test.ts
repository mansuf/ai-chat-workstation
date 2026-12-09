/**
 * GWA-I6: the console never renders a live agent token into a copy-paste start command, so the
 * credential cannot land in shell history or a process list. The API still returns the token once;
 * the reveal view substitutes the shell's own variable reference.
 */
import { describe, expect, test } from "bun:test";
import { withTokenPlaceholder } from "../packages/admin-web/src/redact.ts";

const TOKEN = "agent-token-0123456789abcdef";
/** PowerShell references its environment as $env:NAME; %NAME% is CMD syntax and never expands (AUD-L01). */
const WINDOWS_PLACEHOLDER = "$env:AGENT_TOKEN";
const UNIX_PLACEHOLDER = "$AGENT_TOKEN";
const RELAY_URL = "wss://relay.test/ws/agent";
const WINDOWS_SCRIPT = `$env:RELAY_URL='${RELAY_URL}'; $env:WORKSTATION_ID='ws-1'; $env:AGENT_TOKEN='${TOKEN}'; ./pc-agent/scripts/start-agent.ps1`;
const UNIX_SCRIPT = `RELAY_URL='${RELAY_URL}' WORKSTATION_ID='ws-1' AGENT_TOKEN='${TOKEN}' ./pc-agent/scripts/start-agent.sh`;

describe("start command redaction", () => {
  test("replaces the token with the platform placeholder and keeps the rest of the command", () => {
    const windows = withTokenPlaceholder(WINDOWS_SCRIPT, TOKEN, WINDOWS_PLACEHOLDER);
    const unix = withTokenPlaceholder(UNIX_SCRIPT, TOKEN, UNIX_PLACEHOLDER);

    expect(windows).not.toContain(TOKEN);
    expect(unix).not.toContain(TOKEN);
    expect(windows).toContain("$env:AGENT_TOKEN=$env:AGENT_TOKEN");
    expect(unix).toContain("AGENT_TOKEN=$AGENT_TOKEN");
    expect(windows).toContain("$env:RELAY_URL='" + RELAY_URL + "'");
    expect(unix).toContain("./pc-agent/scripts/start-agent.sh");
  });

  test("never leaves CMD syntax in the PowerShell command", () => {
    const windows = withTokenPlaceholder(WINDOWS_SCRIPT, TOKEN, WINDOWS_PLACEHOLDER);
    expect(windows).not.toContain("%AGENT_TOKEN%");
  });

  test("drops the quotes so the placeholder is a reference, not a literal value", () => {
    expect(withTokenPlaceholder(WINDOWS_SCRIPT, TOKEN, WINDOWS_PLACEHOLDER)).not.toContain(
      "'$env:AGENT_TOKEN'",
    );
    expect(withTokenPlaceholder(UNIX_SCRIPT, TOKEN, UNIX_PLACEHOLDER)).not.toContain("'$AGENT_TOKEN'");
  });

  test("leaves a script alone when there is no token to hide", () => {
    expect(withTokenPlaceholder(UNIX_SCRIPT, "", UNIX_PLACEHOLDER)).toBe(UNIX_SCRIPT);
    expect(withTokenPlaceholder(undefined, TOKEN, UNIX_PLACEHOLDER)).toBe("");
  });
});
