/**
 * Pure parts of the PC agent client (AUD-L14c): the pieces of relay-client, the popup dialogs and
 * env parsing that can be checked without a socket, a desktop or a real QuickJS run.
 *
 * Review-only, because it needs a peer or a screen: the onclose killAllProcesses call site, the
 * detached process-group kill of a real zenity/osascript/PowerShell window, the stdin prompt queue
 * under two simultaneous approvals, and the WinForms/AppleScript/Pango rendering itself.
 */
import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { AgentConfig, ApprovalPopupPayload, CodeExecuteParams, ShellPreference } from "@ai-chat-workstation/shared";
import {
  RETURN_VALUE_JSON_MAX_BYTES,
  RelayClient,
  configApplyResultOf,
  helloResolvedShell,
  isTerminalCloseCode,
  normalizeAgentConfig,
  ownerIdOf,
  procListOwnerOf,
  returnValueJsonOf,
  terminalCloseMessage,
} from "../pc-agent/src/relay-client.ts";
import {
  MAX_POPUP_DESCRIPTION_CHARS,
  MAX_POPUP_SNIPPET_CHARS,
  clampSnippet,
  formatPopupDescription,
  plainText,
  truncationWarning,
} from "../pc-agent/src/popup/text.ts";
import { showWindowsPopup, windowsPopupPayload, type WindowsPopupPayload } from "../pc-agent/src/popup/windows.ts";
import { parseDecision, popupText, type PopupHandle } from "../pc-agent/src/popup/index.ts";
import { escapePangoMarkup, showLinuxPopup } from "../pc-agent/src/popup/linux.ts";
import { EnvError, SANDBOX_TIMEOUT_CAP_MS, loadEnv } from "../pc-agent/src/env.ts";

function payload(overrides: Partial<ApprovalPopupPayload> = {}): ApprovalPopupPayload {
  return {
    id: "approval-1",
    executionId: "exec-1",
    workstationId: "ws-1",
    toolName: "execute_code",
    codeSnippet: "const f = await tools.readFile({ path: \"a.txt\" });\nreturn f;",
    description: "Read the deploy manifest so the report can quote its version.",
    activeFolder: "/home/me/projects/app",
    expiresAt: "2026-02-01T00:00:00.000Z",
    ...overrides,
  };
}

describe("ownerIdOf (AUD-C07)", () => {
  test("a protocol-3 relay owns the jobs: the OAuth client id is used verbatim", () => {
    expect(ownerIdOf({ ownerId: "client-a", executionId: "exec-1" })).toBe("client-a");
    expect(ownerIdOf({ ownerId: "  client-a  ", executionId: "exec-1" })).toBe("client-a");
  });

  test("a stale relay sends nothing, so ownership falls back to the execution id", () => {
    expect(ownerIdOf({ ownerId: "", executionId: "exec-legacy" })).toBe("exec-legacy");
    expect(ownerIdOf({ ownerId: "   ", executionId: "exec-legacy" })).toBe("exec-legacy");
    const staleRelay = { executionId: "exec-legacy" } as unknown as Pick<CodeExecuteParams, "ownerId" | "executionId">;
    expect(ownerIdOf(staleRelay)).toBe("exec-legacy");
  });
});

describe("returnValueJsonOf (AUD-C03)", () => {
  test("a returned value travels as JSON text, unchanged", () => {
    expect(returnValueJsonOf({ valueJson: '{"sum":2}' })).toBe('{"sum":2}');
    expect(returnValueJsonOf({ valueJson: '"text"' })).toBe('"text"');
    expect(returnValueJsonOf({ valueJson: "0" })).toBe("0");
  });

  test("no return value is null on the wire, never an empty string", () => {
    expect(returnValueJsonOf({ valueJson: "null" })).toBeNull();
    expect(returnValueJsonOf({ valueJson: null })).toBeNull();
    expect(returnValueJsonOf({ valueJson: "" })).toBe("");
  });
});

describe("procListOwnerOf (AUD-C07)", () => {
  test("the authenticated owner is used verbatim, trimmed", () => {
    expect(procListOwnerOf({ ownerId: "client-a" })).toBe("client-a");
    expect(procListOwnerOf({ ownerId: "  client-a  " })).toBe("client-a");
  });

  test("a missing or non-string owner resolves to an owner nothing can match", () => {
    // Fails closed: a frame the relay did not stamp with a client id lists no jobs at all.
    expect(procListOwnerOf({})).toBe("");
    expect(procListOwnerOf({ ownerId: "" })).toBe("");
    expect(procListOwnerOf({ ownerId: "   " })).toBe("");
    expect(procListOwnerOf({ ownerId: 42 })).toBe("");
    expect(procListOwnerOf({ ownerId: null })).toBe("");
    expect(procListOwnerOf(null)).toBe("");
    expect(procListOwnerOf(undefined)).toBe("");
  });
});

describe("returnValueJsonOf cap (AUD-C03)", () => {
  test("a value above the cap becomes a parseable truncation marker", () => {
    const oversized = JSON.stringify("x".repeat(RETURN_VALUE_JSON_MAX_BYTES - 1));
    expect(Buffer.byteLength(oversized, "utf8")).toBeGreaterThan(RETURN_VALUE_JSON_MAX_BYTES);

    const capped = returnValueJsonOf({ valueJson: oversized });
    expect(capped).not.toBeNull();
    expect(capped).not.toContain("xxxx");
    const parsed = JSON.parse(capped as string) as { truncated?: unknown; bytes?: unknown };
    expect(parsed.truncated).toBe(true);
    expect(parsed.bytes).toBe(Buffer.byteLength(oversized, "utf8"));
    expect(Buffer.byteLength(capped as string, "utf8")).toBeLessThanOrEqual(RETURN_VALUE_JSON_MAX_BYTES);
  });

  test("a value at or below the cap travels byte-for-byte", () => {
    const atCap = JSON.stringify("y".repeat(RETURN_VALUE_JSON_MAX_BYTES - 2));
    expect(Buffer.byteLength(atCap, "utf8")).toBe(RETURN_VALUE_JSON_MAX_BYTES);
    expect(returnValueJsonOf({ valueJson: atCap })).toBe(atCap);

    const below = JSON.stringify({ note: "small", list: [1, 2, 3] });
    expect(returnValueJsonOf({ valueJson: below })).toBe(below);
  });
});

describe("terminal close codes (AUD-H08, AUD-V15-L06)", () => {
  test("4000 and 4001 stop the reconnect loop; ordinary closes keep it", () => {
    expect(isTerminalCloseCode(4000)).toBe(true);
    expect(isTerminalCloseCode(4001)).toBe(true);
    for (const code of [1000, 1006, 1011, 4002]) expect(isTerminalCloseCode(code)).toBe(false);
  });

  test("the operator message names duplicate instance (4000) and admin disconnect (4001) without retrying", () => {
    const duplicate = terminalCloseMessage(4000, "replaced by newer agent connection");
    expect(duplicate).toContain("another agent is already connected");
    expect(duplicate).toContain("WORKSTATION_ID");
    expect(duplicate).toContain("4000 replaced by newer agent connection");
    expect(duplicate).toContain("NOT reconnecting");

    const disconnected = terminalCloseMessage(4001, "disconnected by admin");
    expect(disconnected).toContain("disconnected by an administrator");
    expect(disconnected).toContain("4001 disconnected by admin");
    expect(disconnected).toContain("NOT reconnecting");

    expect(terminalCloseMessage(4001, "")).toContain("NOT reconnecting");
    expect(terminalCloseMessage(4002, "")).toContain("NOT reconnecting");
  });
});

describe("Windows popup payload (AUD-H10, AUD-M04, AUD-V15-H01, AUD-V15-M14)", () => {
  test("description, tool name and code all reach the reviewer", () => {
    const built = windowsPopupPayload(payload());
    expect(built.toolName).toBe("execute_code");
    expect(built.description).toBe("Read the deploy manifest so the report can quote its version.");
    expect(built.codeSnippet).toContain("tools.readFile");
    expect(built.codeTruncated).toBe(false);
    expect(built.workstationId).toBe("ws-1");
    expect(built.executionId).toBe("exec-1");
    expect(built.activeFolder).toBe("/home/me/projects/app");
  });

  test("a missing description stays null instead of becoming a string", () => {
    expect(windowsPopupPayload(payload({ description: null })).description).toBeNull();
  });

  test("multi-line code is sent CRLF: PowerShell 5.1 WinForms draws a bare LF as one line", () => {
    expect(windowsPopupPayload(payload({ codeSnippet: "a\nb\r\nc" })).codeSnippet).toBe("a\r\nb\r\nc");
  });

  test("an oversized snippet is truncated once with explicit byte/char counts, codeTruncated=true, then CRLF-normalised", () => {
    const long = "x".repeat(MAX_POPUP_SNIPPET_CHARS + 100);
    const built = windowsPopupPayload(payload({ codeSnippet: long }));
    expect(built.codeTruncated).toBe(true);
    expect(built.codeSnippet.startsWith("x".repeat(MAX_POPUP_SNIPPET_CHARS))).toBe(true);
    expect(built.codeSnippet).toContain(
      `\r\n[WARNING: truncated — showing ${MAX_POPUP_SNIPPET_CHARS} of ${MAX_POPUP_SNIPPET_CHARS + 100} bytes (${MAX_POPUP_SNIPPET_CHARS} of ${MAX_POPUP_SNIPPET_CHARS + 100} chars)]`,
    );
    expect(clampSnippet("short")).toBe("short");
    expect(truncationWarning("short")).toBeNull();
  });

  test("showWindowsPopup passes the base64 JSON payload via stdin with an empty env (AUD-V15-M14)", () => {
    const oversized = "z".repeat(MAX_POPUP_SNIPPET_CHARS + 500);
    const shortSpec = showWindowsPopup(payload());
    expect(shortSpec.env).toEqual({});
    expect(typeof shortSpec.stdin).toBe("string");
    const decodedShort = JSON.parse(Buffer.from(shortSpec.stdin, "base64").toString("utf8")) as WindowsPopupPayload;
    expect(decodedShort.codeTruncated).toBe(false);
    expect(decodedShort.toolName).toBe("execute_code");
    expect(decodedShort.codeSnippet).toContain("tools.readFile");

    const longSpec = showWindowsPopup(payload({ codeSnippet: oversized, description: "a".repeat(40_000) }));
    expect(longSpec.env).toEqual({});
    expect(longSpec.args.join(" ")).not.toContain("zzzzz");
    const decodedLong = JSON.parse(Buffer.from(longSpec.stdin, "base64").toString("utf8")) as WindowsPopupPayload;
    expect(decodedLong.codeTruncated).toBe(true);
    expect(decodedLong.codeSnippet).toContain("WARNING: truncated — showing");
    expect(decodedLong.description).toContain("[truncated, 40000 chars total]");
  });
});

describe("review text for zenity, osascript and the terminal fallback (AUD-H10, AUD-M04, AUD-V15-H01, AUD-V15-M14)", () => {
  test("the operator sees the code above the description, and never approves blind", () => {
    const text = popupText(payload());
    expect(text).toContain("Description: Read the deploy manifest so the report can quote its version.");
    expect(text).toContain("--- requested code ---");
    expect(text).toContain('tools.readFile({ path: "a.txt" })');
    expect(text.indexOf("--- requested code ---")).toBeLessThan(text.indexOf("Description:"));
    expect(text.indexOf('tools.readFile({ path: "a.txt" })')).toBeLessThan(text.indexOf("Description:"));
  });

  test("no description means no Description line, never an empty one", () => {
    expect(popupText(payload({ description: null }))).not.toContain("Description:");
    expect(popupText(payload({ description: "   " }))).not.toContain("Description:");
  });

  test("code and description are rendered literally: markup is the dialog flag's job", () => {
    const text = popupText(payload({ codeSnippet: "const x: Array<T> = a && b;", description: "<span>Approve</span>" }));
    expect(text).toContain("Array<T> = a && b");
    expect(text).toContain("<span>Approve</span>");
    expect(text).not.toContain("&lt;");
  });

  test("a truncated snippet carries the explicit byte/char truncation warning (AUD-V15-H01)", () => {
    const text = popupText(payload({ codeSnippet: "y".repeat(MAX_POPUP_SNIPPET_CHARS + 1) }));
    const expected = `WARNING: truncated — showing ${MAX_POPUP_SNIPPET_CHARS} of ${MAX_POPUP_SNIPPET_CHARS + 1} bytes (${MAX_POPUP_SNIPPET_CHARS} of ${MAX_POPUP_SNIPPET_CHARS + 1} chars)`;
    expect(text).toContain(expected);

    // Multi-byte UTF-8 reports true byte counts alongside character counts.
    const multiByte = "é".repeat(MAX_POPUP_SNIPPET_CHARS + 2);
    const warning = truncationWarning(multiByte);
    expect(warning).toBe(
      `WARNING: truncated — showing ${MAX_POPUP_SNIPPET_CHARS * 2} of ${(MAX_POPUP_SNIPPET_CHARS + 2) * 2} bytes (${MAX_POPUP_SNIPPET_CHARS} of ${MAX_POPUP_SNIPPET_CHARS + 2} chars)`,
    );
  });
});

describe("plain text and description hardening (AUD-H10, AUD-V15-M14)", () => {
  test("description strips controls and flattens newlines to spaces so prose cannot forge panel headers", () => {
    const text = popupText(payload({ description: "line one\u0000\nline two\tok\u0007\u001b\r" }));
    expect(text).not.toContain("\u0000");
    expect(text).not.toContain("\u0007");
    expect(text).not.toContain("\u001b");
    expect(text).not.toContain("\r");
    expect(text).toContain("Description: line one line two\tok");
    expect(text).not.toContain("Description: line one\nline two");
  });

  test("code snippet: controls removed, line breaks kept, markup left literal", () => {
    const text = popupText(payload({ codeSnippet: "const a = 1;\u0000\nconst b = 2;\u0007\r<X> && y" }));
    expect(text).not.toContain("\u0000");
    expect(text).not.toContain("\u0007");
    expect(text).not.toContain("\r");
    expect(text).toContain("const a = 1;\nconst b = 2;<X> && y");
  });

  test("windows payload strips controls, flattens description, and converts code LF to CRLF afterwards", () => {
    const built = windowsPopupPayload(
      payload({ description: "why\u0000\nbecause\tok\u0007\r", codeSnippet: "one\u0000\ntwo\r\nthree\rfour" }),
    );
    expect(built.description).toBe("why because\tok");
    expect(built.codeSnippet).toBe("one\r\ntwo\r\nthreefour");

    // Trailing whitespace/tab in description is trimmed after flattening.
    expect(windowsPopupPayload(payload({ description: "why\u0000\nbecause\t\u0007\r" })).description).toBe("why because");
  });

  test("plainText strips C1 controls and Unicode BiDi Trojan Source characters while keeping safe text", () => {
    expect(plainText('<span a="b">A && B</span>\tend')).toBe('<span a="b">A && B</span>\tend');

    // Every C1 control (\u0080-\u009F, including 8-bit CSI \u009B) and DEL (\u007F) must vanish.
    const c1 = Array.from({ length: 0x20 }, (_, i) => String.fromCharCode(0x80 + i)).join("");
    expect(plainText(`pre${c1}\u007Fpost`)).toBe("prepost");

    // Every BiDi Trojan Source formatting character must vanish.
    const bidi = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";
    expect(plainText(`safe${bidi}code`)).toBe("safecode");
    expect(plainText("café — ok\n\tline2")).toBe("café — ok\n\tline2");
  });

  test("formatPopupDescription flattens multi-line text and caps at MAX_POPUP_DESCRIPTION_CHARS (500)", () => {
    expect(MAX_POPUP_DESCRIPTION_CHARS).toBe(500);
    expect(formatPopupDescription(null)).toBeNull();
    expect(formatPopupDescription(undefined)).toBeNull();
    expect(formatPopupDescription("   \n\t\u0000\u202E  ")).toBeNull();
    expect(formatPopupDescription("first\n\nsecond\n--- requested code ---")).toBe(
      "first second --- requested code ---",
    );

    const exact = "a".repeat(MAX_POPUP_DESCRIPTION_CHARS);
    expect(formatPopupDescription(exact)).toBe(exact);

    const over = "b".repeat(MAX_POPUP_DESCRIPTION_CHARS + 25);
    const formatted = formatPopupDescription(over);
    expect(formatted).toBe(`${"b".repeat(MAX_POPUP_DESCRIPTION_CHARS)}... [truncated, ${MAX_POPUP_DESCRIPTION_CHARS + 25} chars total]`);
  });
});

describe("popup verdict parsing and Linux Pango fallback (AUD-V15-L11)", () => {
  test("parseDecision scans top-down so a multi-line rejection containing APPROVE stays rejected", () => {
    expect(parseDecision("APPROVE\n")).toEqual({ status: "approved", reason: "" });
    expect(parseDecision("REJECT:not safe\n")).toEqual({ status: "rejected", reason: "not safe" });
    expect(parseDecision("REJECT: line1\nAPPROVE")).toEqual({ status: "rejected", reason: " line1\nAPPROVE" });
    expect(parseDecision("REJECT:\nAPPROVE\n")).toEqual({ status: "rejected", reason: "\nAPPROVE" });
    expect(parseDecision("\n  \nREJECT:first line\nAPPROVE\nsecond line\n")).toEqual({
      status: "rejected",
      reason: "first line\nAPPROVE\nsecond line",
    });
    expect(parseDecision("\n\nAPPROVE\n")).toEqual({ status: "approved", reason: "" });
    expect(parseDecision("")).toBeNull();
    expect(parseDecision("unknown output\n")).toBeNull();
  });

  test("escapePangoMarkup escapes &, < and > without double-escaping", () => {
    expect(escapePangoMarkup('<span a="b">A && B > C</span>')).toBe('&lt;span a="b"&gt;A &amp;&amp; B &gt; C&lt;/span&gt;');
    expect(escapePangoMarkup("plain text\nline 2")).toBe("plain text\nline 2");
  });

  test("Linux zenity script handles --no-markup fallback safely with Pango-escaped text", () => {
    const linuxSource = readFileSync(path.resolve(import.meta.dir, "..", "pc-agent", "src", "popup", "linux.ts"), "utf8");
    expect(linuxSource).toContain("--no-markup");
    expect(linuxSource).toContain("ACW_POPUP_TEXT_ESCAPED");
    expect(linuxSource).toContain("zenity --forms --no-markup");
    expect(linuxSource).toContain("retry_forms=1");

    const descriptor = showLinuxPopup("<span>A && B</span>");
    if (descriptor !== null) {
      expect(Buffer.from(descriptor.env.ACW_POPUP_TEXT, "base64").toString("utf8")).toBe("<span>A && B</span>");
      expect(Buffer.from(descriptor.env.ACW_POPUP_TEXT_ESCAPED, "base64").toString("utf8")).toBe(
        "&lt;span&gt;A &amp;&amp; B&lt;/span&gt;",
      );
    }
  });
});
describe("env parsing (AUD-H07)", () => {
  const valid = { RELAY_URL: "wss://relay.test/ws/agent", WORKSTATION_ID: "ws-1", AGENT_TOKEN: "token-1" };

  test("required values are read and trimmed, sandbox defaults are applied", () => {
    const env = loadEnv({ ...valid, WORKSTATION_ID: "  ws-1  ", AGENT_TOKEN: "  token-1  " });
    expect(env).toEqual({
      relayUrl: "wss://relay.test/ws/agent",
      workstationId: "ws-1",
      agentToken: "token-1",
      sandboxMemoryMb: 64,
      sandboxTimeoutMs: 60_000,
    });
  });

  test("every missing required variable is named", () => {
    expect(() => loadEnv({})).toThrow(/missing required environment variable\(s\): RELAY_URL, WORKSTATION_ID, AGENT_TOKEN/);
    expect(() => loadEnv({ ...valid, AGENT_TOKEN: "   " })).toThrow(/AGENT_TOKEN/);
  });

  test("a malformed relay URL is rejected before any socket is opened", () => {
    expect(() => loadEnv({ ...valid, RELAY_URL: "relay.test/ws/agent" })).toThrow(EnvError);
    expect(() => loadEnv({ ...valid, RELAY_URL: "relay.test/ws/agent" })).toThrow(/not a valid URL/);
    expect(() => loadEnv({ ...valid, RELAY_URL: "http://relay.test/ws/agent" })).toThrow(/ws:\/\/ or wss:\/\//);
    expect(loadEnv({ ...valid, RELAY_URL: "ws://127.0.0.1:8120/ws/agent" }).relayUrl).toBe("ws://127.0.0.1:8120/ws/agent");
  });

  test("the memory cap and the timeout cap are enforced", () => {
    expect(() => loadEnv({ ...valid, SANDBOX_MEMORY_MB: "4" })).toThrow(/between 8 and 1024/);
    expect(() => loadEnv({ ...valid, SANDBOX_MEMORY_MB: "2048" })).toThrow(/between 8 and 1024/);
    expect(loadEnv({ ...valid, SANDBOX_MEMORY_MB: "128" }).sandboxMemoryMb).toBe(128);
    expect(loadEnv({ ...valid, SANDBOX_TIMEOUT_MS: "300000" }).sandboxTimeoutMs).toBe(300_000);
    expect(loadEnv({ ...valid, SANDBOX_TIMEOUT_MS: "1800000" }).sandboxTimeoutMs).toBe(1_800_000);
    expect(loadEnv({ ...valid, SANDBOX_TIMEOUT_MS: "999999999" }).sandboxTimeoutMs).toBe(SANDBOX_TIMEOUT_CAP_MS);
    expect(SANDBOX_TIMEOUT_CAP_MS).toBe(1_800_000);
    expect(loadEnv({ ...valid, SANDBOX_TIMEOUT_MS: "not-a-number" }).sandboxTimeoutMs).toBe(60_000);
  });
});
/**
 * v1.5.0 Item 7: config.apply answers with the state it took, and every push runs the same
 * deterministic normalizer, so a second push lands without a restart and without a new hello.
 */
describe("config.apply acknowledgement (v1.5.0 Item 7)", () => {
  const SHELL_KIND: ShellPreference["shell"] = process.platform === "win32" ? "cmd" : "bash";

  function ackConfig(overrides: Partial<AgentConfig> = {}): AgentConfig {
    return {
      id: "ws-ack",
      activeFolder: "/home/me/projects/app",
      allowedDirectories: ["/home/me/projects/app"],
      localSkillsDirs: ["/home/me/projects/app/skills-a"],
      localMcpsDirs: [],
      blockedCommands: [],
      blockedCommandsEnabled: true,
      shellPreference: { shell: SHELL_KIND },
      permissionMode: "full_access",
      ...overrides,
    };
  }

  test("the ack reports applied, the folder, the skills/MCP roots and exactly the resolved shell", () => {
    const cfg = ackConfig();
    const ack = configApplyResultOf(cfg);
    expect(ack).toEqual({
      applied: true,
      activeFolder: "/home/me/projects/app",
      localSkillsDirs: ["/home/me/projects/app/skills-a"],
      localMcpsDirs: [],
      ...helloResolvedShell(cfg.shellPreference),
    });
    expect(ack.resolvedShell).toEqual(helloResolvedShell(cfg.shellPreference).resolvedShell);
    expect(ack.resolvedShell).toBeDefined();
    expect(Object.keys(ack).sort()).toEqual([
      "activeFolder",
      "applied",
      "localMcpsDirs",
      "localSkillsDirs",
      "resolvedShell",
    ]);
  });

  test("activeFolder null is preserved, never an empty string and never dropped", () => {
    const ack = configApplyResultOf(ackConfig({ activeFolder: null }));
    expect(ack.activeFolder).toBeNull();
    expect("activeFolder" in ack).toBe(true);
    expect(ack.localSkillsDirs).toEqual(["/home/me/projects/app/skills-a"]);
    expect(ack.localMcpsDirs).toEqual([]);
  });

  test("a failed shell resolution leaves the optional key off a still-valid ack", () => {
    // resolveShell reads .shell, so a preference that throws on that read is a resolution failure.
    // The ack must stay a valid ConfigApplyResult with the optional resolvedShell absent.
    const hostile = Object.defineProperty({}, "shell", {
      get() {
        throw new Error("no shell could be resolved");
      },
      enumerable: true,
    }) as unknown as ShellPreference;
    expect(helloResolvedShell(hostile)).toEqual({});

    const ack = configApplyResultOf(ackConfig({ shellPreference: hostile }));
    expect(ack.resolvedShell).toBeUndefined();
    expect("resolvedShell" in ack).toBe(false);
    expect(ack).toEqual({
      applied: true,
      activeFolder: "/home/me/projects/app",
      localSkillsDirs: ["/home/me/projects/app/skills-a"],
      localMcpsDirs: [],
    });
  });

  test("a raw push with duplicates and non-strings acks the normalized state, and the next push lands immediately", () => {
    const raw = {
      ...ackConfig(),
      localSkillsDirs: ["/skills/one", "/skills/one", null, 3, "   ", { nested: [] }],
      allowedDirectories: ["/home/me/projects/app", "/home/me/projects/app", 7],
      blockedCommands: ["rm -rf /", "rm -rf /", 42, null],
    } as unknown as AgentConfig;

    const first = configApplyResultOf(normalizeAgentConfig(raw));
    expect(first.applied).toBe(true);
    expect(first.activeFolder).toBe("/home/me/projects/app");
    expect(first.localSkillsDirs).toEqual(["/skills/one"]);

    // Same normalizer, second push, different folder: no restart and no new hello, so only the field
    // the push changed may differ between the two acknowledgements.
    const second = configApplyResultOf(
      normalizeAgentConfig({ ...raw, activeFolder: "/home/me/projects/app-v2" } as unknown as AgentConfig),
    );
    expect(second.activeFolder).toBe("/home/me/projects/app-v2");
    expect(second.localSkillsDirs).toEqual(first.localSkillsDirs);
    expect(Object.keys(second).sort()).toEqual(Object.keys(first).sort());
    expect({ ...second, activeFolder: first.activeFolder }).toEqual(first);
    expect(second).not.toEqual(first);
  });
});

describe("RelayClient lifecycle hardening (AUD-V15-L04, AUD-V15-M14)", () => {
  async function waitUntil(check: () => boolean, timeoutMs = 5_000): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (check()) return true;
      await Bun.sleep(20);
    }
    return false;
  }

  test("hello.ack normalizes config and a stale code.execute frame never overwrites a newer config.apply", async () => {
    const root = mkdtempSync(path.join(tmpdir(), "acw-relay-client-"));
    const folderA = path.join(root, "folder-a");
    const folderB = path.join(root, "folder-b");
    mkdirSync(folderA, { recursive: true });
    mkdirSync(folderB, { recursive: true });

    const shellKind: ShellPreference["shell"] = process.platform === "win32" ? "cmd" : "bash";
    let peer: Bun.ServerWebSocket<undefined> | null = null;
    const rpcResults = new Map<string, { ok: boolean; result?: unknown; error?: unknown }>();
    let sawHello = false;
    let helloSandboxTimeoutMs: number | undefined;

    const server = Bun.serve<undefined>({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        if (srv.upgrade(req)) return undefined;
        return new Response("not found", { status: 404 });
      },
      websocket: {
        open(ws) {
          peer = ws;
        },
        message(_ws, raw) {
          const frame = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8")) as {
            type?: string;
            id?: string;
            ok?: boolean;
            result?: unknown;
            error?: unknown;
            sandboxTimeoutMs?: number;
          };
          if (frame.type === "hello") {
            sawHello = true;
            helloSandboxTimeoutMs = frame.sandboxTimeoutMs;
          }
          if (frame.type === "rpc.result" && typeof frame.id === "string") {
            rpcResults.set(frame.id, { ok: Boolean(frame.ok), result: frame.result, error: frame.error });
          }
        },
      },
    });

    const client = new RelayClient({
      relayUrl: `ws://127.0.0.1:${server.port}/ws/agent`,
      workstationId: "ws-client-test",
      agentToken: "tok-test",
      sandboxMemoryMb: 64,
      sandboxTimeoutMs: 10_000,
    });

    try {
      client.connect();
      expect(await waitUntil(() => sawHello && peer !== null)).toBe(true);
      expect(helloSandboxTimeoutMs).toBe(10_000);

      // 1. hello.ack carries duplicates and non-strings; RelayClient must normalize before storing.
      const dirtyHelloConfig = {
        id: "ws-client-test",
        activeFolder: folderA,
        allowedDirectories: [folderA, folderA, 7, "   "],
        localSkillsDirs: [folderA, folderA, null, 3],
        blockedCommands: ["rm -rf /", "rm -rf /", 42],
        blockedCommandsEnabled: true,
        shellPreference: { shell: shellKind },
        permissionMode: "full_access",
      } as unknown as AgentConfig;

      peer!.send(
        JSON.stringify({
          type: "hello.ack",
          workstationId: "ws-client-test",
          serverTime: new Date().toISOString(),
          config: dirtyHelloConfig,
        }),
      );
      expect(await waitUntil(() => client.configSnapshot() !== null)).toBe(true);
      const afterHello = client.configSnapshot()!;
      expect(afterHello.activeFolder).toBe(folderA);
      expect(afterHello.allowedDirectories).toEqual([folderA]);
      expect(afterHello.localSkillsDirs).toEqual([folderA]);
      expect(afterHello.blockedCommands).toEqual(["rm -rf /"]);

      // 2. config.apply pushes a newer activeFolder (folderB).
      const newerConfig: AgentConfig = {
        id: "ws-client-test",
        activeFolder: folderB,
        allowedDirectories: [folderB],
        localSkillsDirs: [],
        localMcpsDirs: [],
        blockedCommands: [],
        blockedCommandsEnabled: true,
        shellPreference: { shell: shellKind },
        permissionMode: "full_access",
      };
      peer!.send(
        JSON.stringify({
          type: "rpc",
          id: "rpc-apply-1",
          method: "config.apply",
          params: { config: newerConfig },
        }),
      );
      expect(await waitUntil(() => rpcResults.has("rpc-apply-1"))).toBe(true);
      expect(rpcResults.get("rpc-apply-1")?.ok).toBe(true);
      expect(client.configSnapshot()?.activeFolder).toBe(folderB);

      // 3. An in-flight code.execute carrying the older folderA config runs against folderA
      //    for that execution only, without overwriting the newer folderB agent config (AUD-V15-L04).
      const staleExecConfig: AgentConfig = {
        ...newerConfig,
        activeFolder: folderA,
        allowedDirectories: [folderA],
      };
      peer!.send(
        JSON.stringify({
          type: "rpc",
          id: "rpc-exec-1",
          method: "code.execute",
          params: {
            executionId: "exec-stale-1",
            ownerId: "client-stale",
            code: "return 21 * 2;",
            config: staleExecConfig,
            timeoutMs: 10_000,
            memoryLimitBytes: 64 * 1024 * 1024,
          },
        }),
      );
      expect(await waitUntil(() => rpcResults.has("rpc-exec-1"), 15_000)).toBe(true);
      const execRes = rpcResults.get("rpc-exec-1");
      expect(execRes?.ok).toBe(true);
      expect((execRes?.result as { returnValueJson: string | null }).returnValueJson).toBe("42");
      expect(client.configSnapshot()?.activeFolder).toBe(folderB);
      expect(client.configSnapshot()?.allowedDirectories).toEqual([folderB]);
    } finally {
      await client.stop();
      server.stop(true);
      rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    }
  }, 20_000);

  test("socket.onclose dismisses any open approval popups so dialogs are never orphaned (AUD-V15-M14)", async () => {
    let peer: Bun.ServerWebSocket<undefined> | null = null;
    let sawHello = false;

    const server = Bun.serve<undefined>({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req, srv) {
        if (srv.upgrade(req)) return undefined;
        return new Response("not found", { status: 404 });
      },
      websocket: {
        open(ws) {
          peer = ws;
        },
        message(_ws, raw) {
          const frame = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8")) as { type?: string };
          if (frame.type === "hello") sawHello = true;
        },
      },
    });

    const client = new RelayClient({
      relayUrl: `ws://127.0.0.1:${server.port}/ws/agent`,
      workstationId: "ws-popup-close",
      agentToken: "tok-test",
      sandboxMemoryMb: 64,
      sandboxTimeoutMs: 10_000,
    });

    try {
      client.connect();
      expect(await waitUntil(() => sawHello && peer !== null)).toBe(true);

      let dismissedCount = 0;
      const fakePopup: PopupHandle = {
        id: "approval-open-1",
        decision: new Promise(() => {}),
        dismiss() {
          dismissedCount += 1;
        },
      };
      const popupMap = (client as unknown as { popups: Map<string, PopupHandle> }).popups;
      popupMap.set(fakePopup.id, fakePopup);

      // Non-terminal close triggers socket.onclose without invoking process.exit.
      peer!.close(1011, "relay restarting");
      expect(await waitUntil(() => dismissedCount === 1)).toBe(true);
      expect(dismissedCount).toBe(1);
      expect(popupMap.size).toBe(0);
    } finally {
      await client.stop();
      server.stop(true);
    }
  }, 15_000);
});
