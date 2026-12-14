/**
 * v2.0.0 Admin Console UI & Accessibility Contract Tests:
 *  - Zero em-dash (\u2014) typography gate across index.html and admin-web/src/** (R-02)
 *  - CSP hygiene gate on index.html (no inline <script>, no external Google Fonts)
 *  - Mathematical WCAG 2.1 AA contrast verification for Light & Dark palettes in index.css (R-25, R-34)
 *  - tailwind-merge class conflict resolution in cx(inputCls, "w-20")
 *  - Confidence percentage input & AI review policy preset helper contracts
 */
import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { normalizeAiReviewPolicy, SANDBOX_TOOL_NAMES } from "@ai-chat-workstation/shared";
import {
  POLICY_PRESETS,
  clonePolicyPreset,
  commitConfidenceInput,
  formatConfidencePercent,
  parseConfidenceInput,
} from "../packages/admin-web/src/helpers.ts";
import { cx, inputCls } from "../packages/admin-web/src/ui.tsx";

const REPO_ROOT = path.resolve(import.meta.dir, "..");
const ADMIN_WEB_DIR = path.join(REPO_ROOT, "packages", "admin-web");
const ADMIN_WEB_INDEX = path.join(ADMIN_WEB_DIR, "index.html");
const ADMIN_WEB_SRC = path.join(ADMIN_WEB_DIR, "src");
const ADMIN_WEB_CSS = path.join(ADMIN_WEB_SRC, "index.css");

function collectAdminWebFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectAdminWebFiles(full));
    } else if (entry.isFile() && /\.(ts|tsx|css)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractCssBlock(css: string, selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(`${escaped}\\s*\\{([\\s\\S]*?)\\}`, "m").exec(css);
  if (!match) throw new Error(`CSS block not found for selector: ${selector}`);
  return match[1];
}

function parseHexTokens(block: string): Map<string, string> {
  const tokens = new Map<string, string>();
  const re = /(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(block)) !== null) {
    tokens.set(match[1], match[2].toLowerCase());
  }
  return tokens;
}

function hexToRgb(hex: string): [number, number, number] {
  const clean = hex.replace(/^#/, "");
  return [
    Number.parseInt(clean.slice(0, 2), 16),
    Number.parseInt(clean.slice(2, 4), 16),
    Number.parseInt(clean.slice(4, 6), 16),
  ];
}

function linearizeChannel(channel8Bit: number): number {
  const srgb = channel8Bit / 255;
  return srgb <= 0.04045 ? srgb / 12.92 : Math.pow((srgb + 0.055) / 1.055, 2.4);
}

function relativeLuminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex);
  return 0.2126 * linearizeChannel(r) + 0.7152 * linearizeChannel(g) + 0.0722 * linearizeChannel(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

/* ------------------------------------------------------------------------------------------------
 * 1. Typography & CSP Hygiene Gates
 * ---------------------------------------------------------------------------------------------- */

describe("admin-web typography, vendor neutrality, antislop, and CSP hygiene gates (R-02, R-15, R-16)", () => {
  test("zero em-dash (U+2014) and zero en-dash (U+2013) occurrences across index.html and admin-web/src/**", () => {
    const files = [ADMIN_WEB_INDEX, ...collectAdminWebFiles(ADMIN_WEB_SRC)];
    expect(files.length).toBeGreaterThan(5);

    const hits: Array<{ file: string; line: number; preview: string }> = [];
    for (const file of files) {
      const lines = readFileSync(file, "utf8").split(/\r?\n/);
      const rel = path.relative(REPO_ROOT, file).replace(/\\/g, "/");
      for (let i = 0; i < lines.length; i += 1) {
        if (lines[i].includes("\u2014") || lines[i].includes("\u2013")) {
          hits.push({ file: rel, line: i + 1, preview: lines[i].trim().slice(0, 120) });
        }
      }
    }
    expect(hits).toEqual([]);
  });

  test("zero third-party vendor lock-in strings across index.html and admin-web/src/**", () => {
    const files = [ADMIN_WEB_INDEX, ...collectAdminWebFiles(ADMIN_WEB_SRC)];
    const vendorPattern = new RegExp("sumo" + "pod", "i");
    const hits: string[] = [];
    for (const file of files) {
      const content = readFileSync(file, "utf8");
      if (vendorPattern.test(content)) {
        hits.push(path.relative(REPO_ROOT, file).replace(/\\/g, "/"));
      }
    }
    expect(hits).toEqual([]);
  });

  test("Landing.tsx contains zero banned AI buzzwords (R-16), zero generic CTAs (R-15), zero raw hex colors, and lists all 19 real sandbox tools", () => {
    const landingSrc = readFileSync(path.join(ADMIN_WEB_SRC, "Landing.tsx"), "utf8");

    const bannedBuzzwords = [
      /\bunlock\b/i,
      /\belevate\b/i,
      /\bempower\b/i,
      /\bdelve\b/i,
      /\bshowcase\b/i,
      /\btestament\b/i,
      /\bgame[- ]changer\b/i,
      /\bnext[- ]level\b/i,
      /\bseamless\b/i,
      /\bcutting[- ]edge\b/i,
      /\brevolutionary\b/i,
      /\bsupercharge\b/i,
      /\bstreamline\b/i,
      /\beffortless\b/i,
      /\bsynergy\b/i,
    ];
    for (const pattern of bannedBuzzwords) {
      expect(landingSrc).not.toMatch(pattern);
    }

    const genericCtas = [
      /\bGet Started\b/i,
      /\bLearn More\b/i,
      /\bTry Now\b/i,
      /\bExplore Now\b/i,
      /\bStart Now\b/i,
    ];
    for (const pattern of genericCtas) {
      expect(landingSrc).not.toMatch(pattern);
    }

    // Strict adherence to Control Bench CSS tokens (no raw inline hex colors in Landing.tsx).
    expect(landingSrc).not.toMatch(/#[0-9a-fA-F]{6}\b/);

    // All 19 sandbox tools from packages/shared/src/sandbox-tools.ts appear verbatim.
    expect(SANDBOX_TOOL_NAMES).toHaveLength(19);
    for (const tool of SANDBOX_TOOL_NAMES) {
      expect(landingSrc).toContain(`"${tool}"`);
    }
  });

  test("index.html contains no inline <script> blocks and no external Google Fonts links", () => {
    const html = readFileSync(ADMIN_WEB_INDEX, "utf8");

    // No external Google Fonts stylesheet or preconnect links.
    expect(html).not.toMatch(/fonts\.googleapis\.com/i);
    expect(html).not.toMatch(/fonts\.gstatic\.com/i);

    // Every <script> tag must have a src attribute and an empty inline body.
    const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    expect(scriptTags.length).toBeGreaterThan(0);
    for (const [, attrs, body] of scriptTags) {
      expect(attrs).toMatch(/\bsrc\s*=\s*["'][^"']+["']/i);
      expect(body.trim()).toBe("");
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * 2. WCAG 2.1 AA Mathematical Contrast Verification (R-25, R-34)
 * ---------------------------------------------------------------------------------------------- */

describe("WCAG 2.1 AA contrast verification for Light and Dark palettes (R-25, R-34)", () => {
  const css = readFileSync(ADMIN_WEB_CSS, "utf8");
  const themes: Array<{ name: string; tokens: Map<string, string> }> = [
    { name: "light (:root)", tokens: parseHexTokens(extractCssBlock(css, ":root")) },
    { name: "dark ([data-theme=\"dark\"])", tokens: parseHexTokens(extractCssBlock(css, '[data-theme="dark"]')) },
  ];

  const TEXT_TOKENS = ["--text", "--text-secondary", "--muted", "--accent", "--ok", "--warn", "--danger"] as const;
  const SURFACE_TOKENS = ["--bg", "--surface", "--surface-elevated", "--surface-subtle"] as const;

  const SOLID_BUTTON_PAIRS: ReadonlyArray<readonly [string, string]> = [
    ["--accent-fg", "--accent"],
    ["--accent-fg", "--accent-hover"],
    ["--ok-fg", "--ok-fill"],
    ["--ok-fg", "--ok-fill-hover"],
    ["--danger-fg", "--danger-fill"],
    ["--danger-fg", "--danger-fill-hover"],
  ];

  const TINTED_STATUS_PAIRS: ReadonlyArray<readonly [string, string]> = [
    ["--ok", "--ok-bg"],
    ["--warn", "--warn-bg"],
    ["--danger", "--danger-bg"],
    ["--accent", "--accent-subtle"],
  ];

  const UI_BOUNDARY_PAIRS: ReadonlyArray<readonly [string, string]> = [
    ["--border-strong", "--bg"],
    ["--border-strong", "--surface"],
    ["--focus-ring", "--bg"],
    ["--focus-ring", "--surface"],
  ];

  function requireHex(tokens: Map<string, string>, name: string, themeName: string): string {
    const value = tokens.get(name);
    if (!value) throw new Error(`missing hex token ${name} in ${themeName}`);
    return value;
  }

  test("all text pairs meet >= 4.5:1 WCAG AA contrast in both Light and Dark themes", () => {
    const failures: string[] = [];

    for (const theme of themes) {
      const pairs: Array<[string, string]> = [];
      for (const fg of TEXT_TOKENS) {
        for (const bg of SURFACE_TOKENS) {
          pairs.push([fg, bg]);
        }
      }
      for (const [fg, bg] of [...SOLID_BUTTON_PAIRS, ...TINTED_STATUS_PAIRS]) {
        pairs.push([fg, bg]);
      }

      for (const [fgName, bgName] of pairs) {
        const fg = requireHex(theme.tokens, fgName, theme.name);
        const bg = requireHex(theme.tokens, bgName, theme.name);
        const ratio = contrastRatio(fg, bg);
        if (ratio < 4.5) {
          failures.push(`${theme.name}: ${fgName} (${fg}) on ${bgName} (${bg}) = ${ratio.toFixed(2)}:1 (< 4.5:1)`);
        }
      }
    }

    expect(failures).toEqual([]);
  });

  test("all UI boundary and focus ring pairs meet >= 3.0:1 WCAG AA contrast in both Light and Dark themes", () => {
    const failures: string[] = [];

    for (const theme of themes) {
      for (const [fgName, bgName] of UI_BOUNDARY_PAIRS) {
        const fg = requireHex(theme.tokens, fgName, theme.name);
        const bg = requireHex(theme.tokens, bgName, theme.name);
        const ratio = contrastRatio(fg, bg);
        if (ratio < 3.0) {
          failures.push(`${theme.name}: ${fgName} (${fg}) on ${bgName} (${bg}) = ${ratio.toFixed(2)}:1 (< 3.0:1)`);
        }
      }
    }

    expect(failures).toEqual([]);
  });

  test("Blocked commands switch OFF track, border, and thumb meet >= 3.0:1 WCAG 2.1 SC 1.4.11 contrast in both Light and Dark themes (AUD-V20-L15)", () => {
    // Bind directly to WorkstationConfig.tsx so a future styling regression cannot drift from the CSS tokens tested here.
    const wsConfigSource = readFileSync(path.join(ADMIN_WEB_SRC, "WorkstationConfig.tsx"), "utf8");
    expect(wsConfigSource).toContain('id="ws-blocked-enabled"');
    const toggleComponentStart = wsConfigSource.indexOf("function SecurityToggleRow(");
    expect(toggleComponentStart).toBeGreaterThan(-1);
    const switchSnippet = wsConfigSource.slice(toggleComponentStart, toggleComponentStart + 1800);
    expect(switchSnippet).toContain('role="switch"');
    expect(switchSnippet).toContain("border-muted bg-border-strong");
    expect(switchSnippet).toContain("bg-surface-elevated");
    expect(switchSnippet).toContain("border-ok-border bg-ok-fill");
    expect(switchSnippet).toContain("bg-ok-fg");

    // Non-text UI component pairs (WCAG 2.1 SC 1.4.11 >= 3.0:1):
    // - OFF track (--border-strong) against both its parent container (--code-bg) and card (--surface)
    // - OFF border (--muted) against --code-bg and --surface
    // - OFF thumb (--surface-elevated) against OFF track (--border-strong)
    // - ON track (--ok-fill) against --code-bg and --surface, plus ON thumb (--ok-fg) against ON track (--ok-fill)
    const switchPairs: ReadonlyArray<readonly [string, string, string]> = [
      ["OFF track vs --code-bg", "--border-strong", "--code-bg"],
      ["OFF track vs --surface", "--border-strong", "--surface"],
      ["OFF border vs --code-bg", "--muted", "--code-bg"],
      ["OFF border vs --surface", "--muted", "--surface"],
      ["OFF thumb vs OFF track", "--surface-elevated", "--border-strong"],
      ["ON track vs --code-bg", "--ok-fill", "--code-bg"],
      ["ON track vs --surface", "--ok-fill", "--surface"],
      ["ON thumb vs ON track", "--ok-fg", "--ok-fill"],
    ];

    const failures: string[] = [];
    for (const theme of themes) {
      for (const [label, fgName, bgName] of switchPairs) {
        const fg = requireHex(theme.tokens, fgName, theme.name);
        const bg = requireHex(theme.tokens, bgName, theme.name);
        const ratio = contrastRatio(fg, bg);
        if (ratio < 3.0) {
          failures.push(`${theme.name} [${label}]: ${fgName} (${fg}) on ${bgName} (${bg}) = ${ratio.toFixed(2)}:1 (< 3.0:1)`);
        }
      }
    }
    expect(failures).toEqual([]);
  });
});

/* ------------------------------------------------------------------------------------------------
 * 3. tailwind-merge & Helper Contracts
 * ---------------------------------------------------------------------------------------------- */

describe("admin-web cx(tailwind-merge) and AI policy / confidence input helpers", () => {
  test("cx(inputCls, 'w-20') replaces w-full with w-20 cleanly", () => {
    expect(inputCls.split(/\s+/)).toContain("w-full");
    const merged = cx(inputCls, "w-20");
    const classes = merged.split(/\s+/);
    expect(classes).toContain("w-20");
    expect(classes).not.toContain("w-full");
  });

  test("parseConfidenceInput, commitConfidenceInput, and formatConfidencePercent handle clearing, partial digits and clamping", () => {
    // Clearing / backspacing produces empty draft and null probability without throwing.
    expect(parseConfidenceInput("")).toEqual({ draft: "", probability: null });
    expect(parseConfidenceInput("   ")).toEqual({ draft: "", probability: null });

    // Partial or out-of-range typing preserves digits in draft while keeping probability null until valid.
    expect(parseConfidenceInput("8")).toEqual({ draft: "8", probability: null });
    expect(parseConfidenceInput("59")).toEqual({ draft: "59", probability: null });
    expect(parseConfidenceInput("100")).toEqual({ draft: "100", probability: null });

    // Valid integer inside 60..99 returns numeric probability.
    expect(parseConfidenceInput("60")).toEqual({ draft: "60", probability: 0.6 });
    expect(parseConfidenceInput("85")).toEqual({ draft: "85", probability: 0.85 });
    expect(parseConfidenceInput("99")).toEqual({ draft: "99", probability: 0.99 });
    expect(parseConfidenceInput("85%")).toEqual({ draft: "85", probability: 0.85 });

    // Committing empty input falls back to the stored probability; out-of-range clamps cleanly into 60..99.
    expect(commitConfidenceInput("", 0.85)).toEqual({ draft: "85", probability: 0.85 });
    expect(commitConfidenceInput("abc", 0.75)).toEqual({ draft: "75", probability: 0.75 });
    expect(commitConfidenceInput("10", 0.75)).toEqual({ draft: "60", probability: 0.6 });
    expect(commitConfidenceInput("150", 0.75)).toEqual({ draft: "99", probability: 0.99 });
    expect(commitConfidenceInput("88", 0.6)).toEqual({ draft: "88", probability: 0.88 });

    // Formatting clamps and handles non-finite numbers cleanly.
    expect(formatConfidencePercent(0.6)).toBe("60");
    expect(formatConfidencePercent(0.85)).toBe("85");
    expect(formatConfidencePercent(0.99)).toBe("99");
    expect(formatConfidencePercent(0.1)).toBe("60");
    expect(formatConfidencePercent(1.5)).toBe("99");
    expect(formatConfidencePercent(Number.NaN)).toBe("60");
  });

  test("all POLICY_PRESETS clone cleanly and round-trip identically through shared normalizeAiReviewPolicy", () => {
    expect(POLICY_PRESETS.map((p) => p.id)).toEqual(["balanced", "cautious", "strict_readonly"]);

    for (const preset of POLICY_PRESETS) {
      const normalized = normalizeAiReviewPolicy(preset.policy);
      expect(normalized).toEqual(preset.policy);

      const cloned = clonePolicyPreset(preset.id);
      expect(cloned).toEqual(preset.policy);
      // Mutating a cloned preset must not leak back into POLICY_PRESETS.
      cloned.allowedRules.push("mutated-rule");
      cloned.concernActions.ambiguous_intent =
        cloned.concernActions.ambiguous_intent === "reject" ? "escalate" : "reject";
      expect(preset.policy.allowedRules).not.toContain("mutated-rule");
      expect(clonePolicyPreset(preset.id)).toEqual(preset.policy);
    }
  });
});

/* ------------------------------------------------------------------------------------------------
 * 4. v2.2.0 Flat Equal User Accounts, Self-Registration & Unified Settings UI Contracts
 * ---------------------------------------------------------------------------------------------- */

describe("v2.2.0 flat-user console UI contracts (no Users management, self-registration, unified Settings)", () => {
  test("Users.tsx is deleted and api.ts exposes register() with no /users endpoints", () => {
    expect(existsSync(path.join(ADMIN_WEB_SRC, "Users.tsx"))).toBe(false);

    const apiSrc = readFileSync(path.join(ADMIN_WEB_SRC, "api.ts"), "utf8");
    expect(apiSrc).toContain('"/auth/register"');
    expect(apiSrc).toMatch(/export\s+function\s+register\b/);
    expect(apiSrc).not.toContain('"/users"');
    expect(apiSrc).not.toMatch(/\b(listUsers|createUser|updateUser|deleteUser)\b/);
  });

  test("Login.tsx implements both Sign in (username or email) and Create account (username, email, password, confirm password)", () => {
    const loginSrc = readFileSync(path.join(ADMIN_WEB_SRC, "Login.tsx"), "utf8");
    // Segmented Sign in / Create account tabs
    expect(loginSrc).toContain('id="auth-tab-signin"');
    expect(loginSrc).toContain('id="auth-tab-register"');
    expect(loginSrc).toContain("Username or email");
    // Registration fields: username, email, password, confirm password
    expect(loginSrc).toContain('id="register-username"');
    expect(loginSrc).toContain('id="register-email"');
    expect(loginSrc).toContain('type="email"');
    expect(loginSrc).toContain('id="register-password"');
    expect(loginSrc).toContain('id="register-confirm"');
    expect(loginSrc).toContain('name="confirmPassword"');
    expect(loginSrc).toContain("Passwords do not match.");
    expect(loginSrc).toContain("register({");
    // Handles 409/422/429/503 cleanly
    expect(loginSrc).toContain("username_exists");
    expect(loginSrc).toContain("email_exists");
    expect(loginSrc).toContain("caught.status === 429");
    expect(loginSrc).toContain("caught.status === 503");
  });

  test("App.tsx removes Users navigation, adminOnly gating, and Admin/User role badges", () => {
    const appSrc = readFileSync(path.join(ADMIN_WEB_SRC, "App.tsx"), "utf8");
    expect(appSrc).not.toContain("Users.tsx");
    expect(appSrc).not.toContain("UsersScreen");
    expect(appSrc).not.toContain("adminOnly");
    expect(appSrc).not.toContain("session.role");
    expect(appSrc).not.toContain("userRole=");
    expect(appSrc).not.toMatch(/kind:\s*["']users["']/);
    expect(appSrc).not.toMatch(/session\.role\s*===\s*["']admin["']/);
  });

  test("Settings.tsx renders unified personal Settings with no isAdmin/systemSettings branching or administrator copy", () => {
    const settingsSrc = readFileSync(path.join(ADMIN_WEB_SRC, "Settings.tsx"), "utf8");
    expect(settingsSrc).not.toContain("isAdmin");
    expect(settingsSrc).not.toContain("userRole");
    expect(settingsSrc).not.toContain("systemSettings");
    expect(settingsSrc.toLowerCase()).not.toContain("managed by an administrator");
    expect(settingsSrc.toLowerCase()).not.toContain("contact an administrator");
    // Every user gets personal AI reviewer connection + live probe + clear stored key
    expect(settingsSrc).toContain("testAiReview");
    expect(settingsSrc).toContain("clearApiKey");
    expect(settingsSrc).toContain("view.userSettings");
  });
});

describe("Dedicated Account management UI contracts (v1.1.0)", () => {
  test("Account.tsx provides password change and permanent deletion with final confirmation modal", () => {
    const accountSrc = readFileSync(path.join(ADMIN_WEB_SRC, "Account.tsx"), "utf8");
    expect(accountSrc).toContain("changePassword");
    expect(accountSrc).toContain("deleteAccount");
    expect(accountSrc).toContain("DELETE_ACCOUNT_PHRASE");
    expect(accountSrc).toContain('id="change-password"');
    expect(accountSrc).toContain('id="delete-account"');
    expect(accountSrc).toContain('id="open-delete-account-modal"');
    expect(accountSrc).toContain('id="confirm-delete-account-btn"');
    expect(accountSrc).toContain('id="delete-account-password"');
    expect(accountSrc).toContain('id="delete-account-phrase"');
    expect(accountSrc).toContain('id="delete-account-ack"');
    expect(accountSrc).toContain("Final confirmation: delete your account?");
    expect(accountSrc).toContain("onAccountDeleted()");
    expect(accountSrc).toContain('caught.code === "invalid_password"');
    expect(accountSrc).not.toContain("caught.status === 403");
    expect(accountSrc).toContain("maxLength={64}");
    expect(accountSrc).toContain("min-h-11 min-w-11 sm:min-h-9 sm:min-w-9");
    expect(accountSrc).not.toContain("/privacy");
    expect(accountSrc).not.toContain("onOpenPrivacy");
    expect(accountSrc).not.toContain("\u2014");
    expect(accountSrc).not.toContain("\u2013");

    const apiSrc = readFileSync(path.join(ADMIN_WEB_SRC, "api.ts"), "utf8");
    expect(apiSrc).toContain('"/auth/password"');
    expect(apiSrc).toContain('"/auth/account/delete"');
    expect(apiSrc).toMatch(/export\s+function\s+deleteAccount\b/);
  });

  test("App.tsx wires Account navigation and replaces the old PasswordModal", () => {
    const appSrc = readFileSync(path.join(ADMIN_WEB_SRC, "App.tsx"), "utf8");
    expect(appSrc).toContain('{ kind: "account", label: "Account"');
    expect(appSrc).toContain('route.kind === "account"');
    expect(appSrc).toContain("AccountScreen");
    expect(appSrc).toContain("handleAccountDeleted");
    expect(appSrc).not.toContain("PasswordModal");
  });

  test("WorkstationConfig.tsx renders sticky unsaved-changes reminder bar with Save, Discard, and navigation guards", () => {
    const wsSrc = readFileSync(path.join(ADMIN_WEB_SRC, "WorkstationConfig.tsx"), "utf8");
    expect(wsSrc).toContain('data-unsaved-bar="true"');
    expect(wsSrc).toContain("sticky bottom-4 z-20");
    expect(wsSrc).toContain("You have unsaved configuration changes");
    expect(wsSrc).toContain("Discard");
    expect(wsSrc).toContain("Save changes");
    expect(wsSrc).toContain('<Badge tone="warn">Unsaved</Badge>');
    expect(wsSrc).toContain("Leave with unsaved changes?");
    expect(wsSrc).toContain("beforeunload");
    expect(wsSrc).not.toContain("\u2014");
    expect(wsSrc).not.toContain("\u2013");
  });
});
