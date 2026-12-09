/**
 * Pure-logic coverage for the console fixes. There is no component harness in this repo, so the
 * risky logic lives in helpers.ts and is tested here instead of mounting React.
 */
import { describe, expect, test } from "bun:test";
import {
  AI_REVIEW_CONCERNS,
  AI_REVIEW_POLICY_LIMITS,
  allowedHardConcerns,
  appendRedirectUriPreset,
  applyWorkstationStatus,
  createModalStack,
  DEFAULT_AI_REVIEW_POLICY,
  DEFAULT_MCP_FORM_DRAFT,
  DEFAULT_OAUTH_GRANT_TYPES,
  defaultPolicyDraft,
  describeAiReviewerStatus,
  describeConfigSync,
  describeMcpQuota,
  describeOAuthRevocationNotice,
  describeQuota,
  describeShellStatus,
  findDuplicateSkillPaths,
  folderInScope,
  formDraftToManifest,
  formatResultJson,
  GEMINI_WEB_REDIRECT_URI_PRESET,
  hiddenApprovals,
  isAutomaticShell,
  isMcpManifestFileName,
  isPristineMcpFormDraft,
  manifestToFormDraft,
  MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_BYTES,
  MIN_USERNAME_LENGTH,
  MAX_USERNAME_LENGTH,
  USERNAME_PATTERN,
  normalizeAuthSession,
  normalizeFolderPath,
  normalizePolicyDraft,
  normalizeSkillFilePath,
  OAUTH_GRANT_TYPES,
  oauthClientPayload,
  parseKeyValueLine,
  parseRawMcpManifest,
  reconcilePendingApprovals,
  reconcileSkillDeleteFiles,
  visibleApproval,
} from "../packages/admin-web/src/helpers.ts";
import { DEFAULT_BLOCKED_COMMANDS as CONSOLE_DEFAULT_BLOCKED_COMMANDS } from "../packages/admin-web/src/defaults.ts";
import { DEFAULT_BLOCKED_COMMANDS as SHARED_DEFAULT_BLOCKED_COMMANDS } from "../packages/shared/src/blocked-commands.ts";
import { MIN_PASSWORD_LENGTH as SERVER_MIN_PASSWORD_LENGTH } from "../packages/admin-server/src/secrets.ts";
import type { ApprovalRequest, LiveWorkstation } from "../packages/admin-web/src/types.ts";

function approval(id: string): ApprovalRequest {
  return {
    id,
    executionId: `exec-${id}`,
    workstationId: "ws-1",
    oauthClientId: null,
    toolName: "execute_code",
    codeSnippet: "return 1;",
    description: null,
    activeFolder: "/work",
    status: "pending",
    decidedBy: null,
    decidedVia: null,
    decisionReason: null,
    expiresAt: "2026-01-01T00:02:00.000Z",
    createdAt: "2026-01-01T00:00:00.000Z",
    decidedAt: null,
  };
}

function workstation(id: string, online: boolean): LiveWorkstation {
  return {
    id,
    name: id,
    hostname: "pc",
    osPlatform: "linux",
    arch: "x64",
    agentVersion: null,
    status: online ? "online" : "offline",
    lastSeenAt: "2026-01-01T00:00:00.000Z",
    activeFolder: null,
    allowedDirectories: [],
    localSkillsDirs: [],
    blockedCommands: [],
    blockedCommandsEnabled: true,
    shellPreference: { shell: "bash" },
    permissionMode: "request_review",
    fullAccessAcknowledgedAt: null,
    isDefault: false,
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    online,
  };
}

describe("folderInScope (AUD-L05)", () => {
  test("accepts a folder inside an allowed directory", () => {
    expect(folderInScope("/home/me/project/app", ["/home/me/project"])).toBe(true);
    expect(folderInScope("/home/me/project", ["/home/me/project"])).toBe(true);
  });

  test("rejects a sibling that only shares a prefix", () => {
    expect(folderInScope("/home/me/project-old", ["/home/me/project"])).toBe(false);
    expect(folderInScope("/home/me", ["/home/me/project"])).toBe(false);
  });

  test("treats the filesystem root as containing everything below it", () => {
    expect(folderInScope("/home/me", ["/"])).toBe(true);
    expect(folderInScope("/home/me", ["/"])).toBe(true);
    expect(folderInScope("C:\\Users\\me", ["C:\\"])).toBe(true);
    expect(folderInScope("/home/me", [])).toBe(false);
  });

  test("normalises mixed separators and trailing slashes", () => {
    expect(folderInScope("c:/Users/Me/Project/src", ["C:\\Users\\Me\\Project\\"])).toBe(true);
    expect(folderInScope("C:\\Users\\Me\\Project\\src", ["C:/Users/Me/Project"])).toBe(true);
    expect(folderInScope("/home/me/project/", ["/home/me/project"])).toBe(true);
  });

  test("ignores empty entries instead of granting everything", () => {
    expect(folderInScope("/anywhere", ["", "   "])).toBe(false);
    expect(folderInScope("", [])).toBe(true);
  });

  test("normalizeFolderPath is the single comparator shape", () => {
    expect(normalizeFolderPath(" C:\\Users\\Me\\ ")).toBe("c:/users/me");
    expect(normalizeFolderPath("/")).toBe("");
  });
});

describe("applyWorkstationStatus (AUD-H04)", () => {
  const payload = { workstationId: "ws-1", status: "offline", lastSeenAt: "2026-01-01T01:00:00.000Z" } as const;

  test("matches on workstationId and derives online from status", () => {
    const updated = applyWorkstationStatus([workstation("ws-1", true), workstation("ws-2", false)], payload);
    expect(updated?.[0]?.online).toBe(false);
    expect(updated?.[0]?.status).toBe("offline");
    expect(updated?.[0]?.lastSeenAt).toBe(payload.lastSeenAt);
    expect(updated?.[1]?.online).toBe(false);
  });

  test("brings a workstation back online", () => {
    const updated = applyWorkstationStatus([workstation("ws-1", false)], {
      workstationId: "ws-1",
      status: "online",
      lastSeenAt: payload.lastSeenAt,
    });
    expect(updated?.[0]?.online).toBe(true);
    expect(updated?.[0]?.status).toBe("online");
  });

  test("leaves unknown workstations and the loading state alone", () => {
    const list = [workstation("ws-2", false)];
    expect(applyWorkstationStatus(list, payload)?.[0]?.online).toBe(false);
    expect(applyWorkstationStatus(null, payload)).toBeNull();
  });
});

describe("reconcilePendingApprovals (AUD-M01)", () => {
  test("drops approvals the server no longer returns", () => {
    const result = reconcilePendingApprovals([approval("a"), approval("b")], [approval("b")]);
    expect(result.map((item) => item.id)).toEqual(["b"]);
  });

  test("keeps queue order and appends newly seen approvals", () => {
    const result = reconcilePendingApprovals([approval("a"), approval("b")], [approval("b"), approval("c")]);
    expect(result.map((item) => item.id)).toEqual(["b", "c"]);
  });

  test("is idempotent", () => {
    const once = reconcilePendingApprovals([], [approval("a"), approval("b")]);
    expect(reconcilePendingApprovals(once, [approval("a"), approval("b")]).map((item) => item.id)).toEqual([
      "a",
      "b",
    ]);
  });
});

describe("deferred approvals (AUD-M01)", () => {
  const queue = [approval("a"), approval("b")];
  const dismissed = new Set(["a"]);

  test("the modal shows the first approval that was not deferred", () => {
    expect(visibleApproval(queue, dismissed)?.id).toBe("b");
    expect(visibleApproval(queue, new Set(["a", "b"]))).toBeNull();
  });

  test("the banner counts deferred approvals that are still pending", () => {
    expect(hiddenApprovals(queue, dismissed).map((item) => item.id)).toEqual(["a"]);
  });
});

describe("oauthClientPayload (AUD-C08)", () => {
  const form = {
    name: "  gemini-web ",
    description: "",
    redirectUris: "https://gemini.example.com/cb\n\nhttp://localhost:3000/cb",
    scopes: "mcp, offline_access",
    isActive: true,
  };

  test("an empty description is sent as null, never as an empty string", () => {
    const payload = oauthClientPayload(form);
    expect(payload.description).toBeNull();
    expect(payload.name).toBe("gemini-web");
  });

  test("isActive is forwarded in both directions", () => {
    expect(oauthClientPayload({ ...form, isActive: false }).isActive).toBe(false);
    expect(oauthClientPayload(form).isActive).toBe(true);
  });

  test("redirect URIs and scopes are trimmed lists without blanks", () => {
    const payload = oauthClientPayload(form);
    expect(payload.redirectUris).toEqual([
      "https://gemini.example.com/cb",
      "http://localhost:3000/cb",
    ]);
    expect(payload.scopes).toEqual(["mcp", "offline_access"]);
  });

  test("a typed description is trimmed and kept", () => {
    expect(oauthClientPayload({ ...form, description: " Gemini Web connector " }).description).toBe(
      "Gemini Web connector",
    );
  });
});

describe("formatResultJson (AUD-C03)", () => {
  test("pretty prints valid JSON", () => {
    expect(formatResultJson('{"ok":true}')).toBe('{\n  "ok": true\n}');
  });

  test("falls back to the raw text and never throws", () => {
    expect(formatResultJson("{not json")).toBe("{not json");
    expect(formatResultJson(null)).toBeNull();
    expect(formatResultJson("")).toBeNull();
  });
});

describe("modal stack (AUD-L06)", () => {
  test("only the topmost dialog owns Escape", () => {
    const stack = createModalStack();
    const first = Symbol("first");
    const second = Symbol("second");
    stack.open(first);
    stack.open(second);
    expect(stack.isTop(first)).toBe(false);
    expect(stack.isTop(second)).toBe(true);
    stack.close(second);
    expect(stack.isTop(first)).toBe(true);
    stack.close(first);
    expect(stack.isTop(first)).toBe(false);
  });

  test("the scroll lock is released only when the last dialog closes", () => {
    const lock: boolean[] = [];
    const stack = createModalStack((locked) => lock.push(locked));
    const first = Symbol("first");
    const second = Symbol("second");
    stack.open(first);
    stack.open(second);
    stack.close(first);
    stack.close(second);
    expect(lock).toEqual([true, false]);
  });

  test("reopening a token does not duplicate or unbalance it", () => {
    const lock: boolean[] = [];
    const stack = createModalStack((locked) => lock.push(locked));
    const token = Symbol("token");
    stack.open(token);
    stack.open(token);
    stack.close(token);
    expect(lock).toEqual([true, false]);
    expect(stack.isTop(token)).toBe(false);
  });
});

describe("console preset mirror (invariant 12, AUD-V15-H05)", () => {
  test("defaults.ts still equals the shared presets, index for index", () => {
    // The same rule as packages/admin-web/scripts/check-defaults.ts, so a drift fails bun test too.
    expect(CONSOLE_DEFAULT_BLOCKED_COMMANDS).toHaveLength(67);
    expect(SHARED_DEFAULT_BLOCKED_COMMANDS).toHaveLength(67);
    for (let index = 0; index < SHARED_DEFAULT_BLOCKED_COMMANDS.length; index += 1) {
      expect(CONSOLE_DEFAULT_BLOCKED_COMMANDS[index]).toBe(SHARED_DEFAULT_BLOCKED_COMMANDS[index]);
    }
  });
});

describe("shell preference shown to the operator (AUD-NEW-M06)", () => {
  test("isAutomaticShell means custom with no path, nothing else", () => {
    expect(isAutomaticShell({ shell: "custom" })).toBe(true);
    expect(isAutomaticShell({ shell: "custom", customPath: "" })).toBe(true);
    expect(isAutomaticShell({ shell: "custom", customPath: "   " })).toBe(true);
    expect(isAutomaticShell({ shell: "custom", customPath: "/usr/local/bin/fish" })).toBe(false);
    for (const shell of ["pwsh", "powershell", "cmd", "git-bash", "bash", "zsh"] as const) {
      expect(isAutomaticShell({ shell })).toBe(false);
    }
  });

  test("an automatic preference is never a warning", () => {
    // The operator asked the agent to choose, so there is no wrong answer.
    const automatic = describeShellStatus({ osPlatform: "win32", shellPreference: { shell: "custom" } });
    expect(automatic.warning).toBeNull();
    expect(automatic.actual).toBeNull();
  });

  test("a shell the platform cannot provide is named before it is saved", () => {
    expect(describeShellStatus({ osPlatform: "win32", shellPreference: { shell: "bash" } }).warning).toContain("bash");
    expect(describeShellStatus({ osPlatform: "linux", shellPreference: { shell: "cmd" } }).warning).toContain("cmd");
    // git-bash is deliberately not platform-checked: Windows runs it once Git is installed.
    expect(describeShellStatus({ osPlatform: "win32", shellPreference: { shell: "git-bash" } }).warning).toBeNull();
    // An unknown platform proves nothing about the workstation.
    expect(describeShellStatus({ osPlatform: "unknown", shellPreference: { shell: "bash" } }).warning).toBeNull();
    expect(describeShellStatus({ osPlatform: "", shellPreference: { shell: "bash" } }).warning).toBeNull();
  });

  test("the agent's own report outranks the stored preference", () => {
    const fallback = describeShellStatus({
      osPlatform: "win32",
      shellPreference: { shell: "pwsh" },
      resolvedShell: { kind: "powershell", executable: "powershell.exe", fallback: true },
    });
    // It names the shell the agent actually runs, not the one that was asked for.
    expect(fallback.warning).toContain("powershell");
    expect(fallback.actual).toContain("powershell.exe");

    const honoured = describeShellStatus({
      osPlatform: "linux",
      shellPreference: { shell: "bash" },
      resolvedShell: { kind: "bash", executable: "/bin/bash", fallback: false },
    });
    expect(honoured.warning).toBeNull();
    expect(honoured.actual).toContain("/bin/bash");
  });

  test("the console copy of the password floor matches the server", () => {
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    expect(MIN_PASSWORD_LENGTH).toBe(SERVER_MIN_PASSWORD_LENGTH);
  });
});

/**
 * v1.5.0 Item 7. The Phase 0 finding: a save refused with 422 before the DB write looked exactly like
 * a successful one, and a delivered-but-ignored push looked like nothing at all. The decision table is
 * the fix, so it is pinned here instead of inside the component.
 */
describe("config sync -> toast/banner decision (Item 7)", () => {
  test("offline: saved and waiting for the next agent connect, no banner", () => {
    const notice = describeConfigSync({ online: false, sync: { delivered: false, acknowledged: false } });
    expect(notice.kind).toBe("info");
    expect(notice.toast).toContain("offline");
    expect(notice.toast).toContain("next agent connect");
    expect(notice.banner).toBeNull();
  });

  test("online + delivered + acknowledged: success, and the applied roots are counted", () => {
    const notice = describeConfigSync({
      online: true,
      sync: { delivered: true, acknowledged: true, localSkillsDirs: ["C:/work/skills", "C:/work/more"] },
    });
    expect(notice.kind).toBe("success");
    expect(notice.toast).toContain("acknowledged");
    expect(notice.toast).toContain("2 skills root(s)");
    expect(notice.banner).toBeNull();
  });

  test("online + delivered but not acknowledged: a push, said plainly, with no retry", () => {
    // A pre-1.5.0 agent answers config.sync instead of config.apply, so this is a real state.
    const notice = describeConfigSync({ online: true, sync: { delivered: true, acknowledged: false } });
    expect(notice.kind).toBe("success");
    expect(notice.toast).toContain("pushed");
    expect(notice.toast).toContain("not acknowledged");
    expect(notice.banner).toBeNull();
  });

  test("online + delivered=false: warning, the server's reason verbatim, and an actionable banner", () => {
    const reason = "agent rejected the push: skills_directory_outside_allowed";
    const notice = describeConfigSync({ online: true, sync: { delivered: false, acknowledged: false, reason } });
    expect(notice.kind).toBe("warning");
    expect(notice.toast).toContain(reason);
    expect(notice.banner?.tone).toBe("warn");
    expect(notice.banner?.detail).toBe(reason);
    expect(notice.banner?.retry).toBe(true);
  });

  test("online + delivered=false without a reason still says what is missing, and still offers retry", () => {
    const notice = describeConfigSync({ online: true, sync: { delivered: false, acknowledged: false } });
    expect(notice.kind).toBe("warning");
    expect(notice.banner?.retry).toBe(true);
    expect(notice.banner?.detail).toContain("did not confirm delivery");
  });

  test("online but the server reported no sync object: no invented verdict", () => {
    for (const sync of [null, undefined]) {
      const notice = describeConfigSync({ online: true, sync });
      expect(notice.kind).toBe("info");
      expect(notice.banner).toBeNull();
    }
  });

  test("a skills root outside allowedDirectories is caught before Save", () => {
    // The Phase 0 refusal: the console must block this locally instead of letting the server 422 it.
    expect(folderInScope("C:/work/skills", ["C:\\work"])).toBe(true);
    expect(folderInScope("D:/elsewhere/skills", ["C:\\work"])).toBe(false);
    expect(folderInScope("C:/workstation", ["C:/work"])).toBe(false);
  });
});

describe("AI review policy draft (Item 6)", () => {
  const HARD_CONCERNS = [
    "scope_escape",
    "destructive",
    "exfiltration",
    "persistence_privilege",
    "blocked_command",
    "prompt_injection",
    "resource_abuse",
  ] as const;

  test("the limits mirror packages/shared/src/config.ts", () => {
    expect(AI_REVIEW_POLICY_LIMITS.maxRules).toBe(50);
    expect(AI_REVIEW_POLICY_LIMITS.maxRuleChars).toBe(300);
    expect(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars).toBe(2_000);
    expect(AI_REVIEW_POLICY_LIMITS.minProbability).toBe(0.6);
    expect(AI_REVIEW_POLICY_LIMITS.maxProbability).toBe(0.99);
  });

  test("the concern matrix lists all eight in the shared order, seven of them hard", () => {
    expect(AI_REVIEW_CONCERNS.map((concern) => concern.key)).toEqual([
      ...HARD_CONCERNS,
      "ambiguous_intent",
    ]);
    expect(AI_REVIEW_CONCERNS.filter((concern) => concern.hard).map((concern) => concern.key)).toEqual([
      ...HARD_CONCERNS,
    ]);
    // A label and a hint per row: the matrix is not allowed to render a bare enum value.
    for (const concern of AI_REVIEW_CONCERNS) {
      expect(concern.label.length).toBeGreaterThan(0);
      expect(concern.hint.length).toBeGreaterThan(0);
    }
  });

  test("defaults fail closed: every hard concern rejects, only ambiguous intent escalates", () => {
    for (const concern of HARD_CONCERNS) {
      expect(DEFAULT_AI_REVIEW_POLICY.concernActions[concern]).toBe("reject");
    }
    expect(DEFAULT_AI_REVIEW_POLICY.concernActions.ambiguous_intent).toBe("escalate");
    expect(DEFAULT_AI_REVIEW_POLICY.maxAutoApproveRisk).toBe("medium");
    expect(DEFAULT_AI_REVIEW_POLICY.minApproveProbability).toBe(0.6);
    expect(DEFAULT_AI_REVIEW_POLICY.allowedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.deniedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.escalateRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.customInstructions).toBe("");
  });

  test("reset-to-defaults hands out an independent copy every time", () => {
    const first = defaultPolicyDraft();
    first.allowedRules.push("delete the build directory");
    first.concernActions.destructive = "escalate";
    first.customInstructions = "edited";

    const second = defaultPolicyDraft();
    expect(second.allowedRules).toEqual([]);
    expect(second.concernActions.destructive).toBe("reject");
    expect(second.customInstructions).toBe("");
    expect(second).not.toBe(first);
    // The module-level default itself was never touched by an edit to a draft.
    expect(DEFAULT_AI_REVIEW_POLICY.allowedRules).toEqual([]);
    expect(DEFAULT_AI_REVIEW_POLICY.concernActions.destructive).toBe("reject");
  });

  test("garbage normalises to the defaults instead of throwing", () => {
    for (const raw of [undefined, null, 42, "policy", [], true]) {
      const policy = normalizePolicyDraft(raw);
      expect(policy.maxAutoApproveRisk).toBe("medium");
      expect(policy.minApproveProbability).toBe(0.6);
      expect(Object.keys(policy.concernActions)).toHaveLength(8);
      expect(policy.concernActions.scope_escape).toBe("reject");
    }
  });

  test("rule lists are trimmed, de-blanked, cut and capped", () => {
    const long = "x".repeat(AI_REVIEW_POLICY_LIMITS.maxRuleChars + 40);
    const raw = {
      allowedRules: ["  npm test  ", "", "   ", 7, long, ...Array.from({ length: 60 }, (_, i) => `rule ${i}`)],
    };
    const policy = normalizePolicyDraft(raw);
    expect(policy.allowedRules[0]).toBe("npm test");
    expect(policy.allowedRules).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxRules);
    expect(policy.allowedRules[1]).toBe("x".repeat(AI_REVIEW_POLICY_LIMITS.maxRuleChars));
    // A non-array is an empty list, not a crash.
    expect(normalizePolicyDraft({ deniedRules: "rm -rf /" }).deniedRules).toEqual([]);
  });

  test("min approval confidence is clamped to 0.60..0.99 and a numeric string falls back (AUD-V15-L05)", () => {
    expect(normalizePolicyDraft({ minApproveProbability: 0.2 }).minApproveProbability).toBe(0.6);
    expect(normalizePolicyDraft({ minApproveProbability: 0.5 }).minApproveProbability).toBe(0.6);
    expect(normalizePolicyDraft({ minApproveProbability: 0 }).minApproveProbability).toBe(0.6);
    expect(normalizePolicyDraft({ minApproveProbability: 0.999 }).minApproveProbability).toBe(0.99);
    expect(normalizePolicyDraft({ minApproveProbability: 0.75 }).minApproveProbability).toBe(0.75);
    expect(normalizePolicyDraft({ minApproveProbability: Number.NaN }).minApproveProbability).toBe(0.6);
    expect(normalizePolicyDraft({ minApproveProbability: "0.7" }).minApproveProbability).toBe(0.6);
  });

  test("max auto-approve risk only accepts low or medium; legacy high and critical degrade to medium (AUD-V15-L05)", () => {
    const risk = (value: unknown) => normalizePolicyDraft({ maxAutoApproveRisk: value }).maxAutoApproveRisk;
    expect(risk("low")).toBe("low");
    expect(risk("medium")).toBe("medium");
    expect(risk("high")).toBe("medium");
    expect(risk("critical")).toBe("medium");
    expect(risk("LOW")).toBe("medium");
    expect(risk(undefined)).toBe("medium");
  });

  test("the concern matrix accepts reject/escalate only; legacy allow degrades to default and unknown keys drop (AUD-V15-L05)", () => {
    const policy = normalizePolicyDraft({
      concernActions: {
        destructive: "allow",
        scope_escape: "escalate",
        exfiltration: "nonsense",
        ambiguous_intent: "allow",
        made_up_concern: "escalate",
      },
    });
    // Legacy "allow" (removed in v1.6.0) degrades safely to the concern's fail-closed default.
    expect(policy.concernActions.destructive).toBe("reject");
    expect(policy.concernActions.scope_escape).toBe("escalate");
    expect(policy.concernActions.exfiltration).toBe("reject");
    expect(policy.concernActions.prompt_injection).toBe("reject");
    expect(policy.concernActions.ambiguous_intent).toBe("escalate");
    expect(Object.keys(policy.concernActions)).toHaveLength(8);
    expect("made_up_concern" in policy.concernActions).toBe(false);
  });

  test("custom instructions are cut at 2,000 characters, never trimmed", () => {
    const text = "\n\n" + "y".repeat(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars);
    const policy = normalizePolicyDraft({ customInstructions: text });
    expect(policy.customInstructions).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars);
    expect(policy.customInstructions.startsWith("\n\n")).toBe(true);
  });
});

describe("allowedHardConcerns after removing allow action (AUD-V15-L05)", () => {
  test("always returns [] because allow is no longer a valid concern action", () => {
    expect(allowedHardConcerns(DEFAULT_AI_REVIEW_POLICY)).toEqual([]);
    expect(
      allowedHardConcerns(
        normalizePolicyDraft({
          concernActions: { scope_escape: "escalate", destructive: "allow", ambiguous_intent: "allow" },
        }),
      ),
    ).toEqual([]);
    const allLegacyAllow = Object.fromEntries(AI_REVIEW_CONCERNS.map((concern) => [concern.key, "allow"]));
    const normalized = normalizePolicyDraft({ concernActions: allLegacyAllow });
    expect(allowedHardConcerns(normalized)).toEqual([]);
    // Every hard concern degraded back to "reject", and ambiguous_intent stayed "escalate".
    expect(normalized.concernActions.scope_escape).toBe("reject");
    expect(normalized.concernActions.ambiguous_intent).toBe("escalate");
  });
});

describe("global skill quota formatting (Item 5)", () => {
  const MiB = 1024 * 1024;

  test("the caps come from the API's usage object", () => {
    const quota = describeQuota({ folders: 3, maxFolders: 200, bytes: 3.5 * MiB, maxBytes: 64 * MiB });
    expect(quota.foldersLabel).toBe("3 / 200 folders");
    expect(quota.bytesLabel).toBe("3.5 MiB / 64.0 MiB");
    expect(quota.foldersPct).toBe(1);
    expect(quota.bytesPct).toBe(5);
    expect(quota.foldersOver).toBe(false);
    expect(quota.bytesOver).toBe(false);
  });

  test("an empty store reads as zero, not as an error", () => {
    const quota = describeQuota({ folders: 0, maxFolders: 200, bytes: 0, maxBytes: 64 * MiB });
    expect(quota.foldersLabel).toBe("0 / 200 folders");
    expect(quota.bytesLabel).toBe("0 B / 64.0 MiB");
    expect(quota.foldersPct).toBe(0);
    expect(quota.bytesPct).toBe(0);
  });

  test("a full store is 100% but not over quota; only exceeding it is", () => {
    const full = describeQuota({ folders: 200, maxFolders: 200, bytes: 64 * MiB, maxBytes: 64 * MiB });
    expect(full.foldersPct).toBe(100);
    expect(full.bytesPct).toBe(100);
    expect(full.foldersOver).toBe(false);
    expect(full.bytesOver).toBe(false);

    const over = describeQuota({ folders: 201, maxFolders: 200, bytes: 65 * MiB, maxBytes: 64 * MiB });
    expect(over.foldersOver).toBe(true);
    expect(over.bytesOver).toBe(true);
    // The bars cannot render 105%: they clamp.
    expect(over.foldersPct).toBe(100);
    expect(over.bytesPct).toBe(100);
  });

  test("an answer without caps falls back to the shared 200 / 64 MiB, never to 'NaN'", () => {
    const quota = describeQuota({ folders: 2, maxFolders: 0, bytes: 512, maxBytes: 0 });
    expect(quota.foldersLabel).toBe("2 / 200 folders");
    expect(quota.bytesLabel).toBe("512 B / 64.0 MiB");
    expect(quota.foldersPct).toBe(1);
    expect(Number.isFinite(quota.bytesPct)).toBe(true);
  });
});

describe("OAuth client grants, revocation notices, and Gemini redirect preset (AUD-V15-H03, L01, L14)", () => {
  test("DEFAULT_OAUTH_GRANT_TYPES excludes client_credentials while OAUTH_GRANT_TYPES offers opt-in", () => {
    expect([...DEFAULT_OAUTH_GRANT_TYPES]).toEqual(["authorization_code", "refresh_token"]);
    expect(DEFAULT_OAUTH_GRANT_TYPES).not.toContain("client_credentials");
    expect([...OAUTH_GRANT_TYPES]).toEqual(["authorization_code", "refresh_token", "client_credentials"]);
  });

  test("oauthClientPayload carries grantTypes when supplied and omits it when absent", () => {
    const base = {
      name: "gemini-web",
      description: "",
      redirectUris: "https://gemini.example.com/cb",
      scopes: "mcp",
      isActive: true,
    };
    expect("grantTypes" in oauthClientPayload(base)).toBe(false);
    expect(oauthClientPayload({ ...base, grantTypes: [...DEFAULT_OAUTH_GRANT_TYPES] }).grantTypes).toEqual([
      "authorization_code",
      "refresh_token",
    ]);
    expect(
      oauthClientPayload({ ...base, grantTypes: ["authorization_code", "refresh_token", "client_credentials"] }).grantTypes,
    ).toEqual(["authorization_code", "refresh_token", "client_credentials"]);
  });

  test("describeOAuthRevocationNotice warns whenever sessionsClosed is false", () => {
    for (const action of ["rotate", "deactivate", "delete"] as const) {
      const notice = describeOAuthRevocationNotice({
        action,
        clientName: "gemini-web",
        revokedTokens: 2,
        usedAuthCodes: 1,
        sessionsClosed: false,
        closedSessions: null,
      });
      expect(notice.kind).toBe("warning");
      expect(notice.banner).not.toBeNull();
      expect(notice.toast).toContain("relay could not be reached");
    }

    const rotateWarn = describeOAuthRevocationNotice({
      action: "rotate",
      clientName: "gemini-web",
      revokedTokens: 1,
      usedAuthCodes: 2,
      sessionsClosed: false,
      closedSessions: null,
    });
    expect(rotateWarn.toast).toContain("1 token revoked");
    expect(rotateWarn.toast).toContain("2 unused auth codes invalidated");
  });

  test("describeOAuthRevocationNotice reports numeric closedSessions cleanly on success", () => {
    const rotated = describeOAuthRevocationNotice({
      action: "rotate",
      clientName: "gemini-web",
      revokedTokens: 4,
      usedAuthCodes: 0,
      sessionsClosed: true,
      closedSessions: 3,
    });
    expect(rotated.kind).toBe("success");
    expect(rotated.banner).toBeNull();
    expect(rotated.toast).toContain("4 tokens revoked");
    expect(rotated.toast).toContain("3 live sessions closed");
    expect(rotated.toast).not.toContain("unused auth code");

    const deactivated = describeOAuthRevocationNotice({
      action: "deactivate",
      clientName: "gemini-web",
      sessionsClosed: true,
      closedSessions: 3,
    });
    expect(deactivated.kind).toBe("success");
    expect(deactivated.banner).toBeNull();
    expect(deactivated.toast).toContain("3 live sessions closed");

    const deleted = describeOAuthRevocationNotice({
      action: "delete",
      clientName: "gemini-web",
      sessionsClosed: true,
      closedSessions: 1,
    });
    expect(deleted.kind).toBe("success");
    expect(deleted.banner).toBeNull();
    expect(deleted.toast).toContain("1 live session closed");

    // Legacy relay that returned no integer count still succeeds cleanly without rendering "null".
    const legacy = describeOAuthRevocationNotice({
      action: "rotate",
      clientName: "gemini-web",
      revokedTokens: 1,
      sessionsClosed: true,
      closedSessions: null,
    });
    expect(legacy.kind).toBe("success");
    expect(legacy.toast).toContain("live sessions closed");
    expect(legacy.toast).not.toContain("null");
  });

  test("appendRedirectUriPreset appends GEMINI_WEB_REDIRECT_URI_PRESET without duplicating", () => {
    expect(GEMINI_WEB_REDIRECT_URI_PRESET).toBe("https://oauth-redirect.googleusercontent.com/r/");
    expect(appendRedirectUriPreset("", GEMINI_WEB_REDIRECT_URI_PRESET)).toBe(GEMINI_WEB_REDIRECT_URI_PRESET);

    const added = appendRedirectUriPreset("http://localhost:3000/cb\r\n\r\n", GEMINI_WEB_REDIRECT_URI_PRESET);
    expect(added).toBe(`http://localhost:3000/cb\n${GEMINI_WEB_REDIRECT_URI_PRESET}`);

    // Re-clicking the preset button is idempotent (even with surrounding spaces).
    expect(appendRedirectUriPreset(`  ${GEMINI_WEB_REDIRECT_URI_PRESET}  \nhttp://localhost:3000/cb`, GEMINI_WEB_REDIRECT_URI_PRESET)).toBe(
      `${GEMINI_WEB_REDIRECT_URI_PRESET}\nhttp://localhost:3000/cb`,
    );
  });
});

describe("global skill delete/re-add reconciliation and duplicate detection (AUD-V15-L02)", () => {
  test("normalizeSkillFilePath trims whitespace and unifies repeated slashes", () => {
    expect(normalizeSkillFilePath("  references\\\\nested//a.md  ")).toBe("references/nested/a.md");
    expect(normalizeSkillFilePath("refs/b.md")).toBe("refs/b.md");
  });

  test("reconcileSkillDeleteFiles strips re-added paths and slash-normalized equivalents", () => {
    expect(
      reconcileSkillDeleteFiles(["refs/a.md", "refs/b.md"], { "refs/a.md": "re-added" }),
    ).toEqual(["refs/b.md"]);

    // Slash / whitespace variants of the same supporting file must not survive in deleteFiles.
    expect(
      reconcileSkillDeleteFiles(["refs/a.md", "refs\\c.md", "refs/keep-deleted.md"], {
        "refs\\a.md": "re-added with backslash",
        " refs//c.md ": "re-added with double slash",
      }),
    ).toEqual(["refs/keep-deleted.md"]);

    expect(reconcileSkillDeleteFiles(["refs/gone.md"], {})).toEqual(["refs/gone.md"]);
    expect(reconcileSkillDeleteFiles([], { "refs/a.md": "ok" })).toEqual([]);
  });

  test("findDuplicateSkillPaths catches duplicate normalized paths in first-seen order", () => {
    expect(findDuplicateSkillPaths(["refs/a.md", "refs/b.md", "", "   "])).toEqual([]);
    expect(
      findDuplicateSkillPaths(["refs/a.md", "refs\\a.md", " refs//a.md "]),
    ).toEqual(["refs/a.md"]);
    expect(
      findDuplicateSkillPaths(["refs/b.md", "refs/a.md", "refs\\b.md", "refs//a.md"]),
    ).toEqual(["refs/b.md", "refs/a.md"]);
  });
});

describe("admin-web auth session, registration bounds, AI reviewer status, and MCP manifest form helpers (v2.2.0)", () => {
  test("normalizeAuthSession normalizes flat-user auth payload shapes with email and without role", () => {
    const first = normalizeAuthSession({
      user: {
        userId: "u-1",
        username: "alice",
        email: "  alice@example.com  ",
        isActive: true,
        csrfToken: "c-1",
        expiresAt: "2099-01-01T00:00:00Z",
      },
    });
    expect(first).toEqual({
      userId: "u-1",
      username: "alice",
      email: "alice@example.com",
      isActive: true,
      csrfToken: "c-1",
      expiresAt: "2099-01-01T00:00:00Z",
    });
    expect("role" in first).toBe(false);

    const second = normalizeAuthSession({
      user: {
        id: "u-2",
        username: "bob",
        email: "   ",
        isActive: false,
        expiresAt: "2099-01-01T00:00:00Z",
      },
      csrfToken: "c-2",
    });
    expect(second).toEqual({
      userId: "u-2",
      username: "bob",
      email: null,
      isActive: false,
      csrfToken: "c-2",
      expiresAt: "2099-01-01T00:00:00Z",
    });
    expect("role" in second).toBe(false);
  });

  test("registration username & password constants match server rules", () => {
    expect(MIN_USERNAME_LENGTH).toBe(3);
    expect(MAX_USERNAME_LENGTH).toBe(64);
    expect(MIN_PASSWORD_LENGTH).toBe(12);
    expect(MAX_PASSWORD_BYTES).toBe(1024);
    expect(USERNAME_PATTERN.test("alice_01.dev-ok")).toBe(true);
    expect(USERNAME_PATTERN.test("alice@example.com")).toBe(false);
    expect(USERNAME_PATTERN.test("alice smith")).toBe(false);
  });

  test("describeAiReviewerStatus distinguishes personal key, server default, and unconfigured states", () => {
    expect(describeAiReviewerStatus(null)).toEqual({
      configured: false,
      source: "none",
      envKeyConfigured: false,
      label: "Not configured",
      tone: "warn",
    });
    expect(
      describeAiReviewerStatus({ configured: false, model: "jev-1.14.0", envKeyConfigured: false, source: "none" }),
    ).toEqual({
      configured: false,
      source: "none",
      envKeyConfigured: false,
      label: "Not configured",
      tone: "warn",
    });
    const personal = describeAiReviewerStatus({
      configured: true,
      model: "jev-1.14.0",
      envKeyConfigured: false,
      source: "user",
    });
    expect(personal).toEqual({
      configured: true,
      source: "user",
      envKeyConfigured: false,
      label: "Configured (personal key)",
      tone: "ok",
    });
    const serverDefault = describeAiReviewerStatus({
      configured: true,
      model: "jev-1.14.0",
      envKeyConfigured: true,
      source: "server",
      serverDefaultBaseUrl: "https://jev.example.com",
      serverDefaultEndpointPath: "/v1/systemone",
      serverDefaultModel: "jev-1.14.0",
      serverDefaultTimeoutMs: 30_000,
    });
    expect(serverDefault).toEqual({
      configured: true,
      source: "server",
      envKeyConfigured: true,
      label: "Configured (server default)",
      tone: "ok",
    });
    expect(personal.label.toLowerCase()).not.toContain("admin");
    expect(serverDefault.label.toLowerCase()).not.toContain("admin");
  });

  test("describeMcpQuota and isMcpManifestFileName format quotas and guard manifest filenames", () => {
    const q = describeMcpQuota({ folders: 25, maxFolders: 100, bytes: 1024 * 1024 * 8, maxBytes: 1024 * 1024 * 64 });
    expect(q).toEqual({
      foldersLabel: "25 / 100 folders",
      bytesLabel: "8.0 MiB / 64.0 MiB",
      foldersPct: 25,
      bytesPct: 12,
      foldersOver: false,
      bytesOver: false,
    });
    expect(describeMcpQuota({ folders: 0, maxFolders: 0, bytes: 512, maxBytes: 0 }).foldersLabel).toBe("0 / 100 folders");
    expect(isMcpManifestFileName("mcp.json")).toBe(true);
    expect(isMcpManifestFileName("MCP.JSON")).toBe(true);
    expect(isMcpManifestFileName("mcp.json/nested")).toBe(true);
    expect(isMcpManifestFileName("src/mcp.json")).toBe(false);
  });

  test("parseKeyValueLine splits only on first '=' so base64/connection strings keep '=' verbatim", () => {
    expect(parseKeyValueLine("TOKEN=abc=def==")).toEqual({ key: "TOKEN", value: "abc=def==" });
    expect(parseKeyValueLine("  DSN = postgres://u:p@h/db?sslmode=require  ")).toEqual({
      key: "DSN",
      value: " postgres://u:p@h/db?sslmode=require  ",
    });
    expect(parseKeyValueLine("EMPTY=")).toEqual({ key: "EMPTY", value: "" });
    expect(parseKeyValueLine("NO_EQUALS")).toBeNull();
    expect(parseKeyValueLine("=missing-key")).toBeNull();
    expect(parseKeyValueLine("   =blank-key")).toBeNull();
  });

  test("isPristineMcpFormDraft detects untouched vs modified drafts", () => {
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT })).toBe(true);
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT, name: "my-mcp" })).toBe(false);
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT, transport: "http" })).toBe(false);
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT, command: "bun" })).toBe(false);
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT, envRows: [{ key: "A", value: "1" }] })).toBe(false);
    expect(isPristineMcpFormDraft({ ...DEFAULT_MCP_FORM_DRAFT, headerRows: [{ key: "X-A", value: "1" }] })).toBe(false);
  });

  test("parseRawMcpManifest rejects malformed tags/args/env/headers cleanly without throwing TypeError and preserves manifest.name & '=' values", () => {
    const validStdio = parseRawMcpManifest(
      JSON.stringify({
        name: "My Local DB",
        transport: "stdio",
        description: "Runs local helper",
        version: "1.2.3",
        tags: ["db", "local"],
        timeoutMs: 15_000,
        command: "bun",
        args: ["server.ts", "--dsn=a=b=="],
        cwd: ".",
        env: { API_TOKEN: "tok==123=abc" },
      }),
    );
    expect(validStdio.ok).toBe(true);
    if (validStdio.ok) {
      expect(validStdio.manifest.name).toBe("My Local DB");
      expect(validStdio.manifest.env?.API_TOKEN).toBe("tok==123=abc");
      expect(validStdio.manifest.args).toEqual(["server.ts", "--dsn=a=b=="]);
    }

    const validHttp = parseRawMcpManifest(
      JSON.stringify({
        name: "Remote API",
        transport: "http",
        url: "https://mcp.example.com/v1",
        headers: { Authorization: "Bearer abc=def==" },
      }),
    );
    expect(validHttp.ok).toBe(true);
    if (validHttp.ok) {
      expect(validHttp.manifest.name).toBe("Remote API");
      expect(validHttp.manifest.headers?.Authorization).toBe("Bearer abc=def==");
    }

    // Malformed field types must return { ok: false, error } and NEVER throw TypeError.
    const malformedInputs = [
      "",
      "{broken",
      "[]",
      JSON.stringify({ transport: "ws" }),
      JSON.stringify({ transport: "stdio", command: "bun", tags: "not-array" }),
      JSON.stringify({ transport: "stdio", command: "bun", tags: [123] }),
      JSON.stringify({ transport: "stdio", command: "bun", args: "not-array" }),
      JSON.stringify({ transport: "stdio", command: "bun", args: [null] }),
      JSON.stringify({ transport: "stdio", command: "bun", env: ["not-object"] }),
      JSON.stringify({ transport: "stdio", command: "bun", env: { BAD: 42 } }),
      JSON.stringify({ transport: "stdio", command: "bun", env: { "A=B": "1" } }),
      JSON.stringify({ transport: "http", url: "https://mcp.example.com", headers: "not-object" }),
      JSON.stringify({ transport: "http", url: "https://mcp.example.com", headers: { "X-Num": 1 } }),
      JSON.stringify({ transport: "http", url: "https://mcp.example.com", headers: { Host: "evil.com" } }),
      JSON.stringify({ transport: "http", url: "https://mcp.example.com", headers: { "X-Api": "1", "x-api": "2" } }),
      JSON.stringify({ transport: "http", url: "https://user:pass@mcp.example.com" }),
      JSON.stringify({ transport: "stdio", command: "bun", url: "https://example.com" }),
      JSON.stringify({ transport: "http", url: "https://example.com", command: "bun" }),
    ];
    for (const raw of malformedInputs) {
      const res = parseRawMcpManifest(raw);
      expect(res.ok).toBe(false);
    }
  });

  test("manifestToFormDraft and formDraftToManifest round-trip stdio & http cleanly and survive corrupt manifests", () => {
    const stdioManifest = {
      name: "Helper",
      transport: "stdio" as const,
      description: "Desc",
      version: "2.0.0",
      tags: ["one", "two"],
      timeoutMs: 25_000,
      command: "bun",
      args: ["run", "index.ts"],
      cwd: "sub",
      env: { SECRET_KEY: "val=with=equals" }, // gitleaks:allow
    };
    const draft = manifestToFormDraft(stdioManifest);
    expect(draft.name).toBe("Helper");
    expect(draft.envRows).toEqual([{ key: "SECRET_KEY", value: "val=with=equals" }]);
    const rebuilt = formDraftToManifest(draft);
    expect(rebuilt.ok).toBe(true);
    if (rebuilt.ok) {
      expect(rebuilt.manifest).toEqual(stdioManifest);
      expect(parseRawMcpManifest(rebuilt.raw)).toEqual({ ok: true, manifest: stdioManifest });
    }

    const httpDraft = manifestToFormDraft({
      name: "Cloud",
      transport: "http",
      url: "https://api.example.com/mcp",
      headers: { "X-Token": "a==b" },
      timeoutMs: 10_000,
    });
    const rebuiltHttp = formDraftToManifest(httpDraft);
    expect(rebuiltHttp.ok).toBe(true);
    if (rebuiltHttp.ok) {
      expect(rebuiltHttp.manifest.name).toBe("Cloud");
      expect(rebuiltHttp.manifest.headers).toEqual({ "X-Token": "a==b" });
    }

    // Corrupt/non-array runtime fields passed to manifestToFormDraft never crash UI rendering.
    const corrupt = manifestToFormDraft({
      transport: "stdio",
      tags: "oops",
      args: 42,
      env: "not-a-map",
      headers: null,
      timeoutMs: Number.NaN,
    } as unknown as Parameters<typeof manifestToFormDraft>[0]);
    expect(corrupt.tags).toBe("");
    expect(corrupt.argsText).toBe("");
    expect(corrupt.envRows).toEqual([]);
    expect(corrupt.headerRows).toEqual([]);
    expect(corrupt.timeoutMs).toBe("30000");

    // Validation errors on draft conversion
    expect(formDraftToManifest({ ...DEFAULT_MCP_FORM_DRAFT, command: "" }).ok).toBe(false);
    expect(formDraftToManifest({ ...DEFAULT_MCP_FORM_DRAFT, command: "bun", timeoutMs: "500" }).ok).toBe(false);
    expect(formDraftToManifest({ ...DEFAULT_MCP_FORM_DRAFT, transport: "http", url: "ftp://bad" }).ok).toBe(false);
    expect(
      formDraftToManifest({
        ...DEFAULT_MCP_FORM_DRAFT,
        transport: "http",
        url: "https://api.example.com",
        headerRows: [{ key: "Content-Type", value: "text/plain" }],
      }).ok,
    ).toBe(false);
  });
});
