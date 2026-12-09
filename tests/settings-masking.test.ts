/**
 * GWA-I2: the 9Router key is write-only for the console. A settings read answers a fixed sentinel,
 * and a PUT that carries no new key keeps whatever is stored instead of overwriting it with the mask.
 */
import { describe, expect, test } from "bun:test";
import { ApiError } from "../packages/admin-server/src/http.ts";
import {
  AI_REVIEW_CONCERNS,
  AI_TIMEOUT_MAX_MS,
  AI_TIMEOUT_MIN_MS,
  aiReviewBaseUrlProblem,
  aiReviewForStorage,
  aiReviewPolicySchema,
  API_KEY_SENTINEL,
  clampAiReviewTimeout,
  DEFAULT_SETTINGS,
  maskApiKey,
  maskSettings,
  maskUserSettings,
  mergeApiKey,
  parseAllowedHttpOrigins,
  resolveApiKey,
  settingsSchema,
  updateSettingsSchema,
  userAiReviewPatchSchema,
  userSettingsPatchSchema,
  validateAiReviewBaseUrl,
} from "../packages/admin-server/src/routes/settings.ts";
import {
  AI_REVIEW_POLICY_LIMITS,
  DEFAULTS,
  DEFAULT_AI_REVIEW_POLICY,
  DEFAULT_USER_STORAGE_LIMITS,
  normalizeAiReviewPolicy,
  type SystemSettings,
  type UserSettings,
} from "@ai-chat-workstation/shared";
import { toForm } from "../packages/admin-web/src/Settings.tsx";

const STORED = "sk-test-reviewer-0123456789abcdef";

describe("settings aiReview.timeoutMs write clamp (AUD-C05)", () => {
  test("the relay's hard timeout is clamped to a sane range on write and read", () => {
    expect(AI_TIMEOUT_MIN_MS).toBe(5_000);
    expect(AI_TIMEOUT_MAX_MS).toBe(600_000);
    // DEFAULTS.aiReviewTimeoutMs must sit inside the range the clamp enforces.
    expect(DEFAULTS.aiReviewTimeoutMs).toBeGreaterThanOrEqual(AI_TIMEOUT_MIN_MS);
    expect(DEFAULTS.aiReviewTimeoutMs).toBeLessThanOrEqual(AI_TIMEOUT_MAX_MS);

    expect(clampAiReviewTimeout(1)).toBe(AI_TIMEOUT_MIN_MS);
    expect(clampAiReviewTimeout(0)).toBe(AI_TIMEOUT_MIN_MS);
    expect(clampAiReviewTimeout(-5)).toBe(AI_TIMEOUT_MIN_MS);
    expect(clampAiReviewTimeout(45_000)).toBe(45_000);
    expect(clampAiReviewTimeout(1e9)).toBe(AI_TIMEOUT_MAX_MS);
    expect(clampAiReviewTimeout(Number.NaN)).toBe(DEFAULTS.aiReviewTimeoutMs);
    expect(clampAiReviewTimeout(undefined)).toBe(DEFAULTS.aiReviewTimeoutMs);
    expect(clampAiReviewTimeout("5000")).toBe(AI_TIMEOUT_MIN_MS);
  });
});

function settingsWith(apiKey: string): SystemSettings {
  return {
    aiReview: { baseUrl: "https://jev.example.com", endpointPath: "/v1/systemone", apiKey, model: "jev-1.14.0", timeoutMs: 15_000 },
    approvalTimeoutMs: 5_000,
    maxOutputBytes: 1_024,
  };
}

function userSettingsWith(apiKey: string): UserSettings {
  return {
    userId: "11111111-1111-4111-8111-111111111111",
    aiReview: { baseUrl: "https://jev.example.com", endpointPath: "/v1/systemone", apiKey, model: "jev-1.14.0", timeoutMs: 15_000 },
    aiReviewPolicy: normalizeAiReviewPolicy(undefined),
    approvalTimeoutMs: 5_000,
    maxOutputBytes: 1_024,
    storageLimits: DEFAULT_USER_STORAGE_LIMITS,
    updatedAt: "2026-01-01T00:00:00.000Z",
  };
}

describe("settings apiKey masking", () => {
  test("a stored key reads as the fixed sentinel, an absent key as empty", () => {
    expect(API_KEY_SENTINEL).toBe("********");
    expect(maskApiKey(STORED)).toBe("********");
    expect(maskApiKey("")).toBe("");
  });

  test("a masked read never serialises the plaintext key (SystemSettings & UserSettings)", () => {
    const masked = maskSettings(settingsWith(STORED));
    expect(masked.aiReview.apiKey).toBe(API_KEY_SENTINEL);
    expect(JSON.stringify(masked)).not.toContain(STORED);
    expect(maskSettings(settingsWith("")).aiReview.apiKey).toBe("");

    const maskedUser = maskUserSettings(userSettingsWith(STORED));
    expect(maskedUser.aiReview.apiKey).toBe(API_KEY_SENTINEL);
    expect(JSON.stringify(maskedUser)).not.toContain(STORED);
    expect(maskUserSettings(userSettingsWith("")).aiReview.apiKey).toBe("");
  });
});

describe("settings apiKey merge on write", () => {
  test("the unchanged sentinel keeps the stored key", () => {
    expect(mergeApiKey(API_KEY_SENTINEL, STORED)).toBe(STORED);
  });

  test("empty, null and undefined all keep the stored key", () => {
    expect(mergeApiKey("", STORED)).toBe(STORED);
    expect(mergeApiKey(null, STORED)).toBe(STORED);
    expect(mergeApiKey(undefined, STORED)).toBe(STORED);
  });

  test("a real new value replaces the stored key", () => {
    expect(mergeApiKey("sk-rotated", STORED)).toBe("sk-rotated");
  });

  test("first-time set stores the key, which the next read only reports as the mask", () => {
    const stored = mergeApiKey("sk-first-time", "");
    expect(stored).toBe("sk-first-time");
    expect(maskSettings(settingsWith(stored)).aiReview.apiKey).toBe(API_KEY_SENTINEL);
  });

  test("only an explicit clear flag forgets the stored key when the origin is unchanged", () => {
    expect(resolveApiKey({}, STORED)).toBe(STORED);
    expect(resolveApiKey({ apiKey: "" }, STORED)).toBe(STORED);
    expect(resolveApiKey({ apiKey: API_KEY_SENTINEL }, STORED)).toBe(STORED);
    expect(resolveApiKey({ apiKey: "sk-rotated" }, STORED)).toBe("sk-rotated");
    expect(resolveApiKey({ clearApiKey: true }, STORED)).toBe("");
    expect(resolveApiKey({ clearApiKey: false, apiKey: "" }, STORED)).toBe(STORED);
    expect(resolveApiKey({}, STORED, { originChanged: false })).toBe(STORED);
    expect(resolveApiKey({ apiKey: "" }, STORED, { originChanged: false })).toBe(STORED);
    expect(resolveApiKey({ apiKey: API_KEY_SENTINEL }, STORED, { originChanged: false })).toBe(STORED);
  });

  test("changing baseUrl origin or endpointPath clears the stored key unless a fresh key is supplied (AUD-V15-H02)", () => {
    expect(resolveApiKey({}, STORED, { originChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: "" }, STORED, { originChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: null }, STORED, { originChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: API_KEY_SENTINEL }, STORED, { originChanged: true })).toBe("");
    // Changing endpointPath on the same origin also clears the stored key unless a fresh key is provided.
    expect(resolveApiKey({}, STORED, { endpointPathChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: "" }, STORED, { endpointPathChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: API_KEY_SENTINEL }, STORED, { endpointPathChanged: true })).toBe("");
    expect(resolveApiKey({ apiKey: "sk-new-path" }, STORED, { endpointPathChanged: true })).toBe("sk-new-path");
    // A brand-new key supplied alongside the new origin is accepted, unless clearApiKey overrides it.
    expect(resolveApiKey({ apiKey: "sk-new-origin" }, STORED, { originChanged: true })).toBe("sk-new-origin");
    expect(resolveApiKey({ apiKey: "sk-new-origin", clearApiKey: true }, STORED, { originChanged: true })).toBe("");
  });

  test("an empty key is omitted from the persisted JSON, never stored as ''", () => {
    // The relay reads a stored string as an override and a missing field as "use the environment".
    const cleared = aiReviewForStorage(settingsWith("").aiReview);
    expect("apiKey" in cleared).toBe(false);
    expect(JSON.stringify(cleared)).not.toContain("apiKey");
    expect(cleared.baseUrl).toBe("https://jev.example.com");
    expect(cleared.timeoutMs).toBe(15_000);

    const kept = aiReviewForStorage(settingsWith(STORED).aiReview);
    expect(kept.apiKey).toBe(STORED);
  });

  test("an untouched console form submits '' and keeps the stored key (both UserSettings and SystemSettings)", () => {
    // The mask must never round-trip: the input starts empty and says whether a key is stored.
    const userForm = toForm(maskUserSettings(userSettingsWith(STORED)));
    expect(userForm.apiKey).toBe("");
    expect(userForm.keyConfigured).toBe(true);
    expect(userForm.baseUrl).toBe("https://jev.example.com");
    expect(userForm.endpointPath).toBe("/v1/systemone");
    expect(userForm.model).toBe("jev-1.14.0");
    expect(userForm.reviewTimeoutMs).toBe("15000");
    expect(mergeApiKey(userForm.apiKey, STORED)).toBe(STORED);

    const userEmptyForm = toForm(maskUserSettings(userSettingsWith("")));
    expect(userEmptyForm.apiKey).toBe("");
    expect(userEmptyForm.keyConfigured).toBe(false);
    expect(mergeApiKey(userEmptyForm.apiKey, "")).toBe("");

    const form = toForm(maskSettings(settingsWith(STORED)));
    expect(form.apiKey).toBe("");
    expect(form.keyConfigured).toBe(true);
    expect(mergeApiKey(form.apiKey, STORED)).toBe(STORED);

    const nothingStored = toForm(maskSettings(settingsWith("")));
    expect(nothingStored.apiKey).toBe("");
    expect(nothingStored.keyConfigured).toBe(false);
    expect(mergeApiKey(nothingStored.apiKey, "")).toBe("");
  });
});

describe("v2.2.0 flat updateSettingsSchema (userSettings only, strict rejection of systemSettings)", () => {
  test("accepts personal aiReview, aiReviewPolicy, approvalTimeoutMs, maxOutputBytes under userSettings", () => {
    expect(
      updateSettingsSchema.safeParse({
        userSettings: {
          aiReview: {
            baseUrl: "https://custom.example.com",
            apiKey: "sk-user-key",
            clearApiKey: false,
            model: "jev-1.14.0",
            timeoutMs: 25_000,
          },
          aiReviewPolicy: DEFAULT_AI_REVIEW_POLICY,
          approvalTimeoutMs: 60_000,
          maxOutputBytes: 131_072,
        },
      }).success,
    ).toBe(true);
    expect(updateSettingsSchema.safeParse({ userSettings: { aiReview: { clearApiKey: true } } }).success).toBe(true);
    // Blank baseUrl is explicitly accepted so users can clear a custom override and fall back to server defaults.
    expect(userAiReviewPatchSchema.safeParse({ baseUrl: "" }).success).toBe(true);
    expect(userAiReviewPatchSchema.safeParse({ baseUrl: "https://api.example.com/" + "a".repeat(520) }).success).toBe(false);
    expect(userSettingsPatchSchema.safeParse({ approvalTimeoutMs: -1 }).success).toBe(false);
  });

  test("strictly rejects systemSettings payloads and unknown top-level keys", () => {
    expect(updateSettingsSchema.safeParse({ systemSettings: { approvalTimeoutMs: 60_000 } }).success).toBe(false);
    expect(
      updateSettingsSchema.safeParse({
        userSettings: { approvalTimeoutMs: 60_000 },
        systemSettings: { approvalTimeoutMs: 60_000 },
      }).success,
    ).toBe(false);
    expect(updateSettingsSchema.safeParse({}).success).toBe(false);
  });
});

describe("aiReview.policy default shape (v1.5.0 Item 6)", () => {
  test("the default policy is the shared one: silent rules, medium risk, no custom instructions", () => {
    const policy = DEFAULT_SETTINGS.aiReview.policy;
    expect(policy).toEqual(DEFAULT_AI_REVIEW_POLICY);
    expect(policy?.allowedRules).toEqual([]);
    expect(policy?.deniedRules).toEqual([]);
    expect(policy?.escalateRules).toEqual([]);
    expect(policy?.maxAutoApproveRisk).toBe("medium");
    expect(policy?.minApproveProbability).toBe(AI_REVIEW_POLICY_LIMITS.defaultProbability);
    expect(policy?.customInstructions).toBe("");
  });

  test("every hard concern rejects, and ambiguous_intent is the only one that escalates", () => {
    const actions = DEFAULT_AI_REVIEW_POLICY.concernActions;
    expect(Object.keys(actions)).toEqual([
      "scope_escape",
      "destructive",
      "exfiltration",
      "persistence_privilege",
      "blocked_command",
      "prompt_injection",
      "resource_abuse",
      "ambiguous_intent",
    ]);
    const hard = Object.entries(actions).filter(([concern]) => concern !== "ambiguous_intent");
    expect(hard).toHaveLength(7);
    for (const [, action] of hard) expect(action).toBe("reject");
    expect(actions.ambiguous_intent).toBe("escalate");
  });

  test("the console renders the concern matrix in the default's key order", () => {
    // A reordered object would silently reorder the console's matrix, so the order is a contract.
    expect(AI_REVIEW_CONCERNS).toEqual(Object.keys(DEFAULT_AI_REVIEW_POLICY.concernActions));
  });

  test("the settings default is a fresh copy, so one request cannot rewrite the shared default", () => {
    const policy = DEFAULT_SETTINGS.aiReview.policy;
    expect(policy).not.toBe(DEFAULT_AI_REVIEW_POLICY);
    expect(policy?.concernActions).not.toBe(DEFAULT_AI_REVIEW_POLICY.concernActions);

    const fresh = normalizeAiReviewPolicy(undefined);
    expect(fresh).not.toBe(DEFAULT_AI_REVIEW_POLICY);
    fresh.allowedRules.push("mutated");
    expect(DEFAULT_AI_REVIEW_POLICY.allowedRules).toEqual([]);
    expect(DEFAULT_SETTINGS.aiReview.policy?.allowedRules).toEqual([]);
  });
});

describe("aiReview.policy validation through the save schema (v1.5.0 Item 6, AUD-V15-L05)", () => {
  const POLICY = {
    allowedRules: ["reads markdown"],
    deniedRules: [],
    escalateRules: [],
    maxAutoApproveRisk: "low",
    minApproveProbability: 0.65,
    concernActions: { ambiguous_intent: "reject" },
    customInstructions: "",
  };
  const SAVE = {
    aiReview: { baseUrl: "https://jev.example.com", model: "jev-1.14.0", timeoutMs: 30_000, policy: POLICY },
    approvalTimeoutMs: 120_000,
    maxOutputBytes: 262_144,
  };

  const withPolicy = (overrides: Record<string, unknown>) =>
    settingsSchema.safeParse({ ...SAVE, aiReview: { ...SAVE.aiReview, policy: { ...POLICY, ...overrides } } });

  test("a policy inside the shared bounds parses, and a partial concern matrix is enough", () => {
    expect(AI_REVIEW_POLICY_LIMITS.minProbability).toBe(0.6);
    expect(settingsSchema.safeParse(SAVE).success).toBe(true);
    expect(withPolicy({ minApproveProbability: AI_REVIEW_POLICY_LIMITS.minProbability }).success).toBe(true);
    expect(withPolicy({ minApproveProbability: AI_REVIEW_POLICY_LIMITS.maxProbability }).success).toBe(true);
    expect(withPolicy({ maxAutoApproveRisk: "medium" }).success).toBe(true);
    expect(withPolicy({ concernActions: { destructive: "escalate", ambiguous_intent: "reject" } }).success).toBe(true);
  });

  test("a policy outside the bounds is refused instead of being clamped away on save", () => {
    expect(withPolicy({ minApproveProbability: 0.5 }).success).toBe(false);
    expect(withPolicy({ minApproveProbability: AI_REVIEW_POLICY_LIMITS.minProbability - 0.01 }).success).toBe(false);
    expect(withPolicy({ minApproveProbability: AI_REVIEW_POLICY_LIMITS.maxProbability + 0.01 }).success).toBe(false);
    // AUD-V15-L05: high and critical are never auto-approved, and "allow" is removed from concernActions.
    expect(withPolicy({ maxAutoApproveRisk: "high" }).success).toBe(false);
    expect(withPolicy({ maxAutoApproveRisk: "critical" }).success).toBe(false);
    expect(withPolicy({ concernActions: { ambiguous_intent: "allow" } }).success).toBe(false);
    expect(withPolicy({ concernActions: { destructive: "allow" } }).success).toBe(false);
    expect(withPolicy({ concernActions: { ambiguous_intent: "permit" } }).success).toBe(false);
    expect(withPolicy({ concernActions: { made_up_concern: "escalate" } }).success).toBe(false);

    // Direct schema checks confirm aiReviewPolicySchema enforces the same narrowed contract.
    expect(aiReviewPolicySchema.safeParse({ ...POLICY, maxAutoApproveRisk: "high" }).success).toBe(false);
    expect(aiReviewPolicySchema.safeParse({ ...POLICY, concernActions: { destructive: "allow" } }).success).toBe(false);
    expect(aiReviewPolicySchema.safeParse({ ...POLICY, minApproveProbability: 0.5 }).success).toBe(false);
  });

  test("the rule lists and the free-text box carry the shared caps", () => {
    const rules = (count: number) => Array.from({ length: count }, (_, index) => `rule ${index}`);
    expect(withPolicy({ allowedRules: rules(AI_REVIEW_POLICY_LIMITS.maxRules) }).success).toBe(true);
    expect(withPolicy({ allowedRules: rules(AI_REVIEW_POLICY_LIMITS.maxRules + 1) }).success).toBe(false);
    expect(withPolicy({ deniedRules: ["x".repeat(AI_REVIEW_POLICY_LIMITS.maxRuleChars)] }).success).toBe(true);
    expect(withPolicy({ deniedRules: ["x".repeat(AI_REVIEW_POLICY_LIMITS.maxRuleChars + 1)] }).success).toBe(false);
    expect(withPolicy({ escalateRules: [""] }).success).toBe(false);
    expect(
      withPolicy({ customInstructions: "x".repeat(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars) }).success,
    ).toBe(true);
    expect(
      withPolicy({ customInstructions: "x".repeat(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars + 1) }).success,
    ).toBe(false);
  });

  test("an omitted policy parses as undefined so replaceSettings can preserve the stored policy (AUD-V15-M10)", () => {
    const { policy: _omitted, ...withoutPolicy } = SAVE.aiReview;
    const parsed = settingsSchema.safeParse({ ...SAVE, aiReview: withoutPolicy });
    expect(parsed.success).toBe(true);
    if (parsed.success) expect(parsed.data.aiReview.policy).toBeUndefined();
    expect(withoutPolicy).not.toHaveProperty("policy");
  });
});

describe("aiReview.policy clamping on a stored row (v1.5.0 Item 6, AUD-V15-L05)", () => {
  test("an absent or garbage stored policy degrades to the defaults instead of throwing", () => {
    expect(normalizeAiReviewPolicy(undefined)).toEqual(DEFAULT_AI_REVIEW_POLICY);
    const garbage = normalizeAiReviewPolicy({
      allowedRules: "not a list",
      maxAutoApproveRisk: "critical",
      minApproveProbability: 9,
      concernActions: { made_up_concern: "allow" },
    });
    expect(garbage.allowedRules).toEqual([]);
    expect(garbage.maxAutoApproveRisk).toBe("medium");
    expect(garbage.minApproveProbability).toBe(AI_REVIEW_POLICY_LIMITS.maxProbability);
    // An unknown concern has no route into the result: the matrix starts from the known keys.
    expect(Object.keys(garbage.concernActions)).toEqual(AI_REVIEW_CONCERNS);
  });

  test("legacy v1.5.0 high/allow/0.5 values degrade safely under normalizeAiReviewPolicy", () => {
    const legacy = normalizeAiReviewPolicy({
      maxAutoApproveRisk: "high",
      minApproveProbability: 0.5,
      concernActions: {
        destructive: "allow",
        exfiltration: "escalate",
        ambiguous_intent: "allow",
      },
    });
    expect(legacy.maxAutoApproveRisk).toBe("medium");
    expect(legacy.minApproveProbability).toBe(0.6);
    expect(legacy.concernActions.destructive).toBe("reject");
    expect(legacy.concernActions.exfiltration).toBe("escalate");
    expect(legacy.concernActions.ambiguous_intent).toBe("escalate");
  });

  test("the normaliser clamps what a stored row cannot be refused for", () => {
    const clamped = normalizeAiReviewPolicy({
      allowedRules: Array.from({ length: 200 }, () => "  rule  "),
      minApproveProbability: 0.2,
      customInstructions: "x".repeat(5_000),
    });
    expect(clamped.allowedRules).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxRules);
    expect(clamped.allowedRules[0]).toBe("rule");
    expect(clamped.minApproveProbability).toBe(AI_REVIEW_POLICY_LIMITS.minProbability);
    expect(clamped.customInstructions).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars);
    expect(
      normalizeAiReviewPolicy({ deniedRules: ["y".repeat(AI_REVIEW_POLICY_LIMITS.maxRuleChars + 50)] }).deniedRules[0],
    ).toHaveLength(AI_REVIEW_POLICY_LIMITS.maxRuleChars);
  });
});

describe("settings masking keeps the policy and never the key (v1.5.0 Item 6)", () => {
  test("a masked read answers the sentinel and echoes the policy", () => {
    const masked = maskSettings({
      ...settingsWith(STORED),
      aiReview: { ...settingsWith(STORED).aiReview, policy: normalizeAiReviewPolicy({ maxAutoApproveRisk: "low" }) },
    });

    expect(masked.aiReview.apiKey).toBe(API_KEY_SENTINEL);
    expect(JSON.stringify(masked)).not.toContain(STORED);
    expect(masked.aiReview.policy?.maxAutoApproveRisk).toBe("low");
  });

  test("the persisted row keeps the policy while the empty key stays omitted", () => {
    const stored = aiReviewForStorage({
      ...settingsWith("").aiReview,
      policy: normalizeAiReviewPolicy({ maxAutoApproveRisk: "low" }),
    });

    expect("apiKey" in stored).toBe(false);
    expect(JSON.stringify(stored)).toContain("maxAutoApproveRisk");
    expect(stored.policy?.maxAutoApproveRisk).toBe("low");

    // Legacy "high" normalized before storage degrades safely to "medium" (AUD-V15-L05).
    const degraded = aiReviewForStorage({
      ...settingsWith("").aiReview,
      policy: normalizeAiReviewPolicy({ maxAutoApproveRisk: "high" }),
    });
    expect(degraded.policy?.maxAutoApproveRisk).toBe("medium");
  });

  test("the shipped default reads back with no key and the default policy", () => {
    const masked = maskSettings(DEFAULT_SETTINGS);
    expect(masked.aiReview.apiKey).toBe("");
    expect(masked.aiReview.policy).toEqual(DEFAULT_AI_REVIEW_POLICY);
  });
});

describe("aiReview.baseUrl SSRF validation (AUD-V15-H02)", () => {
  const NO_OPT_IN = new Set<string>();

  test("accepts public https: URLs and strips trailing slashes", () => {
    for (const url of [
      "https://jev.example.com",
      "https://jev.example.com/",
      "https://jev.example.com/v1///",
      "https://1.1.1.1/api",
      "https://172.15.0.1/api",
      "https://172.32.0.1/api",
    ]) {
      expect(aiReviewBaseUrlProblem(url, NO_OPT_IN)).toBeNull();
    }
    expect(validateAiReviewBaseUrl("https://jev.example.com///", NO_OPT_IN)).toBe("https://jev.example.com");
    expect(validateAiReviewBaseUrl("https://jev.example.com/v1/", NO_OPT_IN)).toBe("https://jev.example.com/v1");
  });

  test("rejects http: unless the exact origin is listed in AI_REVIEW_ALLOWED_HTTP_ORIGINS", () => {
    expect(aiReviewBaseUrlProblem("http://jev.example.com", NO_OPT_IN)).not.toBeNull();
    expect(aiReviewBaseUrlProblem("http://127.0.0.1:8080", NO_OPT_IN)).not.toBeNull();
    expect(aiReviewBaseUrlProblem("http://localhost:8080", NO_OPT_IN)).not.toBeNull();

    const allowed = parseAllowedHttpOrigins(
      "http://127.0.0.1:8080, http://localhost:9000/ignored-path ftp://bad.example http://u:p@127.0.0.1:7000 not-a-url",
    );
    expect(allowed.has("http://127.0.0.1:8080")).toBe(true);
    expect(allowed.has("http://localhost:9000")).toBe(true);
    expect(allowed.size).toBe(2);

    expect(aiReviewBaseUrlProblem("http://127.0.0.1:8080/v1", allowed)).toBeNull();
    expect(validateAiReviewBaseUrl("http://localhost:9000/", allowed)).toBe("http://localhost:9000");
    // Different port or host stays blocked.
    expect(aiReviewBaseUrlProblem("http://127.0.0.1:8081", allowed)).not.toBeNull();
    expect(aiReviewBaseUrlProblem("http://192.168.1.10:8080", allowed)).not.toBeNull();
  });

  test("rejects userinfo, query strings, fragments (including bare ? and #), and non-http schemes", () => {
    const disallowed = [
      "",
      "   ",
      "not-a-url",
      "ftp://jev.example.com",
      "file:///etc/passwd",
      "https://user:pass@jev.example.com",
      "https://user@jev.example.com",
      "https://jev.example.com?token=1",
      "https://jev.example.com?",
      "https://jev.example.com#frag",
      "https://jev.example.com#",
    ];
    for (const url of disallowed) {
      expect(aiReviewBaseUrlProblem(url, NO_OPT_IN)).not.toBeNull();
      let caught: unknown = null;
      try {
        validateAiReviewBaseUrl(url, NO_OPT_IN);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      expect((caught as ApiError).status).toBe(422);
      expect((caught as ApiError).code).toBe("invalid_settings");
    }
  });

  test("rejects loopback, RFC1918, metadata, CGNAT, link-local, ULA, and IPv4-mapped IPv6 literals", () => {
    const blocked = [
      "https://localhost",
      "https://sub.localhost",
      "https://127.0.0.1",
      "https://127.0.0.2:8443",
      "https://[::1]",
      "https://[::]",
      "https://0.0.0.0",
      "https://10.0.0.1",
      "https://10.255.255.254",
      "https://172.16.0.1",
      "https://172.31.255.254",
      "https://192.168.0.1",
      "https://192.168.1.50",
      "https://100.64.0.1",
      "https://169.254.169.254",
      "https://169.254.169.254/latest/meta-data",
      "https://224.0.0.1",
      "https://[fe80::1]",
      "https://[fc00::1]",
      "https://[fd12:3456::1]",
      "https://[ff02::1]",
      "https://[::ffff:127.0.0.1]",
      "https://[::ffff:169.254.169.254]",
      "https://[::ffff:10.0.0.1]",
      "https://[::ffff:192.168.1.1]",
      "https://[64:ff9b::127.0.0.1]",
      "https://[2002:7f00:0001::1]",
    ];
    for (const url of blocked) {
      expect(aiReviewBaseUrlProblem(url, NO_OPT_IN)).not.toBeNull();
    }
  });
});
