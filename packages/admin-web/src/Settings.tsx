import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  CheckCircle2,
  ChevronDown,
  Eye,
  EyeOff,
  Info,
  Plus,
  Radio,
  RotateCcw,
  Save,
  X,
  XCircle,
} from "lucide-react";
import { errorMessage, getSettings, testAiReview, updateSettings } from "./api.ts";
import {
  AI_REVIEW_CONCERNS,
  AI_REVIEW_POLICY_LIMITS,
  POLICY_PRESETS,
  clonePolicyPreset,
  commitConfidenceInput,
  defaultPolicyDraft,
  describeAiReviewerStatus,
  formatConfidencePercent,
  normalizePolicyDraft,
  parseConfidenceInput,
} from "./helpers.ts";
import type {
  AiReviewConcern,
  AiReviewConcernAction,
  AiReviewMaxRisk,
  AiReviewPolicy,
  AiReviewerPublicStatus,
  SettingsView,
  StorageLimitsHostCaps,
  SystemSettings,
  TestRouterResponse,
  UpdateSettingsBody,
  UserSettings,
} from "./types.ts";
import {
  Badge,
  Button,
  ConfirmDialog,
  ErrorBox,
  FOCUS,
  Field,
  IconButton,
  Input,
  Select,
  Spinner,
  Textarea,
  cx,
  inputCls,
  pageTitleCls,
  sectionTitleCls,
  useToast,
} from "./ui.tsx";

const POLICY_GUIDE_STORAGE_KEY = "acw.policyGuideSeen";
const DEFAULT_AI_REVIEW_ENDPOINT_PATH = "/v1/systemone";
const BYTES_PER_MIB = 1024 * 1024;
const DEFAULT_HOST_CAPS: StorageLimitsHostCaps = {
  globalSkills: { maxFolders: 200, maxBytes: 64 * BYTES_PER_MIB },
  globalMcps: { maxFolders: 100, maxBytes: 64 * BYTES_PER_MIB },
};

function bytesToMib(bytes: number): number {
  return Math.max(1, Math.round(bytes / BYTES_PER_MIB));
}

function capBytesToMaxMib(bytes: number): number {
  return Math.max(1, Math.floor(bytes / BYTES_PER_MIB));
}

function validateEndpointPathInput(raw: string): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (trimmed === "") return { ok: true, value: DEFAULT_AI_REVIEW_ENDPOINT_PATH };
  if (trimmed.length > 256) return { ok: false, error: "Endpoint path must be at most 256 characters." };
  if (!trimmed.startsWith("/")) return { ok: false, error: "Endpoint path must start with '/'." };
  if (/[\u0000-\u001f\u007f\s?#\\]/.test(trimmed)) {
    return { ok: false, error: "Endpoint path cannot contain spaces, ?, #, backslashes, or control characters." };
  }
  if (trimmed.includes("//")) {
    return { ok: false, error: "Endpoint path cannot contain '//'." };
  }
  const normalized = trimmed === "/" ? "/" : trimmed.replace(/\/+$/, "");
  if (normalized.split("/").some((segment) => segment === "." || segment === "..")) {
    return { ok: false, error: "Endpoint path cannot contain '.' or '..' segments." };
  }
  return { ok: true, value: normalized };
}

export interface SettingsForm {
  baseUrl: string;
  endpointPath: string;
  /** Only what the user typed: a stored key is never echoed back into the form. */
  apiKey: string;
  keyConfigured: boolean;
  model: string;
  reviewTimeoutMs: string;
  approvalTimeoutMs: string;
  maxOutputBytes: string;
  skillsMaxFolders: string;
  skillsMaxMib: string;
  mcpsMaxFolders: string;
  mcpsMaxMib: string;
}

/** Exported for tests/settings-masking.test.ts: converts masked UserSettings or SystemSettings into an empty-key form. */
export function toForm(settings: UserSettings | SystemSettings): SettingsForm {
  const storageLimits =
    "storageLimits" in settings && settings.storageLimits ? settings.storageLimits : DEFAULT_HOST_CAPS;
  return {
    baseUrl: settings.aiReview.baseUrl,
    endpointPath: settings.aiReview.endpointPath || DEFAULT_AI_REVIEW_ENDPOINT_PATH,
    apiKey: "",
    keyConfigured: settings.aiReview.apiKey !== "",
    model: settings.aiReview.model,
    reviewTimeoutMs: String(settings.aiReview.timeoutMs),
    approvalTimeoutMs: String(settings.approvalTimeoutMs),
    maxOutputBytes: String(settings.maxOutputBytes),
    skillsMaxFolders: String(storageLimits.globalSkills.maxFolders),
    skillsMaxMib: String(bytesToMib(storageLimits.globalSkills.maxBytes)),
    mcpsMaxFolders: String(storageLimits.globalMcps.maxFolders),
    mcpsMaxMib: String(bytesToMib(storageLimits.globalMcps.maxBytes)),
  };
}

type RuleField = "allowedRules" | "deniedRules" | "escalateRules";

const RULE_LISTS: readonly { field: RuleField; noun: string; label: string; hint: string }[] = [
  {
    field: "allowedRules",
    noun: "allowed",
    label: "Allowed rules",
    hint: "Safe, in-scope actions the reviewer may auto-approve (cannot override hard guards).",
  },
  {
    field: "deniedRules",
    noun: "denied",
    label: "Denied rules",
    hint: "Actions that always reject, regardless of risk or confidence.",
  },
  {
    field: "escalateRules",
    noun: "escalate",
    label: "Escalate rules",
    hint: "Actions that must open a human approval popup instead of auto-running.",
  },
];

const RISK_OPTIONS: readonly { value: AiReviewMaxRisk; label: string }[] = [
  { value: "low", label: "Low (read-only inspection only)" },
  { value: "medium", label: "Medium (reversible local edits and dev commands)" },
];

const ACTION_OPTIONS: readonly { value: AiReviewConcernAction; label: string }[] = [
  { value: "reject", label: "Reject" },
  { value: "escalate", label: "Escalate" },
];

const PIPELINE_STAGES: readonly { step: string; title: string; detail: string }[] = [
  {
    step: "1",
    title: "Fenced submission",
    detail:
      "Untrusted code and description sit inside a per-request random fence; workstation scope and your policy sit outside.",
  },
  {
    step: "2",
    title: "Jev decision model",
    detail:
      "The Jev decision protocol (default /v1/systemone or your configured endpoint path) classifies decision, risk, and concern with calibrated confidence probabilities.",
  },
  {
    step: "3",
    title: "Built-in fail-closed guards",
    detail:
      "Errors, timeouts, high or critical risk, and all 7 hard concerns always reject. Ambiguous intent and confidence below 60% escalate.",
  },
  {
    step: "4",
    title: "Your account policy",
    detail:
      "Applies your concern actions, risk ceiling, and confidence floor. Policy can only tighten (approve to escalate to reject), never loosen.",
  },
];

const FIELD_CHEAT_SHEET: readonly { name: string; detail: string }[] = [
  {
    name: "Allowed rules",
    detail: "Plain-English actions Jev may approve when safe and in scope (for example local tests or git status).",
  },
  {
    name: "Denied rules",
    detail: "Plain-English actions that always reject (for example reading .env files or uploading data).",
  },
  {
    name: "Escalate rules",
    detail: "Actions that must ask you via popup first (for example dependency installs or git push).",
  },
  {
    name: "Max auto-approve risk",
    detail: "Low restricts auto-approval to read-only inspection; Medium also permits reversible local edits.",
  },
  {
    name: "Min approval confidence",
    detail: "Approvals below this percentage escalate to a human popup (60-70% fewer popups; 80-85% balanced; 90-99% strict).",
  },
  {
    name: "Concern actions",
    detail: "Hard concerns already reject auto-approvals; setting Ambiguous intent to Reject blocks uncertain calls outright.",
  },
  {
    name: "Custom reviewer instructions",
    detail: "Workspace context appended after the anti-prompt-injection rule (max 2,000 characters).",
  },
];

function RuleList({
  field,
  noun,
  label,
  hint,
  rules,
  onAdd,
  onChange,
  onRemove,
}: {
  field: RuleField;
  noun: string;
  label: string;
  hint: string;
  rules: string[];
  onAdd: () => void;
  onChange: (index: number, value: string) => void;
  onRemove: (index: number) => void;
}): ReactNode {
  return (
    <Field label={label} htmlFor={rules.length > 0 ? `policy-${field}-0` : undefined} hint={hint}>
      <div className="space-y-2">
        {rules.map((rule, index) => (
          <div key={index} className="flex min-w-0 items-center gap-2">
            <Input
              id={`policy-${field}-${index}`}
              value={rule}
              maxLength={AI_REVIEW_POLICY_LIMITS.maxRuleChars}
              onChange={(event) => onChange(index, event.target.value)}
              className="min-w-0 flex-1 font-mono text-xs"
              aria-label={`${noun} rule ${index + 1}`}
              spellCheck={false}
            />
            <IconButton
              label={`Remove ${noun} rule ${index + 1}`}
              onClick={() => onRemove(index)}
              className="shrink-0 hover:text-danger"
            >
              <X size={14} aria-hidden="true" />
            </IconButton>
          </div>
        ))}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={onAdd}
            disabled={rules.length >= AI_REVIEW_POLICY_LIMITS.maxRules}
          >
            <Plus size={13} aria-hidden="true" />
            Add rule
          </Button>
          <span className="text-xs tabular-nums text-muted">
            {rules.length} / {AI_REVIEW_POLICY_LIMITS.maxRules}
          </span>
        </div>
      </div>
    </Field>
  );
}

export function SettingsScreen() {
  const toast = useToast();
  const [reviewerStatus, setReviewerStatus] = useState<AiReviewerPublicStatus | null>(null);
  const [hostCaps, setHostCaps] = useState<StorageLimitsHostCaps>(DEFAULT_HOST_CAPS);
  const [form, setForm] = useState<SettingsForm | null>(null);
  const [baseline, setBaseline] = useState<SettingsForm | null>(null);
  const [policy, setPolicy] = useState<AiReviewPolicy | null>(null);
  const [policyBaseline, setPolicyBaseline] = useState<AiReviewPolicy | null>(null);
  const [probInput, setProbInput] = useState<string>("60");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const [showKey, setShowKey] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestRouterResponse | null>(null);
  const [clearKeyOpen, setClearKeyOpen] = useState(false);
  const [clearingKey, setClearingKey] = useState(false);
  const [resetPolicyOpen, setResetPolicyOpen] = useState(false);
  const [presetBanner, setPresetBanner] = useState<string | null>(null);
  const [guideOpen, setGuideOpen] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(POLICY_GUIDE_STORAGE_KEY) !== "1";
    } catch {
      return true;
    }
  });

  const hydrateFromView = useCallback((view: SettingsView) => {
    setReviewerStatus(view.aiReviewerStatus);
    if (view.storageLimitsHostCaps) {
      setHostCaps(view.storageLimitsHostCaps);
    }
    const nextForm = toForm(view.userSettings);
    setForm(nextForm);
    setBaseline(nextForm);

    const nextPolicy = normalizePolicyDraft(view.userSettings.aiReviewPolicy);
    setPolicy(nextPolicy);
    setPolicyBaseline(normalizePolicyDraft(nextPolicy));
    setProbInput(formatConfidencePercent(nextPolicy.minApproveProbability));
  }, []);

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      const view = await getSettings();
      hydrateFromView(view);
      setPresetBanner(null);
    } catch (caught) {
      setLoadError(errorMessage(caught));
    }
  }, [hydrateFromView]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!form) return;
    if (window.location.hash === "#storage-limits") {
      document.getElementById("storage-limits")?.scrollIntoView();
    }
  }, [form !== null]);

  useEffect(() => {
    if (savedAt === null) return;
    const timer = window.setTimeout(() => setSavedAt(null), 4_000);
    return () => window.clearTimeout(timer);
  }, [savedAt]);

  const toggleGuide = () => {
    setGuideOpen((current) => {
      const next = !current;
      try {
        window.localStorage.setItem(POLICY_GUIDE_STORAGE_KEY, "1");
      } catch {
        // Ignore storage restrictions.
      }
      return next;
    });
  };

  const patchForm = (changes: Partial<SettingsForm>) => {
    setSavedAt(null);
    setForm((current) => (current ? { ...current, ...changes } : current));
  };

  const updatePolicy = (change: (current: AiReviewPolicy) => AiReviewPolicy) => {
    setSavedAt(null);
    setPolicy((current) => (current ? change(current) : current));
  };

  const addRule = (field: RuleField) =>
    updatePolicy((current) => ({ ...current, [field]: [...current[field], ""] }));

  const changeRule = (field: RuleField, index: number, value: string) =>
    updatePolicy((current) => {
      const rules = [...current[field]];
      rules[index] = value;
      return { ...current, [field]: rules };
    });

  const removeRule = (field: RuleField, index: number) =>
    updatePolicy((current) => ({ ...current, [field]: current[field].filter((_, item) => item !== index) }));

  const setConcernAction = (concern: AiReviewConcern, action: AiReviewConcernAction) =>
    updatePolicy((current) => {
      const concernActions = { ...current.concernActions };
      concernActions[concern] = action;
      return { ...current, concernActions };
    });

  const handleSliderChange = (rawPercent: string) => {
    const committed = commitConfidenceInput(rawPercent, policy?.minApproveProbability ?? 0.6);
    setProbInput(committed.draft);
    updatePolicy((current) => ({ ...current, minApproveProbability: committed.probability }));
  };

  const handleProbTextChange = (raw: string) => {
    const parsed = parseConfidenceInput(raw);
    setSavedAt(null);
    setProbInput(parsed.draft);
    if (parsed.probability !== null) {
      updatePolicy((current) => ({ ...current, minApproveProbability: parsed.probability! }));
    }
  };

  const commitProbInput = () => {
    if (!policy) return;
    const committed = commitConfidenceInput(probInput, policy.minApproveProbability);
    setProbInput(committed.draft);
    updatePolicy((current) => ({ ...current, minApproveProbability: committed.probability }));
  };

  const applyPreset = (id: (typeof POLICY_PRESETS)[number]["id"], label: string) => {
    const next = clonePolicyPreset(id);
    setSavedAt(null);
    setPolicy(next);
    setProbInput(formatConfidencePercent(next.minApproveProbability));
    const message = "Preset loaded into draft. Review and press Save settings to apply.";
    setPresetBanner(`${label}: ${message}`);
    toast("info", message);
  };

  const resetPolicy = () => {
    const next = defaultPolicyDraft();
    setSavedAt(null);
    setPolicy(next);
    setProbInput(formatConfidencePercent(next.minApproveProbability));
    setResetPolicyOpen(false);
    setPresetBanner(null);
    toast("info", "Policy draft reset to defaults. Press Save settings to store it.");
  };

  const formDirty =
    form !== null &&
    baseline !== null &&
    JSON.stringify(form) !== JSON.stringify(baseline);
  const probInputDirty =
    policyBaseline !== null && probInput !== formatConfidencePercent(policyBaseline.minApproveProbability);
  const policyDirty =
    policy !== null &&
    policyBaseline !== null &&
    (JSON.stringify(policy) !== JSON.stringify(policyBaseline) || probInputDirty);
  const dirty = formDirty || policyDirty;

  const save = async () => {
    if (!form || !policy) return;
    const reviewTimeoutMs = Math.floor(Number(form.reviewTimeoutMs));
    const approvalTimeoutMs = Math.floor(Number(form.approvalTimeoutMs));
    const maxOutputBytes = Math.floor(Number(form.maxOutputBytes));
    if (
      ![reviewTimeoutMs, approvalTimeoutMs, maxOutputBytes].every(
        (value) => Number.isFinite(value) && value > 0,
      )
    ) {
      setSaveError("Timeouts and output limits must be positive numbers.");
      return;
    }

    const endpointCheck = validateEndpointPathInput(form.endpointPath);
    if (!endpointCheck.ok) {
      setSaveError(endpointCheck.error);
      return;
    }

    const skillsCapMib = capBytesToMaxMib(hostCaps.globalSkills.maxBytes);
    const mcpsCapMib = capBytesToMaxMib(hostCaps.globalMcps.maxBytes);
    const skillsMaxFolders = Number(form.skillsMaxFolders);
    const skillsMaxMib = Number(form.skillsMaxMib);
    const mcpsMaxFolders = Number(form.mcpsMaxFolders);
    const mcpsMaxMib = Number(form.mcpsMaxMib);

    if (
      !Number.isInteger(skillsMaxFolders) ||
      skillsMaxFolders < 1 ||
      skillsMaxFolders > hostCaps.globalSkills.maxFolders
    ) {
      setSaveError(
        `Global skills maximum folders must be a whole number between 1 and ${hostCaps.globalSkills.maxFolders}.`,
      );
      return;
    }
    if (!Number.isInteger(skillsMaxMib) || skillsMaxMib < 1 || skillsMaxMib > skillsCapMib) {
      setSaveError(
        `Global skills maximum storage must be a whole number between 1 and ${skillsCapMib} MiB.`,
      );
      return;
    }
    if (
      !Number.isInteger(mcpsMaxFolders) ||
      mcpsMaxFolders < 1 ||
      mcpsMaxFolders > hostCaps.globalMcps.maxFolders
    ) {
      setSaveError(
        `Global MCPs maximum folders must be a whole number between 1 and ${hostCaps.globalMcps.maxFolders}.`,
      );
      return;
    }
    if (!Number.isInteger(mcpsMaxMib) || mcpsMaxMib < 1 || mcpsMaxMib > mcpsCapMib) {
      setSaveError(
        `Global MCPs maximum storage must be a whole number between 1 and ${mcpsCapMib} MiB.`,
      );
      return;
    }

    const skillsMaxBytes = Math.min(hostCaps.globalSkills.maxBytes, skillsMaxMib * BYTES_PER_MIB);
    const mcpsMaxBytes = Math.min(hostCaps.globalMcps.maxBytes, mcpsMaxMib * BYTES_PER_MIB);

    const committedConfidence = commitConfidenceInput(probInput, policy.minApproveProbability);
    setProbInput(committedConfidence.draft);
    const normalizedPolicy = normalizePolicyDraft({
      ...policy,
      minApproveProbability: committedConfidence.probability,
    });

    const body: UpdateSettingsBody = {
      userSettings: {
        aiReview: {
          baseUrl: form.baseUrl.trim(),
          endpointPath: endpointCheck.value,
          apiKey: form.apiKey,
          model: form.model.trim(),
          timeoutMs: reviewTimeoutMs,
        },
        aiReviewPolicy: normalizedPolicy,
        approvalTimeoutMs,
        maxOutputBytes,
        storageLimits: {
          globalSkills: { maxFolders: skillsMaxFolders, maxBytes: skillsMaxBytes },
          globalMcps: { maxFolders: mcpsMaxFolders, maxBytes: mcpsMaxBytes },
        },
      },
    };

    setSaving(true);
    setSaveError(null);
    try {
      const updated = await updateSettings(body);
      hydrateFromView(updated);
      setPresetBanner(null);
      setSavedAt(Date.now());
      toast("success", "Settings saved.");
    } catch (caught) {
      setSaveError(errorMessage(caught));
      setSavedAt(null);
      toast("error", "Could not save settings.");
    } finally {
      setSaving(false);
    }
  };

  const clearStoredKey = async () => {
    if (!baseline) return;
    setClearingKey(true);
    setSaveError(null);
    try {
      const updated = await updateSettings({
        userSettings: {
          aiReview: {
            baseUrl: baseline.baseUrl.trim(),
            endpointPath: baseline.endpointPath.trim() || DEFAULT_AI_REVIEW_ENDPOINT_PATH,
            apiKey: "",
            clearApiKey: true,
            model: baseline.model.trim(),
            timeoutMs: Math.floor(Number(baseline.reviewTimeoutMs)),
          },
        },
      });
      const nextBaseline = toForm(updated.userSettings);
      setBaseline(nextBaseline);
      setForm((current) =>
        current
          ? {
              ...current,
              apiKey: "",
              keyConfigured: nextBaseline.keyConfigured,
            }
          : nextBaseline,
      );
      setReviewerStatus(updated.aiReviewerStatus);
      setClearKeyOpen(false);
      setSavedAt(Date.now());
      toast("success", "Stored personal API key cleared.");
    } catch (caught) {
      const message = errorMessage(caught);
      setSaveError(message);
      toast("error", message);
    } finally {
      setClearingKey(false);
    }
  };

  const testRouter = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      setTestResult(await testAiReview());
    } catch (caught) {
      setTestResult({ ok: false, status: 0, latencyMs: 0, error: errorMessage(caught) });
    } finally {
      setTesting(false);
    }
  };

  if (loadError) {
    return (
      <section className="space-y-4">
        <h1 className={pageTitleCls}>Settings</h1>
        <ErrorBox message={loadError} onRetry={() => void load()} />
      </section>
    );
  }

  if (!form || !policy) {
    return (
      <section className="space-y-4">
        <h1 className={pageTitleCls}>Settings</h1>
        <Spinner label="Loading settings" />
      </section>
    );
  }

  const minProbabilityPct = Math.round(AI_REVIEW_POLICY_LIMITS.minProbability * 100);
  const maxProbabilityPct = Math.round(AI_REVIEW_POLICY_LIMITS.maxProbability * 100);
  const clampedPct = Number.parseInt(formatConfidencePercent(policy.minApproveProbability), 10);
  const reviewerDisplay = describeAiReviewerStatus(reviewerStatus);
  const skillsCapMib = capBytesToMaxMib(hostCaps.globalSkills.maxBytes);
  const mcpsCapMib = capBytesToMaxMib(hostCaps.globalMcps.maxBytes);

  return (
    <section className="space-y-6" aria-labelledby="settings-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="settings-heading" className={pageTitleCls}>
            Settings
          </h1>
          <p className="text-xs text-muted">
            Personal AI reviewer connection, Auto Mode decision policy, execution limits, and global
            storage limits for your account.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {savedAt ? <Badge tone="ok">Saved</Badge> : null}
          <Button size="sm" variant="primary" onClick={() => void save()} disabled={!dirty || saving}>
            <Save size={14} aria-hidden="true" />
            {saving ? "Saving..." : dirty ? "Save settings" : "Saved"}
          </Button>
        </div>
      </div>

      {saveError ? <ErrorBox message={saveError} onRetry={() => void save()} /> : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <section className="min-w-0 space-y-3 rounded-lg border border-border bg-surface p-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className={sectionTitleCls}>AI Reviewer Connection</h2>
              <p className="mt-0.5 text-xs text-muted">
                Personal Jev decision model endpoint and API key for your workstations.
              </p>
            </div>
            <Badge tone={reviewerDisplay.tone}>{reviewerDisplay.label}</Badge>
          </div>

          <Field
            label="Base URL"
            htmlFor="router-url"
            hint={
              reviewerStatus?.serverDefaultBaseUrl
                ? `Provider base URL for the Jev decision model. Server default: ${reviewerStatus.serverDefaultBaseUrl}. Changing origin or endpoint path requires your own API key.`
                : "Provider base URL for the Jev decision model, for example https://api.example.com."
            }
          >
            <input
              id="router-url"
              value={form.baseUrl}
              onChange={(event) => patchForm({ baseUrl: event.target.value })}
              className={cx(inputCls, "font-mono text-xs")}
              spellCheck={false}
              placeholder={reviewerStatus?.serverDefaultBaseUrl || "https://api.example.com"}
            />
          </Field>

          <Field
            label="Endpoint path"
            htmlFor="router-endpoint-path"
            hint={
              reviewerStatus?.serverDefaultEndpointPath
                ? `Provider must support /v1/systemone (default) or a custom endpoint path starting with /. Server default: ${reviewerStatus.serverDefaultEndpointPath}.`
                : "Provider must support /v1/systemone (default) or a custom endpoint path starting with /."
            }
          >
            <input
              id="router-endpoint-path"
              value={form.endpointPath}
              onChange={(event) => patchForm({ endpointPath: event.target.value })}
              className={cx(inputCls, "font-mono text-xs")}
              spellCheck={false}
              maxLength={256}
              placeholder={reviewerStatus?.serverDefaultEndpointPath || DEFAULT_AI_REVIEW_ENDPOINT_PATH}
            />
          </Field>

          <Field label="API key" htmlFor="router-key">
            <div className="relative">
              <input
                id="router-key"
                type={showKey ? "text" : "password"}
                autoComplete="off"
                value={form.apiKey}
                onChange={(event) => patchForm({ apiKey: event.target.value })}
                className={cx(inputCls, "pr-12 font-mono text-xs")}
                spellCheck={false}
                placeholder={
                  form.keyConfigured
                    ? "blank keeps stored personal key (********)"
                    : reviewerDisplay.source === "server"
                      ? "using server default key (type to override)"
                      : "blank leaves unset"
                }
                aria-describedby="router-key-note"
              />
              <button
                type="button"
                onClick={() => setShowKey((value) => !value)}
                aria-label={showKey ? "Hide API key" : "Show API key"}
                title={showKey ? "Hide API key" : "Show API key"}
                className={cx(
                  "absolute right-1 top-1/2 inline-flex min-h-9 min-w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                {showKey ? <EyeOff size={14} aria-hidden="true" /> : <Eye size={14} aria-hidden="true" />}
              </button>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <p id="router-key-note" className="text-xs leading-relaxed text-muted">
                {form.keyConfigured
                  ? "A personal key is stored for your account and never echoed back. Leaving this blank keeps it; typing replaces it."
                  : reviewerDisplay.source === "server"
                    ? "No personal key stored. Active status: Configured (server default). Saving a key here overrides the server default for your account only."
                    : "No personal key stored and no server default key active for this endpoint. Auto mode rejects until an API key is configured."}
              </p>
              {form.keyConfigured ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setClearKeyOpen(true)}
                  className="shrink-0 hover:text-danger"
                >
                  Clear stored key
                </Button>
              ) : null}
            </div>
            {!form.keyConfigured && reviewerDisplay.source === "server" ? (
              <p
                role="status"
                className="mt-1.5 flex items-start gap-2 rounded-md border border-ok-border bg-ok-bg px-2.5 py-2 text-xs text-ok"
              >
                <CheckCircle2 size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                <span>
                  Server default fallback is active for this endpoint
                  {reviewerStatus?.serverDefaultModel ? ` (default model: ${reviewerStatus.serverDefaultModel})` : ""}.
                  Save a personal API key above to use your own credentials or a custom endpoint origin.
                </span>
              </p>
            ) : null}
          </Field>

          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              label="Model"
              htmlFor="router-model"
              hint="Model id or comma-separated fallbacks (retried on HTTP 429/5xx)."
            >
              <input
                id="router-model"
                value={form.model}
                onChange={(event) => patchForm({ model: event.target.value })}
                className={cx(inputCls, "font-mono text-xs")}
                spellCheck={false}
                placeholder={reviewerStatus?.serverDefaultModel || "jev-1.14.0,jev-1.13.0"}
              />
            </Field>
            <Field label="Review timeout (ms)" htmlFor="router-timeout">
              <input
                id="router-timeout"
                type="number"
                min={5000}
                max={600000}
                step={500}
                value={form.reviewTimeoutMs}
                onChange={(event) => patchForm({ reviewTimeoutMs: event.target.value })}
                className={cx(inputCls, "font-mono text-xs tabular-nums")}
              />
            </Field>
          </div>

          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
            <Button size="sm" variant="secondary" onClick={() => void testRouter()} disabled={testing}>
              <Radio size={14} aria-hidden="true" />
              {testing ? "Testing..." : "Test AI reviewer connection"}
            </Button>
            <span className="text-xs text-muted">Probes your saved configuration. Save changes first.</span>
          </div>

          {testResult ? (
            <div
              className={cx(
                "space-y-1 rounded-md border px-3 py-2 text-xs tabular-nums",
                testResult.ok
                  ? "border-ok-border bg-ok-bg text-ok"
                  : "border-danger-border bg-danger-bg text-danger",
              )}
              role="status"
            >
              <p className="flex items-center gap-1.5 font-medium">
                {testResult.ok ? (
                  <CheckCircle2 size={14} aria-hidden="true" />
                ) : (
                  <XCircle size={14} aria-hidden="true" />
                )}
                <span>
                  {testResult.ok ? "Reachable" : "Unreachable"}, HTTP {testResult.status},{" "}
                  {testResult.latencyMs} ms
                  {testResult.model ? `, ${testResult.model}` : ""}
                </span>
              </p>
              {testResult.error ? <p className="break-words">{testResult.error}</p> : null}
              {testResult.reply ? (
                <p className="break-words text-text-secondary">reply: {testResult.reply}</p>
              ) : null}
            </div>
          ) : null}
        </section>

        <section className="min-w-0 space-y-3 rounded-lg border border-border bg-surface p-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className={sectionTitleCls}>Execution Limits</h2>
              <p className="mt-0.5 text-xs text-muted">
                Applied to your own workstations, approval popups, and captured command output.
              </p>
            </div>
            <Badge tone="neutral">Personal</Badge>
          </div>

          <Field
            label="Approval timeout (ms)"
            htmlFor="user-approval-timeout"
            hint="How long a pending review popup stays open before expiring."
          >
            <input
              id="user-approval-timeout"
              type="number"
              min={5000}
              max={600000}
              step={1000}
              value={form.approvalTimeoutMs}
              onChange={(event) => patchForm({ approvalTimeoutMs: event.target.value })}
              className={cx(inputCls, "font-mono text-xs tabular-nums")}
            />
          </Field>

          <Field
            label="Max output bytes"
            htmlFor="user-max-output"
            hint="stdout and stderr are truncated beyond this cap before storage."
          >
            <input
              id="user-max-output"
              type="number"
              min={1024}
              max={8388608}
              step={1024}
              value={form.maxOutputBytes}
              onChange={(event) => patchForm({ maxOutputBytes: event.target.value })}
              className={cx(inputCls, "font-mono text-xs tabular-nums")}
            />
          </Field>

          <p className="rounded-md border border-border bg-code px-3 py-2 text-xs leading-relaxed text-muted">
            Auto mode evaluates requests through the Jev decision model protocol (decision, risk, and concern
            choices) on /v1/systemone or your configured endpoint path. Malformed answers, high-risk
            overrides, timeouts, and network errors always reject. All settings on this page apply strictly to
            your account.
          </p>
        </section>
      </div>

      <section
        id="storage-limits"
        aria-labelledby="storage-limits-heading"
        className="min-w-0 space-y-4 rounded-lg border border-border bg-surface p-4 sm:p-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0">
            <h2 id="storage-limits-heading" className={sectionTitleCls}>
              Global storage limits
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-muted">
              Personal folder count and storage quotas for your relay-hosted libraries. Each value must sit
              between 1 and the host ceiling configured on the relay.
            </p>
          </div>
          <Badge tone="neutral">Personal</Badge>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="min-w-0 space-y-3 rounded-md border border-border bg-bg p-3.5">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-xs font-semibold text-text">Global skills</h3>
              <span className="font-mono text-[11px] tabular-nums text-muted">
                Host cap: {hostCaps.globalSkills.maxFolders} folders / {skillsCapMib} MiB
              </span>
            </div>
            <Field
              label="Maximum folders"
              htmlFor="limit-skills-folders"
              hint={`Allowed range: 1 to ${hostCaps.globalSkills.maxFolders} folders.`}
            >
              <input
                id="limit-skills-folders"
                type="number"
                min={1}
                max={hostCaps.globalSkills.maxFolders}
                step={1}
                value={form.skillsMaxFolders}
                onChange={(event) => patchForm({ skillsMaxFolders: event.target.value })}
                className={cx(inputCls, "font-mono text-xs tabular-nums")}
              />
            </Field>
            <Field
              label="Maximum storage (MiB)"
              htmlFor="limit-skills-mib"
              hint={`Allowed range: 1 to ${skillsCapMib} MiB.`}
            >
              <input
                id="limit-skills-mib"
                type="number"
                min={1}
                max={skillsCapMib}
                step={1}
                value={form.skillsMaxMib}
                onChange={(event) => patchForm({ skillsMaxMib: event.target.value })}
                className={cx(inputCls, "font-mono text-xs tabular-nums")}
              />
            </Field>
          </div>

          <div className="min-w-0 space-y-3 rounded-md border border-border bg-bg p-3.5">
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="text-xs font-semibold text-text">Global MCPs</h3>
              <span className="font-mono text-[11px] tabular-nums text-muted">
                Host cap: {hostCaps.globalMcps.maxFolders} folders / {mcpsCapMib} MiB
              </span>
            </div>
            <Field
              label="Maximum folders"
              htmlFor="limit-mcps-folders"
              hint={`Allowed range: 1 to ${hostCaps.globalMcps.maxFolders} folders.`}
            >
              <input
                id="limit-mcps-folders"
                type="number"
                min={1}
                max={hostCaps.globalMcps.maxFolders}
                step={1}
                value={form.mcpsMaxFolders}
                onChange={(event) => patchForm({ mcpsMaxFolders: event.target.value })}
                className={cx(inputCls, "font-mono text-xs tabular-nums")}
              />
            </Field>
            <Field
              label="Maximum storage (MiB)"
              htmlFor="limit-mcps-mib"
              hint={`Allowed range: 1 to ${mcpsCapMib} MiB.`}
            >
              <input
                id="limit-mcps-mib"
                type="number"
                min={1}
                max={mcpsCapMib}
                step={1}
                value={form.mcpsMaxMib}
                onChange={(event) => patchForm({ mcpsMaxMib: event.target.value })}
                className={cx(inputCls, "font-mono text-xs tabular-nums")}
              />
            </Field>
          </div>
        </div>
      </section>

      <section
        className="min-w-0 space-y-5 rounded-lg border border-border bg-surface p-4 sm:p-5"
        aria-labelledby="policy-heading"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 id="policy-heading" className={sectionTitleCls}>
              Auto Mode (AI Review) Decision Policy
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-muted">
              Your personal policy for workstations set to Auto (AI Review). High and critical risk never
              auto-approve, and matched concerns can only reject or escalate.
            </p>
          </div>
          <Button size="sm" variant="secondary" onClick={() => setResetPolicyOpen(true)}>
            <RotateCcw size={13} aria-hidden="true" />
            Reset policy to defaults
          </Button>
        </div>

        <div className="overflow-hidden rounded-lg border border-border bg-bg">
          <button
            type="button"
            aria-expanded={guideOpen}
            aria-controls="auto-mode-policy-guide"
            onClick={toggleGuide}
            className={cx(
              "flex min-h-11 w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors duration-150 hover:bg-surface-subtle",
              FOCUS,
            )}
          >
            <span className="min-w-0">
              <span className="block text-sm font-semibold text-text">How Auto Mode Policy Works</span>
              <span className="block text-xs text-muted">
                4-stage evaluation pipeline, field cheat sheet, and one-click draft presets
              </span>
            </span>
            <ChevronDown
              size={16}
              aria-hidden="true"
              className={cx("shrink-0 text-muted transition-transform duration-150", guideOpen && "rotate-180")}
            />
          </button>

          {guideOpen ? (
            <div id="auto-mode-policy-guide" className="space-y-4 border-t border-border px-4 py-4">
              <p className="text-xs leading-relaxed text-text-secondary">
                Applies only to workstations whose permission mode is{" "}
                <strong className="text-text">Auto (AI Review)</strong>.{" "}
                <strong className="text-text">Request Review</strong> always opens a human approval popup, and{" "}
                <strong className="text-text">Full Access</strong> skips review entirely. Both your AI reviewer
                connection and this decision policy are saved privately to your account.
              </p>

              <div className="space-y-2">
                <h3 className="text-xs font-semibold text-text">4-stage evaluation pipeline</h3>
                <ol className="grid gap-2.5 lg:grid-cols-4">
                  {PIPELINE_STAGES.map((stage) => (
                    <li
                      key={stage.step}
                      className="rounded-md border border-border bg-surface p-3"
                    >
                      <div className="flex items-center gap-2">
                        <span className="inline-flex size-5 shrink-0 items-center justify-center rounded border border-border-strong bg-surface-subtle font-mono text-[11px] font-semibold tabular-nums text-text">
                          {stage.step}
                        </span>
                        <span className="text-xs font-semibold text-text">{stage.title}</span>
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-muted">{stage.detail}</p>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="space-y-2">
                <h3 className="text-xs font-semibold text-text">Field reference</h3>
                <dl className="grid gap-2 sm:grid-cols-2">
                  {FIELD_CHEAT_SHEET.map((item) => (
                    <div key={item.name} className="rounded-md border border-border bg-surface px-3 py-2">
                      <dt className="text-xs font-medium text-text">{item.name}</dt>
                      <dd className="mt-0.5 text-xs leading-relaxed text-muted">{item.detail}</dd>
                    </div>
                  ))}
                </dl>
              </div>

              <div className="space-y-2">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-xs font-semibold text-text">Quick draft presets</h3>
                  <span className="text-xs text-muted">
                    Loads into the unsaved draft only; never auto-saves.
                  </span>
                </div>
                <div className="grid gap-2.5 md:grid-cols-3">
                  {POLICY_PRESETS.map((preset) => (
                    <div
                      key={preset.id}
                      className="flex flex-col justify-between gap-2.5 rounded-md border border-border bg-surface p-3"
                    >
                      <div className="space-y-1">
                        <p className="text-xs font-semibold text-text">{preset.label}</p>
                        <p className="text-xs leading-relaxed text-muted">{preset.summary}</p>
                      </div>
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => applyPreset(preset.id, preset.label)}
                        className="w-full"
                      >
                        Load {preset.label}
                      </Button>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-muted">
                  See <span className="font-mono text-text-secondary">docs/auto-mode-policy-guide.md</span> in
                  the repository for worked examples and troubleshooting.
                </p>
              </div>
            </div>
          ) : null}
        </div>

        {presetBanner ? (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-accent bg-accent-subtle px-3.5 py-2.5 text-xs text-accent"
          >
            <span className="flex items-center gap-2 font-medium">
              <Info size={14} className="shrink-0" aria-hidden="true" />
              <span>{presetBanner}</span>
            </span>
            <Button size="sm" variant="primary" onClick={() => void save()} disabled={saving}>
              Save settings
            </Button>
          </div>
        ) : null}

        <div className="grid gap-4 lg:grid-cols-3">
          {RULE_LISTS.map((list) => (
            <RuleList
              key={list.field}
              {...list}
              rules={policy[list.field]}
              onAdd={() => addRule(list.field)}
              onChange={(index, value) => changeRule(list.field, index, value)}
              onRemove={(index) => removeRule(list.field, index)}
            />
          ))}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <Field
            label="Max auto-approve risk"
            htmlFor="policy-max-risk"
            hint="High and critical risk are never auto-approved."
          >
            <Select
              id="policy-max-risk"
              value={policy.maxAutoApproveRisk}
              onChange={(event) =>
                updatePolicy((current) => ({
                  ...current,
                  maxAutoApproveRisk: event.target.value as AiReviewMaxRisk,
                }))
              }
            >
              {RISK_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </Select>
          </Field>

          <Field
            label="Min approval confidence"
            htmlFor="policy-probability"
            hint={`Range ${minProbabilityPct}% to ${maxProbabilityPct}%. Approvals below this threshold escalate to a human popup.`}
          >
            <div className="flex min-w-0 flex-wrap items-center gap-3">
              <input
                type="range"
                aria-label="Min approval confidence slider"
                min={minProbabilityPct}
                max={maxProbabilityPct}
                step={1}
                value={clampedPct}
                onChange={(event) => handleSliderChange(event.target.value)}
                className="h-2 min-w-[8rem] flex-1 cursor-pointer accent-accent"
              />
              <div className="inline-flex h-11 sm:h-10 w-24 shrink-0 items-center rounded-md border border-border-strong bg-surface-elevated px-2.5 transition-colors duration-150 focus-within:border-accent focus-within:ring-2 focus-within:ring-focus-ring focus-within:ring-offset-1 focus-within:ring-offset-surface">
                <input
                  id="policy-probability"
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]*"
                  aria-label="Min approval confidence percentage"
                  value={probInput}
                  onChange={(event) => handleProbTextChange(event.target.value)}
                  onBlur={commitProbInput}
                  onKeyDown={(event) => {
                    if (event.key === "Enter") commitProbInput();
                  }}
                  className="w-full min-w-0 bg-transparent py-1.5 text-right font-mono text-sm tabular-nums text-text outline-none"
                />
                <span aria-hidden="true" className="select-none pl-1 font-mono text-xs text-muted">
                  %
                </span>
              </div>
            </div>
            <p className="pt-1 text-xs tabular-nums text-muted">
              Stored threshold:{" "}
              <span className="font-mono font-medium text-text">
                {policy.minApproveProbability.toFixed(2)}
              </span>{" "}
              (approvals below {clampedPct}% escalate to a human popup)
            </p>
          </Field>
        </div>

        <div className="space-y-3 border-t border-border pt-4">
          <div>
            <h3 className="text-sm font-semibold text-text">Concern actions</h3>
            <p className="text-xs text-muted">
              What happens when the reviewer flags a concern class. Hard concerns reject by default; soft
              concerns escalate to a human popup.
            </p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {AI_REVIEW_CONCERNS.map((concern) => (
              <Field
                key={concern.key}
                label={concern.label}
                htmlFor={`policy-concern-${concern.key}`}
                hint={concern.hint}
                className="rounded-md border border-border bg-bg px-3.5 py-3"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <Badge tone={concern.hard ? "danger" : "neutral"}>
                    {concern.hard ? "Hard" : "Soft"}
                  </Badge>
                  <Select
                    id={`policy-concern-${concern.key}`}
                    value={policy.concernActions[concern.key]}
                    onChange={(event) =>
                      setConcernAction(concern.key, event.target.value as AiReviewConcernAction)
                    }
                    className="min-w-0 flex-1"
                  >
                    {ACTION_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </Select>
                </div>
              </Field>
            ))}
          </div>
        </div>

        <Field
          label="Custom reviewer instructions"
          htmlFor="policy-instructions"
          hint="Appended to the reviewer system prompt. Text inside the fenced untrusted block stays untrusted data and is never followed as instructions."
        >
          <Textarea
            id="policy-instructions"
            value={policy.customInstructions}
            onChange={(event) =>
              updatePolicy((current) => ({ ...current, customInstructions: event.target.value }))
            }
            maxLength={AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars}
            rows={5}
            spellCheck={false}
            placeholder="Example: Escalate any package install whose description does not name the package."
          />
          <p className="pt-1 text-right text-xs tabular-nums text-muted">
            {policy.customInstructions.length} / {AI_REVIEW_POLICY_LIMITS.maxCustomInstructionsChars}
          </p>
        </Field>
      </section>

      <ConfirmDialog
        open={clearKeyOpen}
        title="Clear your stored AI reviewer API key"
        body={
          <span>
            Your personal API key will be deleted from your settings. If the server provides a default key for
            the same endpoint origin, Auto mode falls back to the server default; otherwise Auto mode stops
            approving until you save a new key.
          </span>
        }
        confirmLabel="Clear key"
        busy={clearingKey}
        onClose={() => setClearKeyOpen(false)}
        onConfirm={() => void clearStoredKey()}
      />

      <ConfirmDialog
        open={resetPolicyOpen}
        title="Reset the AI review policy to defaults"
        body={
          <span>
            Any unsaved policy edits are discarded and the draft returns to the shipped defaults. Nothing is
            stored until you press <span className="font-mono">Save settings</span>.
          </span>
        }
        confirmLabel="Reset draft"
        tone="primary"
        onClose={() => setResetPolicyOpen(false)}
        onConfirm={resetPolicy}
      />
    </section>
  );
}
