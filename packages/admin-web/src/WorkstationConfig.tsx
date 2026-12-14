import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronUp,
  Folder,
  FolderOpen,
  Home,
  KeyRound,
  Lock,
  Monitor,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  X,
} from "lucide-react";
import { ApiError, api, errorMessage } from "./api.ts";
import { DEFAULT_BLOCKED_COMMANDS } from "./defaults.ts";
import {
  describeConfigSync,
  describeShellStatus,
  folderInScope,
  isAutomaticShell,
  normalizeFolderPath,
} from "./helpers.ts";
import type { ConfigSyncBanner, ConfigSyncNotice } from "./helpers.ts";
import type {
  DirListing,
  LiveWorkstation,
  PermissionMode,
  ProcStatus,
  RotateWorkstationTokenResponse,
  ShellKind,
  ShellPreference,
  SyncConfigResponse,
  Workstation,
  WorkstationPatchResponse,
  WorkstationProcessesResponse,
} from "./types.ts";
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  ErrorBox,
  FOCUS,
  Field,
  IconButton,
  Modal,
  Select,
  Spinner,
  cx,
  formatDateTime,
  inputCls,
  labelCls,
  pageTitleCls,
  permissionBadge,
  sectionTitleCls,
  useToast,
} from "./ui.tsx";

const SHELLS: { value: ShellKind; label: string }[] = [
  { value: "pwsh", label: "PowerShell 7 (pwsh)" },
  { value: "powershell", label: "Windows PowerShell" },
  { value: "cmd", label: "Command Prompt (cmd)" },
  { value: "git-bash", label: "Git Bash" },
  { value: "bash", label: "bash" },
  { value: "zsh", label: "zsh" },
  { value: "custom", label: "Custom executable" },
];

const PROC_STATUS_TONES: Record<ProcStatus, "neutral" | "accent" | "ok" | "warn" | "danger"> = {
  running: "ok",
  stopping: "warn",
  exited: "neutral",
  stopped: "neutral",
  killed: "danger",
};

interface FormState {
  name: string;
  activeFolder: string;
  allowedDirectories: string[];
  localSkillsDirs: string[];
  localMcpsDirs: string[];
  blockedCommands: string[];
  blockedCommandsEnabled: boolean;
  directoryScopeEnabled: boolean;
  symlinkGuardEnabled: boolean;
  secretFileFilterEnabled: boolean;
  childEnvSanitizationEnabled: boolean;
  shell: ShellKind | "auto";
  customPath: string;
  args: string;
}

type BrowserTarget =
  | { kind: "activeFolder" }
  | { kind: "allowedDir"; index?: number }
  | { kind: "skillsDir"; index?: number }
  | { kind: "mcpsDir"; index?: number };

function toForm(workstation: LiveWorkstation): FormState {
  return {
    name: workstation.name,
    activeFolder: workstation.activeFolder ?? "",
    allowedDirectories: [...workstation.allowedDirectories],
    localSkillsDirs: [...workstation.localSkillsDirs],
    localMcpsDirs: [...(workstation.localMcpsDirs ?? [])],
    blockedCommands: [...workstation.blockedCommands],
    blockedCommandsEnabled: workstation.blockedCommandsEnabled !== false,
    directoryScopeEnabled: workstation.directoryScopeEnabled !== false,
    symlinkGuardEnabled: workstation.symlinkGuardEnabled !== false,
    secretFileFilterEnabled: workstation.secretFileFilterEnabled !== false,
    childEnvSanitizationEnabled: workstation.childEnvSanitizationEnabled !== false,
    shell: isAutomaticShell(workstation.shellPreference) ? "auto" : workstation.shellPreference.shell,
    customPath: workstation.shellPreference.customPath ?? "",
    args: (workstation.shellPreference.args ?? []).join(" "),
  };
}

function sameForm(left: FormState, right: FormState): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function toastKind(kind: ConfigSyncNotice["kind"]): "success" | "error" | "info" {
  return kind === "warning" ? "error" : kind;
}

export function WorkstationConfig({
  workstation,
  onBack,
  onSaved,
  onRefresh,
  onOpenProcesses,
}: {
  workstation: LiveWorkstation;
  onBack: () => void;
  onSaved: (workstation: Workstation) => void;
  onRefresh: () => void;
  onOpenProcesses?: (workstationId: string) => void;
}) {
  const toast = useToast();
  const [form, setForm] = useState<FormState>(() => toForm(workstation));
  const [baseline, setBaseline] = useState<FormState>(() => toForm(workstation));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [browserTarget, setBrowserTarget] = useState<BrowserTarget | null>(null);
  const [fullAccessOpen, setFullAccessOpen] = useState(false);
  const [fullAccessError, setFullAccessError] = useState<string | null>(null);
  const [permissionBusy, setPermissionBusy] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [rotateBusy, setRotateBusy] = useState(false);
  const [rotatedToken, setRotatedToken] = useState<{ token: string; disconnected: boolean } | null>(null);
  const [rotateDisconnectWarn, setRotateDisconnectWarn] = useState<string | null>(null);
  const [resetBlockedOpen, setResetBlockedOpen] = useState(false);
  const [reloadOpen, setReloadOpen] = useState(false);
  const [leaveOpen, setLeaveOpen] = useState(false);
  const [stale, setStale] = useState(false);
  const [syncBanner, setSyncBanner] = useState<ConfigSyncBanner | null>(null);
  const [retryingSync, setRetryingSync] = useState(false);

  const dirty = !sameForm(form, baseline);

  const seed = useCallback((source: LiveWorkstation, options: { clearError?: boolean } = {}) => {
    const next = toForm(source);
    setForm(next);
    setBaseline(next);
    if (options.clearError !== false) setError(null);
    setStale(false);
  }, []);

  const seededFrom = useRef(workstation);
  useEffect(() => {
    if (seededFrom.current === workstation) return;
    const switched = seededFrom.current.id !== workstation.id;
    seededFrom.current = workstation;
    if (switched) {
      setSyncBanner(null);
      setRotateDisconnectWarn(null);
      seed(workstation, { clearError: true });
      return;
    }
    const incoming = toForm(workstation);
    if (dirty) {
      if (!sameForm(incoming, baseline)) setStale(true);
      return;
    }
    if (!sameForm(incoming, baseline)) {
      seed(workstation, { clearError: false });
    }
  }, [workstation, dirty, baseline, seed]);

  const badge = permissionBadge(workstation.permissionMode);
  const fullAccess = workstation.permissionMode === "full_access";

  const pathInScope = !form.directoryScopeEnabled || folderInScope(form.activeFolder, form.allowedDirectories);
  const shellStatus = describeShellStatus({
    osPlatform: workstation.osPlatform,
    shellPreference: workstation.shellPreference,
    resolvedShell: workstation.resolvedShell,
  });
  const shellPathError =
    form.shell === "custom" && form.customPath.trim() === ""
      ? "A custom shell needs the full path of its executable."
      : null;

  const skillsScopeEntry = form.directoryScopeEnabled
    ? (form.localSkillsDirs
        .map((directory) => directory.trim())
        .filter(Boolean)
        .find((directory) => !folderInScope(directory, form.allowedDirectories)) ?? null)
    : null;
  const skillsScopeError = skillsScopeEntry
    ? `"${skillsScopeEntry}" is not inside this workstation's allowed directories. Add it to Allowed directories first.`
    : null;

  const mcpsScopeEntry = form.directoryScopeEnabled
    ? (form.localMcpsDirs
        .map((directory) => directory.trim())
        .filter(Boolean)
        .find((directory) => !folderInScope(directory, form.allowedDirectories)) ?? null)
    : null;
  const mcpsScopeError = mcpsScopeEntry
    ? `"${mcpsScopeEntry}" is not inside this workstation's allowed directories. Add it to Allowed directories first.`
    : null;
  const hasValidationError = Boolean(shellPathError || skillsScopeError || mcpsScopeError);

  const disabledSecurityBuiltIns = [
    !form.directoryScopeEnabled ? "Directory scope guard" : null,
    !form.symlinkGuardEnabled ? "Symlink escape protection" : null,
    !form.secretFileFilterEnabled ? "Secret file filter" : null,
    !form.childEnvSanitizationEnabled ? "Child env sanitization" : null,
    !form.blockedCommandsEnabled ? "Blocked commands" : null,
  ].filter((item): item is string => item !== null);

  const defaultPatterns = new Set(DEFAULT_BLOCKED_COMMANDS);
  const customPatterns = form.blockedCommands
    .map((pattern, index) => ({ pattern, index }))
    .filter(({ pattern }) => !defaultPatterns.has(pattern.trim()));

  const patch = (changes: Partial<FormState>) => setForm((current) => ({ ...current, ...changes }));

  const browserInitialPath = (() => {
    if (!browserTarget) return form.activeFolder || undefined;
    if (browserTarget.kind === "activeFolder") return form.activeFolder || undefined;
    if (browserTarget.kind === "allowedDir" && browserTarget.index !== undefined) {
      return form.allowedDirectories[browserTarget.index] || form.activeFolder || undefined;
    }
    if (browserTarget.kind === "skillsDir" && browserTarget.index !== undefined) {
      return form.localSkillsDirs[browserTarget.index] || form.activeFolder || undefined;
    }
    if (browserTarget.kind === "mcpsDir" && browserTarget.index !== undefined) {
      return form.localMcpsDirs[browserTarget.index] || form.activeFolder || undefined;
    }
    return form.activeFolder || undefined;
  })();

  const browserTitle = (() => {
    if (!browserTarget || browserTarget.kind === "activeFolder") return "Choose active folder";
    if (browserTarget.kind === "allowedDir") return "Choose allowed directory";
    if (browserTarget.kind === "skillsDir") return "Choose local skills directory";
    return "Choose local MCP directory";
  })();

  const handleBrowserPick = (pickedPath: string) => {
    if (!browserTarget) return;
    if (browserTarget.kind === "activeFolder") {
      patch({ activeFolder: pickedPath });
      return;
    }
    if (browserTarget.kind === "allowedDir") {
      const next = [...form.allowedDirectories];
      if (browserTarget.index !== undefined) next[browserTarget.index] = pickedPath;
      else next.push(pickedPath);
      patch({ allowedDirectories: next });
      return;
    }
    if (browserTarget.kind === "skillsDir") {
      const next = [...form.localSkillsDirs];
      if (browserTarget.index !== undefined) next[browserTarget.index] = pickedPath;
      else next.push(pickedPath);
      patch({ localSkillsDirs: next });
      return;
    }
    const next = [...form.localMcpsDirs];
    if (browserTarget.index !== undefined) next[browserTarget.index] = pickedPath;
    else next.push(pickedPath);
    patch({ localMcpsDirs: next });
  };

  const save = async () => {
    if (hasValidationError) return;
    setSaving(true);
    setError(null);
    const shellPreference: ShellPreference =
      form.shell === "auto"
        ? { shell: "custom" }
        : form.shell === "custom"
          ? {
              shell: "custom",
              customPath: form.customPath.trim(),
              ...(form.args.trim() ? { args: form.args.trim().split(/\s+/) } : {}),
            }
          : { shell: form.shell };
    try {
      const data = await api.patch<WorkstationPatchResponse>(
        `/workstations/${encodeURIComponent(workstation.id)}`,
        {
          name: form.name.trim(),
          activeFolder: form.activeFolder.trim() || null,
          allowedDirectories: form.allowedDirectories.map((directory) => directory.trim()).filter(Boolean),
          localSkillsDirs: form.localSkillsDirs.map((directory) => directory.trim()).filter(Boolean),
          localMcpsDirs: form.localMcpsDirs.map((directory) => directory.trim()).filter(Boolean),
          blockedCommands: form.blockedCommands.map((pattern) => pattern.trim()).filter(Boolean),
          blockedCommandsEnabled: form.blockedCommandsEnabled,
          directoryScopeEnabled: form.directoryScopeEnabled,
          symlinkGuardEnabled: form.symlinkGuardEnabled,
          secretFileFilterEnabled: form.secretFileFilterEnabled,
          childEnvSanitizationEnabled: form.childEnvSanitizationEnabled,
          shellPreference,
        },
      );
      const updated: LiveWorkstation = { ...workstation, ...data.workstation };
      onSaved(data.workstation);
      seed(updated);
      const outcome = describeConfigSync({ online: updated.online, sync: data.sync });
      setSyncBanner(outcome.banner);
      toast(toastKind(outcome.kind), outcome.toast);
      onRefresh();
    } catch (caught) {
      const message =
        caught instanceof ApiError && caught.status === 422
          ? `${caught.code}: ${caught.message}`
          : errorMessage(caught);
      setError(message);
      toast("error", message);
    } finally {
      setSaving(false);
    }
  };

  const retrySync = async () => {
    setRetryingSync(true);
    try {
      const data = await api.post<SyncConfigResponse>(
        `/workstations/${encodeURIComponent(workstation.id)}/sync-config`,
      );
      const outcome = describeConfigSync({ online: workstation.online, sync: data.sync });
      setSyncBanner(outcome.banner);
      toast(toastKind(outcome.kind), outcome.toast);
    } catch (caught) {
      const message = errorMessage(caught);
      setSyncBanner({ tone: "warn", title: "Could not push the configuration", detail: message, retry: true });
      toast("error", message);
    } finally {
      setRetryingSync(false);
      onRefresh();
    }
  };

  const applyPermission = async (
    mode: PermissionMode,
    acknowledge = false,
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    setPermissionBusy(true);
    setError(null);
    try {
      const data = await api.patch<WorkstationPatchResponse>(
        `/workstations/${encodeURIComponent(workstation.id)}`,
        acknowledge
          ? { permissionMode: mode, acknowledge: "ENABLE FULL ACCESS", iUnderstand: true }
          : { permissionMode: mode },
      );
      const updated: LiveWorkstation = { ...workstation, ...data.workstation };
      onSaved(data.workstation);
      const outcome = describeConfigSync({ online: updated.online, sync: data.sync });
      setSyncBanner(outcome.banner);
      if (outcome.kind === "warning") {
        toast("error", outcome.toast);
      } else {
        const modeSummary =
          mode === "full_access"
            ? "Full Access enabled. Every request now runs without review."
            : `Permission mode set to ${permissionBadge(mode).label}.`;
        const syncNote = !updated.online
          ? " Workstation is offline; it will sync on next connect."
          : data.sync?.delivered && data.sync?.acknowledged
            ? " Synced to agent."
            : data.sync?.delivered
              ? " Pushed to agent (not yet acknowledged)."
              : "";
        toast(toastKind(outcome.kind), `${modeSummary}${syncNote}`);
      }
      onRefresh();
      return { ok: true };
    } catch (caught) {
      const message =
        caught instanceof ApiError && caught.status === 422
          ? `${caught.code}: ${caught.message}`
          : errorMessage(caught);
      setError(message);
      toast("error", message);
      return { ok: false, error: message };
    } finally {
      setPermissionBusy(false);
    }
  };

  const chooseMode = (mode: PermissionMode) => {
    if (mode === workstation.permissionMode) return;
    if (mode === "full_access") {
      setFullAccessError(null);
      setFullAccessOpen(true);
      return;
    }
    void applyPermission(mode);
  };

  const rotateToken = async () => {
    setRotateBusy(true);
    try {
      const data = await api.post<RotateWorkstationTokenResponse>(
        `/workstations/${encodeURIComponent(workstation.id)}/rotate-token`,
      );
      const disconnected = data.disconnected === true;
      setRotatedToken({ token: data.agentToken, disconnected });
      setRotateOpen(false);
      if (data.workstation) onSaved(data.workstation);
      onRefresh();
      if (!disconnected) {
        setRotateDisconnectWarn(
          "The new agent token is saved, but an active agent could not be confirmed disconnected (the relay may be unreachable or the agent was already offline). Check live connection status before resuming.",
        );
        toast(
          "info",
          "Agent token saved, but live agent disconnect was not confirmed. Check live connection status.",
        );
      } else {
        setRotateDisconnectWarn(null);
        toast("success", "Agent token rotated and active agent disconnected. Restart the agent with the new token.");
      }
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setRotateBusy(false);
    }
  };

  const discardChanges = useCallback(() => {
    seed(workstation, { clearError: true });
  }, [seed, workstation]);

  const handleBack = () => {
    if (dirty) {
      setLeaveOpen(true);
      return;
    }
    onBack();
  };

  const saveRef = useRef(save);
  saveRef.current = save;

  const modalOpen =
    browserTarget !== null ||
    fullAccessOpen ||
    rotateOpen ||
    resetBlockedOpen ||
    reloadOpen ||
    leaveOpen ||
    rotatedToken !== null;

  useEffect(() => {
    if (!dirty) return;
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => window.removeEventListener("beforeunload", handleBeforeUnload);
  }, [dirty]);

  useEffect(() => {
    if (!dirty || saving || hasValidationError || modalOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
        event.preventDefault();
        void saveRef.current();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [dirty, saving, hasValidationError, modalOpen]);

  return (
    <section className="space-y-6" aria-labelledby="config-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <Button size="sm" variant="ghost" onClick={handleBack} className="-ml-2">
            <ArrowLeft size={14} aria-hidden="true" />
            Back to workstations
          </Button>
          <h1 id="config-heading" className={cx(pageTitleCls, "truncate")} title={workstation.name}>
            {workstation.name}
          </h1>
          <p className="text-xs tabular-nums text-muted">
            {workstation.hostname || "unpaired host"}, {workstation.osPlatform || "unknown OS"}/
            {workstation.arch || "?"}, agent {workstation.agentVersion ?? "not reported"}, seen{" "}
            {formatDateTime(workstation.lastSeenAt)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={badge.tone}>{badge.label}</Badge>
          <Badge tone={workstation.online ? "ok" : "neutral"}>
            {workstation.online ? "Online" : "Offline"}
          </Badge>
          {dirty ? <Badge tone="warn">Unsaved</Badge> : null}
          <Button
            size="sm"
            variant="primary"
            onClick={() => void save()}
            disabled={!dirty || saving || hasValidationError}
          >
            <Save size={14} aria-hidden="true" />
            {saving ? "Saving..." : dirty ? "Save changes" : "Saved"}
          </Button>
        </div>
      </div>

      {fullAccess ? (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-lg border border-danger-border bg-danger-bg px-3.5 py-2.5 text-sm text-danger"
        >
          <ShieldAlert size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            <strong>Full Access is active on this workstation.</strong> Every execute_code request runs
            immediately with no human or AI review. Switch back to Request Review when finished.
          </span>
        </div>
      ) : null}

      {error ? <ErrorBox message={error} /> : null}

      {rotateDisconnectWarn ? (
        <div
          role="status"
          className="flex items-start justify-between gap-3 rounded-lg border border-warn-border bg-warn-bg px-3.5 py-2.5 text-xs leading-relaxed text-warn"
        >
          <span className="flex min-w-0 items-start gap-2">
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span className="break-words">{rotateDisconnectWarn}</span>
          </span>
          <IconButton
            label="Dismiss token rotation warning"
            onClick={() => setRotateDisconnectWarn(null)}
            className="shrink-0 text-warn hover:bg-surface-subtle hover:text-warn"
          >
            <X size={14} aria-hidden="true" />
          </IconButton>
        </div>
      ) : null}

      {syncBanner ? (
        <div
          role="status"
          className={cx(
            "flex flex-wrap items-start justify-between gap-2 rounded-lg border px-3.5 py-2.5 text-xs",
            syncBanner.tone === "warn"
              ? "border-warn-border bg-warn-bg text-warn"
              : "border-ok-border bg-ok-bg text-ok",
          )}
        >
          <div className="min-w-0">
            <p className="font-medium">{syncBanner.title}</p>
            {syncBanner.detail ? (
              <p className="mt-0.5 break-words text-text-secondary">{syncBanner.detail}</p>
            ) : null}
          </div>
          {syncBanner.retry ? (
            <Button size="sm" variant="secondary" onClick={() => void retrySync()} disabled={retryingSync}>
              <RefreshCw size={13} aria-hidden="true" />
              {retryingSync ? "Retrying..." : "Retry sync"}
            </Button>
          ) : null}
        </div>
      ) : null}

      {stale && dirty ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border-strong bg-surface-subtle px-3.5 py-2.5 text-xs text-text-secondary"
        >
          <span>This workstation changed elsewhere; your unsaved edits are kept.</span>
          <Button size="sm" variant="secondary" onClick={() => setReloadOpen(true)}>
            Reload from server
          </Button>
        </div>
      ) : null}

      {disabledSecurityBuiltIns.length > 0 ? (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-lg border border-warn-border bg-warn-bg px-3.5 py-2.5 text-xs leading-relaxed text-warn"
        >
          <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            <strong>Security built-ins relaxed:</strong> {disabledSecurityBuiltIns.join(", ")}. Save changes
            to push these settings to the PC agent, and re-enable them when no longer needed.
          </span>
        </div>
      ) : null}

      <div className="space-y-8">
        <CategorySection
          id="category-general"
          icon={Monitor}
          title="General & Connection"
          description="Workstation identity, agent token credentials, and live connection metadata."
        >
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel title="Identity & credentials" description="Display name and agent authentication token.">
              <Field label="Display name" htmlFor="ws-name">
                <input
                  id="ws-name"
                  value={form.name}
                  onChange={(event) => patch({ name: event.target.value })}
                  className={inputCls}
                  maxLength={80}
                />
              </Field>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-code px-3 py-2.5">
                <div className="min-w-0">
                  <p className="text-xs font-medium text-text">Agent token</p>
                  <p className="font-mono text-xs text-muted">
                    Stored as an Argon2id hash. Rotating disconnects the active agent immediately.
                  </p>
                </div>
                <Button size="sm" variant="secondary" onClick={() => setRotateOpen(true)}>
                  <KeyRound size={13} aria-hidden="true" />
                  Rotate token
                </Button>
              </div>
            </Panel>

            <Panel
              title="Connection & audit status"
              description="Reported host details and last recorded timestamps."
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-md border border-border bg-code px-3 py-2.5">
                  <p className="text-xs text-muted">Last seen</p>
                  <p className="mt-0.5 text-sm tabular-nums text-text">
                    {formatDateTime(workstation.lastSeenAt)}
                  </p>
                </div>
                <div className="rounded-md border border-border bg-code px-3 py-2.5">
                  <p className="text-xs text-muted">Full access acknowledged</p>
                  <p className="mt-0.5 text-sm tabular-nums text-text">
                    {workstation.fullAccessAcknowledgedAt
                      ? formatDateTime(workstation.fullAccessAcknowledgedAt)
                      : "never"}
                  </p>
                </div>
                <div className="rounded-md border border-border bg-code px-3 py-2.5">
                  <p className="text-xs text-muted">Host / Platform</p>
                  <p className="mt-0.5 truncate font-mono text-xs text-text" title={workstation.hostname || "unpaired"}>
                    {workstation.hostname || "unpaired"} ({workstation.osPlatform || "unknown"}/{workstation.arch || "?"})
                  </p>
                </div>
                <div className="rounded-md border border-border bg-code px-3 py-2.5">
                  <p className="text-xs text-muted">Agent version</p>
                  <p className="mt-0.5 font-mono text-xs tabular-nums text-text">
                    {workstation.agentVersion ?? "not reported"}
                  </p>
                </div>
              </div>
            </Panel>
          </div>
        </CategorySection>

        <CategorySection
          id="category-workspace"
          icon={Folder}
          title="Workspace & Directories"
          description="Active working directory, filesystem scope boundaries, and local extension roots."
        >
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel
              title="Active folder"
              description={
                form.directoryScopeEnabled
                  ? "Default working directory. Every relative and sandbox path resolves inside this folder."
                  : "Default working directory for relative paths. Directory scope guard is disabled, so absolute paths outside this folder are also permitted."
              }
            >
              <Field
                label="Path"
                htmlFor="ws-active-folder"
                error={
                  !pathInScope
                    ? "This folder is not inside an allowed directory; executions will be refused while Directory scope guard is enabled."
                    : null
                }
              >
                <div className="flex flex-wrap gap-2 sm:flex-nowrap">
                  <input
                    id="ws-active-folder"
                    value={form.activeFolder}
                    onChange={(event) => patch({ activeFolder: event.target.value })}
                    className={cx(inputCls, "min-w-0 flex-1 font-mono text-xs")}
                    placeholder="C:\\Users\\you\\projects\\demo"
                    spellCheck={false}
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setBrowserTarget({ kind: "activeFolder" })}
                    disabled={!workstation.online}
                    title={workstation.online ? "Browse the PC filesystem" : "Workstation is offline"}
                    className="shrink-0"
                  >
                    <FolderOpen size={14} aria-hidden="true" />
                    Browse
                  </Button>
                </div>
              </Field>
              <p className="text-xs text-muted">
                {workstation.online
                  ? "Browse reads live directories from the connected PC agent."
                  : "Browsing needs the PC agent online; you can still type a path manually."}
              </p>
            </Panel>

            <Panel
              title="Allowed directories"
              description="Hard boundary for the scope guard, local skills roots, and local MCP roots."
              badge={
                !form.directoryScopeEnabled ? <Badge tone="warn">not enforced</Badge> : undefined
              }
            >
              <div className="space-y-2">
                {form.allowedDirectories.map((directory, index) => (
                  <div key={index} className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
                    <input
                      value={directory}
                      onChange={(event) => {
                        const next = [...form.allowedDirectories];
                        next[index] = event.target.value;
                        patch({ allowedDirectories: next });
                      }}
                      className={cx(inputCls, "min-w-0 flex-1 font-mono text-xs")}
                      aria-label={`Allowed directory ${index + 1}`}
                      spellCheck={false}
                    />
                    <div className="flex items-center gap-1.5">
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={!workstation.online}
                        title={workstation.online ? "Browse PC filesystem" : "Workstation is offline"}
                        onClick={() => setBrowserTarget({ kind: "allowedDir", index })}
                      >
                        <FolderOpen size={13} aria-hidden="true" />
                        Browse
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Remove allowed directory ${directory || index + 1}`}
                        onClick={() =>
                          patch({
                            allowedDirectories: form.allowedDirectories.filter((_, item) => item !== index),
                          })
                        }
                        className="hover:text-danger"
                      >
                        <X size={14} aria-hidden="true" />
                      </Button>
                    </div>
                  </div>
                ))}
                {form.allowedDirectories.length === 0 ? (
                  <p className={cx("text-xs", form.directoryScopeEnabled ? "font-medium text-warn" : "text-muted")}>
                    {form.directoryScopeEnabled
                      ? "No allowed directories: every execution is refused until at least one is added."
                      : "No allowed directories configured. Directory scope guard is currently disabled."}
                  </p>
                ) : null}
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => patch({ allowedDirectories: [...form.allowedDirectories, ""] })}
                  >
                    Add directory
                  </Button>
                  {workstation.online ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setBrowserTarget({ kind: "allowedDir" })}
                    >
                      <FolderOpen size={13} aria-hidden="true" />
                      Browse and add
                    </Button>
                  ) : null}
                </div>
              </div>
            </Panel>

            <Panel
              title="Local skills directories"
              description="Roots the PC agent searches for local skills, in order. Must sit inside Allowed directories when scope guard is on (fallback: <activeFolder>/.skills)."
            >
              <div className="space-y-2">
                {form.localSkillsDirs.map((directory, index) => {
                  const problem = directoryRootProblem(directory, "skills");
                  return (
                    <div key={index} className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
                        <input
                          value={directory}
                          onChange={(event) => {
                            const next = [...form.localSkillsDirs];
                            next[index] = event.target.value;
                            patch({ localSkillsDirs: next });
                          }}
                          className={cx(inputCls, "min-w-0 flex-1 font-mono text-xs")}
                          aria-label={`Local skills directory ${index + 1}`}
                          spellCheck={false}
                        />
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={!workstation.online}
                            title={workstation.online ? "Browse PC filesystem" : "Workstation is offline"}
                            onClick={() => setBrowserTarget({ kind: "skillsDir", index })}
                          >
                            <FolderOpen size={13} aria-hidden="true" />
                            Browse
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Remove local skills directory ${directory || index + 1}`}
                            onClick={() =>
                              patch({
                                localSkillsDirs: form.localSkillsDirs.filter((_, item) => item !== index),
                              })
                            }
                            className="hover:text-danger"
                          >
                            <X size={14} aria-hidden="true" />
                          </Button>
                        </div>
                      </div>
                      {problem ? <p className="text-xs text-warn">{problem}</p> : null}
                    </div>
                  );
                })}
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => patch({ localSkillsDirs: [...form.localSkillsDirs, ""] })}
                  >
                    Add directory
                  </Button>
                  {workstation.online ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setBrowserTarget({ kind: "skillsDir" })}
                    >
                      <FolderOpen size={13} aria-hidden="true" />
                      Browse and add
                    </Button>
                  ) : null}
                </div>
                {skillsScopeError ? (
                  <p role="alert" className="text-xs text-danger">
                    {skillsScopeError}
                  </p>
                ) : null}
              </div>
            </Panel>

            <Panel
              title="Local MCP directories"
              description="Roots the PC agent searches for local MCP server folders (mcp.json), in order. Must sit inside Allowed directories when scope guard is on (fallback: <activeFolder>/.mcps)."
            >
              <div className="space-y-2">
                {form.localMcpsDirs.map((directory, index) => {
                  const problem = directoryRootProblem(directory, "MCP");
                  return (
                    <div key={index} className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
                        <input
                          value={directory}
                          onChange={(event) => {
                            const next = [...form.localMcpsDirs];
                            next[index] = event.target.value;
                            patch({ localMcpsDirs: next });
                          }}
                          className={cx(inputCls, "min-w-0 flex-1 font-mono text-xs")}
                          aria-label={`Local MCP directory ${index + 1}`}
                          spellCheck={false}
                        />
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={!workstation.online}
                            title={workstation.online ? "Browse PC filesystem" : "Workstation is offline"}
                            onClick={() => setBrowserTarget({ kind: "mcpsDir", index })}
                          >
                            <FolderOpen size={13} aria-hidden="true" />
                            Browse
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Remove local MCP directory ${directory || index + 1}`}
                            onClick={() =>
                              patch({
                                localMcpsDirs: form.localMcpsDirs.filter((_, item) => item !== index),
                              })
                            }
                            className="hover:text-danger"
                          >
                            <X size={14} aria-hidden="true" />
                          </Button>
                        </div>
                      </div>
                      {problem ? <p className="text-xs text-warn">{problem}</p> : null}
                    </div>
                  );
                })}
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => patch({ localMcpsDirs: [...form.localMcpsDirs, ""] })}
                  >
                    Add directory
                  </Button>
                  {workstation.online ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setBrowserTarget({ kind: "mcpsDir" })}
                    >
                      <FolderOpen size={13} aria-hidden="true" />
                      Browse and add
                    </Button>
                  ) : null}
                </div>
                {mcpsScopeError ? (
                  <p role="alert" className="text-xs text-danger">
                    {mcpsScopeError}
                  </p>
                ) : null}
              </div>
            </Panel>
          </div>
        </CategorySection>

        <CategorySection
          id="category-runtime"
          icon={Terminal}
          title="Runtime & Shell"
          description="Command shell selection and live background jobs on this workstation."
        >
          <div className="grid gap-4 lg:grid-cols-2">
            <Panel
              title="Shell preference"
              description="Shell used by tools.bash on the PC agent. Automatic lets the agent pick the best shell for its platform."
              className={workstation.online ? undefined : "lg:col-span-2"}
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <Field
                  label="Shell"
                  htmlFor="ws-shell"
                  error={shellPathError}
                  hint={
                    form.shell === "auto"
                      ? "The agent picks the shell that fits its own platform."
                      : undefined
                  }
                >
                  <Select
                    id="ws-shell"
                    value={form.shell}
                    onChange={(event) => patch({ shell: event.target.value as ShellKind | "auto" })}
                  >
                    <option value="auto">Automatic (let the agent choose)</option>
                    {SHELLS.map((shell) => (
                      <option key={shell.value} value={shell.value}>
                        {shell.label}
                      </option>
                    ))}
                  </Select>
                </Field>
                <div className="rounded-md border border-border bg-code px-3 py-2">
                  <p className="text-xs text-muted">Target workstation</p>
                  <p className="mt-0.5 text-sm font-medium text-text">{workstation.osPlatform || "unknown OS"}</p>
                  <p className="mt-0.5 text-xs text-muted">
                    Resolved on the workstation, never on the admin server.
                  </p>
                </div>
              </div>
              {form.shell === "custom" ? (
                <div className="space-y-3">
                  <Field label="Custom executable path" htmlFor="ws-shell-path">
                    <input
                      id="ws-shell-path"
                      value={form.customPath}
                      onChange={(event) => patch({ customPath: event.target.value })}
                      className={cx(inputCls, "font-mono text-xs")}
                      placeholder="C:\\tools\\nu.exe"
                      spellCheck={false}
                    />
                  </Field>
                  <Field
                    label="Extra args"
                    htmlFor="ws-shell-args"
                    hint="Space separated, inserted before the command string. Built-in shells use fixed arguments."
                  >
                    <input
                      id="ws-shell-args"
                      value={form.args}
                      onChange={(event) => patch({ args: event.target.value })}
                      className={cx(inputCls, "font-mono text-xs")}
                      placeholder="--no-config"
                      spellCheck={false}
                    />
                  </Field>
                </div>
              ) : null}
              {shellStatus.actual ? (
                <p className="text-xs text-text-secondary">
                  Agent reports: <span className="font-mono text-text">{shellStatus.actual}</span>
                </p>
              ) : (
                <p className="text-xs text-muted">
                  The agent has not reported a shell yet. It appears here after the agent next connects.
                </p>
              )}
              {shellStatus.warning ? (
                <div
                  role="status"
                  className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn"
                >
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>{shellStatus.warning}</span>
                </div>
              ) : null}
            </Panel>

            {workstation.online ? (
              <BackgroundProcessesPanel workstation={workstation} onOpenProcesses={onOpenProcesses} />
            ) : null}
          </div>
        </CategorySection>

        <CategorySection
          id="category-security"
          icon={Lock}
          title="Security & Permissions"
          description="Approval gate, toggleable built-in safety guards, and command blocklist rules."
        >
          <div className="space-y-4">
            <Panel
              title="Permission mode"
              description="Controls how each execute_code, skill mutation, or MCP call is gated before reaching your PC."
            >
              <div className="grid gap-3 md:grid-cols-3">
                <PermissionCard
                  title="Request Review"
                  tone="neutral"
                  icon={ShieldCheck}
                  active={workstation.permissionMode === "request_review"}
                  busy={permissionBusy}
                  onSelect={() => chooseMode("request_review")}
                  description="Every request waits for human approval in this console or the local PC popup. Safest default."
                />
                <PermissionCard
                  title="Auto (AI Review)"
                  tone="accent"
                  icon={SlidersHorizontal}
                  active={workstation.permissionMode === "auto"}
                  busy={permissionBusy}
                  onSelect={() => chooseMode("auto")}
                  description="The Jev decision model evaluates each call against your personal policy. Fails closed on error."
                />
                <PermissionCard
                  title="Full Access"
                  tone="danger"
                  icon={ShieldAlert}
                  active={fullAccess}
                  busy={permissionBusy}
                  onSelect={() => chooseMode("full_access")}
                  description="No review gate: requests run immediately. Enabled security built-ins below still apply."
                />
              </div>
            </Panel>

            <Panel
              title="Security built-ins"
              description="All built-in guards are enabled by default (fail closed). Disable individual guards only when you explicitly need unrestricted access on this workstation, then click Save changes."
            >
              <div className="space-y-2.5">
                <SecurityToggleRow
                  id="ws-directory-scope-enabled"
                  label="Directory scope guard"
                  enabled={form.directoryScopeEnabled}
                  onToggle={() => patch({ directoryScopeEnabled: !form.directoryScopeEnabled })}
                  enabledText="Restricts file, search, folder browser, local skills/MCP roots, and shell cwd paths to Active folder and Allowed directories."
                  disabledText="Disabled: file, search, folder browser, and shell tools can access paths outside Active folder and Allowed directories."
                />
                <SecurityToggleRow
                  id="ws-symlink-guard-enabled"
                  label="Symlink escape protection"
                  enabled={form.symlinkGuardEnabled}
                  onToggle={() => patch({ symlinkGuardEnabled: !form.symlinkGuardEnabled })}
                  enabledText="Blocks symlinks and junctions resolving outside scope and skips descending into symlinked directories in listDir."
                  disabledText="Disabled: symlinks inside scope may resolve to targets outside Active folder / Allowed directories, and listDir follows symlinked directories (cycle-safe)."
                />
                <SecurityToggleRow
                  id="ws-secret-filter-enabled"
                  label="Secret file filter in search"
                  enabled={form.secretFileFilterEnabled}
                  onToggle={() => patch({ secretFileFilterEnabled: !form.secretFileFilterEnabled })}
                  enabledText="Hides credential files and directories (.env, .env.*, .ssh, .aws, credentials.md, private keys) from glob and grep."
                  disabledText="Disabled: glob and grep can discover and search inside .env, .ssh, .aws, credentials.md, and private key files."
                />
                <SecurityToggleRow
                  id="ws-child-env-sanitization-enabled"
                  label="Child environment sanitization"
                  enabled={form.childEnvSanitizationEnabled}
                  onToggle={() => patch({ childEnvSanitizationEnabled: !form.childEnvSanitizationEnabled })}
                  enabledText="Strips loader, shell, and toolchain hook variables (NODE_OPTIONS, LD_*, PATH, GIT_*, etc.) from caller-supplied child environments."
                  disabledText="Disabled: caller-supplied loader and toolchain env vars are passed to spawned processes. Agent credentials (AGENT_TOKEN, RELAY_URL, DATABASE_URL, etc.) always remain protected."
                />
                <SecurityToggleRow
                  id="ws-blocked-enabled"
                  label="Enforce blocked commands"
                  enabled={form.blockedCommandsEnabled}
                  onToggle={() => patch({ blockedCommandsEnabled: !form.blockedCommandsEnabled })}
                  enabledText="Built-in destructive-command presets, custom patterns, and structural shell checks run before every bash, background, and stdio MCP spawn."
                  disabledText="Disabled: presets and custom patterns stay saved below but are bypassed on spawn."
                />
              </div>

              {disabledSecurityBuiltIns.length > 0 ? (
                <div
                  role="status"
                  className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn"
                >
                  <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span>
                    Disabled on this workstation: <strong>{disabledSecurityBuiltIns.join(", ")}</strong>.
                    Re-enable any toggle and click Save changes to restore full protection.
                  </span>
                </div>
              ) : null}
            </Panel>

            <Panel
              title="Blocked command patterns"
              description="Case-insensitive regex applied to every bash, background, and stdio MCP spawn when Enforce blocked commands is enabled. Invalid patterns fail closed."
              badge={
                <Badge tone={form.blockedCommandsEnabled ? "ok" : "warn"}>
                  {form.blockedCommandsEnabled ? "enforced" : "bypassed"}
                </Badge>
              }
            >
              <div className="grid gap-4 lg:grid-cols-2">
                <div className={cx(!form.blockedCommandsEnabled && "opacity-70")}>
                  <p className="text-xs font-medium text-text-secondary tabular-nums">
                    Built-in presets ({DEFAULT_BLOCKED_COMMANDS.length}):{" "}
                    {form.blockedCommandsEnabled ? "enforced, read only" : "kept, not enforced while disabled"}
                  </p>
                  <ul
                    aria-label="Built-in blocked command patterns"
                    className="mt-1.5 max-h-56 space-y-0.5 overflow-y-auto rounded-md border border-border bg-code p-2.5 font-mono text-xs text-text-secondary"
                  >
                    {DEFAULT_BLOCKED_COMMANDS.map((pattern) => (
                      <li key={pattern} className="truncate" title={pattern}>
                        {pattern}
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <p className="text-xs font-medium text-text-secondary tabular-nums">
                    Custom patterns ({customPatterns.length}): additive only
                  </p>
                  <div className="mt-1.5 max-h-56 space-y-2 overflow-y-auto pr-1">
                    {customPatterns.map(({ pattern, index }) => {
                      const invalid = pattern.trim() !== "" && !isValidPattern(pattern);
                      return (
                        <div key={index} className="flex gap-2">
                          <input
                            value={pattern}
                            onChange={(event) => {
                              const next = [...form.blockedCommands];
                              next[index] = event.target.value;
                              patch({ blockedCommands: next });
                            }}
                            className={cx(
                              inputCls,
                              "min-w-0 flex-1 font-mono text-xs",
                              invalid && "border-danger-border focus-visible:ring-danger",
                            )}
                            aria-label={`Custom blocked pattern ${index + 1}`}
                            aria-invalid={invalid}
                            title={invalid ? "Invalid regex: blocks every command" : pattern}
                            spellCheck={false}
                          />
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Remove custom blocked pattern ${index + 1}`}
                            onClick={() =>
                              patch({
                                blockedCommands: form.blockedCommands.filter((_, item) => item !== index),
                              })
                            }
                            className="shrink-0 hover:text-danger"
                          >
                            <X size={14} aria-hidden="true" />
                          </Button>
                        </div>
                      );
                    })}
                    {customPatterns.length === 0 ? (
                      <p className="text-xs text-muted">
                        No custom patterns. The built-in presets already block destructive commands.
                      </p>
                    ) : null}
                  </div>
                  <div className="mt-2.5 flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => patch({ blockedCommands: [...form.blockedCommands, ""] })}
                    >
                      Add pattern
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setResetBlockedOpen(true)}>
                      <RotateCcw size={13} aria-hidden="true" />
                      Remove custom patterns
                    </Button>
                  </div>
                </div>
              </div>
            </Panel>
          </div>
        </CategorySection>
      </div>

      {dirty ? (
        <div
          data-unsaved-bar="true"
          role="status"
          aria-live="polite"
          className="sticky bottom-4 z-20 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn-border bg-surface-elevated px-4 py-3 shadow-elevated"
        >
          <div className="flex min-w-0 items-start gap-2.5">
            <AlertTriangle size={16} className="mt-0.5 shrink-0 text-warn" aria-hidden="true" />
            <div className="min-w-0">
              <p className="text-sm font-semibold text-text">You have unsaved configuration changes</p>
              <p className={cx("text-xs", hasValidationError ? "text-danger" : "text-text-secondary")}>
                {hasValidationError
                  ? "Fix the validation error above before saving."
                  : workstation.online
                    ? "Save your changes to apply them and sync to the connected PC agent."
                    : "Save your changes to store them. They will sync when the PC agent reconnects."}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" onClick={discardChanges} disabled={saving}>
              <RotateCcw size={13} aria-hidden="true" />
              Discard
            </Button>
            <Button
              size="sm"
              variant="primary"
              onClick={() => void save()}
              disabled={saving || hasValidationError}
            >
              <Save size={14} aria-hidden="true" />
              {saving ? "Saving..." : "Save changes"}
            </Button>
          </div>
        </div>
      ) : null}

      <FolderBrowserModal
        open={browserTarget !== null}
        title={browserTitle}
        workstationId={workstation.id}
        initialPath={browserInitialPath}
        onClose={() => setBrowserTarget(null)}
        onPick={handleBrowserPick}
      />

      <FullAccessModal
        open={fullAccessOpen}
        busy={permissionBusy}
        error={fullAccessError}
        onClose={() => {
          if (permissionBusy) return;
          setFullAccessError(null);
          setFullAccessOpen(false);
        }}
        onConfirm={async () => {
          setFullAccessError(null);
          const result = await applyPermission("full_access", true);
          if (result.ok) {
            setFullAccessOpen(false);
          } else {
            setFullAccessError(result.error);
          }
        }}
      />

      <ConfirmDialog
        open={rotateOpen}
        title="Rotate agent token"
        body="The current agent token stops working immediately and the connected agent is disconnected. You will see the new token once."
        confirmLabel="Rotate token"
        tone="danger"
        busy={rotateBusy}
        onClose={() => setRotateOpen(false)}
        onConfirm={() => void rotateToken()}
      />

      <ConfirmDialog
        open={resetBlockedOpen}
        title="Remove custom blocked patterns"
        body="Discard every custom pattern and keep only the built-in presets. Unsaved edits to other fields are kept."
        confirmLabel="Remove custom patterns"
        tone="danger"
        onClose={() => setResetBlockedOpen(false)}
        onConfirm={() => {
          patch({ blockedCommands: [...DEFAULT_BLOCKED_COMMANDS] });
          setResetBlockedOpen(false);
        }}
      />

      <ConfirmDialog
        open={reloadOpen}
        title="Reload from server"
        body="Discard every unsaved edit on this page and reload the configuration saved on the server?"
        confirmLabel="Discard edits and reload"
        onClose={() => setReloadOpen(false)}
        onConfirm={() => {
          seed(workstation);
          setReloadOpen(false);
        }}
      />

      <ConfirmDialog
        open={leaveOpen}
        title="Leave with unsaved changes?"
        body="You have unsaved configuration changes on this workstation. Save them first, or discard them and return to the workstations list."
        confirmLabel="Discard and leave"
        tone="danger"
        onClose={() => setLeaveOpen(false)}
        onConfirm={() => {
          setLeaveOpen(false);
          onBack();
        }}
      />

      <Modal
        open={rotatedToken !== null}
        onClose={() => setRotatedToken(null)}
        title="New agent token"
        description="Shown once. Update the agent .env and start it manually again."
        width="md"
        footer={
          <Button variant="primary" onClick={() => setRotatedToken(null)}>
            Done
          </Button>
        }
      >
        <div className="space-y-3">
          <div className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn">
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>This token is not retrievable later. Rotate again if it is lost.</span>
          </div>
          {rotatedToken && !rotatedToken.disconnected ? (
            <div
              role="status"
              className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn"
            >
              <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>
                The new token is saved, but an active agent could not be confirmed disconnected (the relay may
                be unreachable or the agent was already offline). Verify live connection status on this
                workstation before continuing.
              </span>
            </div>
          ) : null}
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className={labelCls}>Agent token</span>
              <CopyButton value={rotatedToken?.token ?? ""} label="Copy token" />
            </div>
            <p className="select-all break-all rounded-md border border-border bg-code px-3 py-2 font-mono text-xs text-text">
              {rotatedToken?.token}
            </p>
          </div>
        </div>
      </Modal>
    </section>
  );
}

function CategorySection({
  id,
  icon: Icon,
  title,
  description,
  children,
}: {
  id: string;
  icon: typeof Monitor;
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="space-y-3.5">
      <div className="flex items-start gap-2.5 border-b border-border pb-2.5">
        <div className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-subtle text-text-secondary">
          <Icon size={15} aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <h2 id={id} className={sectionTitleCls}>
            {title}
          </h2>
          <p className="text-xs leading-relaxed text-muted">{description}</p>
        </div>
      </div>
      {children}
    </section>
  );
}

function SecurityToggleRow({
  id,
  label,
  enabled,
  onToggle,
  enabledText,
  disabledText,
}: {
  id: string;
  label: string;
  enabled: boolean;
  onToggle: () => void;
  enabledText: string;
  disabledText: string;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-code px-3 py-2.5">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={id} className="text-xs font-medium text-text">
            {label}
          </label>
          <Badge tone={enabled ? "ok" : "warn"}>{enabled ? "enabled" : "disabled"}</Badge>
        </div>
        <p className="mt-0.5 text-xs leading-relaxed text-muted">
          {enabled ? enabledText : disabledText}
        </p>
      </div>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={enabled}
        aria-label={label}
        onClick={onToggle}
        className={cx(
          "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border-2 transition-colors duration-150",
          enabled ? "border-ok-border bg-ok-fill" : "border-muted bg-border-strong",
          FOCUS,
        )}
      >
        <span
          aria-hidden="true"
          className={cx(
            "inline-block size-4 transform rounded-full transition-transform duration-150",
            enabled ? "translate-x-[22px] bg-ok-fg" : "translate-x-0.5 bg-surface-elevated",
          )}
        />
      </button>
    </div>
  );
}

function Panel({
  title,
  description,
  badge,
  children,
  className,
}: {
  title: string;
  description?: string;
  badge?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cx("min-w-0 space-y-3 rounded-lg border border-border bg-surface p-4", className)}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold text-text">{title}</h3>
          {description ? <p className="mt-0.5 text-xs leading-relaxed text-muted">{description}</p> : null}
        </div>
        {badge ? <div className="shrink-0">{badge}</div> : null}
      </div>
      {children}
    </section>
  );
}

function BackgroundProcessesPanel({
  workstation,
  onOpenProcesses,
}: {
  workstation: LiveWorkstation;
  onOpenProcesses?: (workstationId: string) => void;
}) {
  const [data, setData] = useState<WorkstationProcessesResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeq = useRef(0);

  const load = useCallback(async () => {
    const seq = requestSeq.current + 1;
    requestSeq.current = seq;
    setLoading(true);
    setError(null);
    try {
      const listing = await api.get<WorkstationProcessesResponse>(
        `/workstations/${encodeURIComponent(workstation.id)}/processes`,
      );
      if (seq !== requestSeq.current) return;
      setData(listing);
    } catch (caught) {
      if (seq !== requestSeq.current) return;
      setError(errorMessage(caught));
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [workstation.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const processes = data?.processes ?? [];
  const running = processes.filter((proc) => proc.status === "running").length;

  return (
    <Panel
      title="Background processes"
      description="Jobs started through the sandbox on this workstation."
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs tabular-nums text-muted" aria-live="polite">
          {data === null ? "-" : `${running} running, ${processes.length} total`}
        </p>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={13} aria-hidden="true" />
            Refresh
          </Button>
          {onOpenProcesses ? (
            <Button size="sm" variant="secondary" onClick={() => onOpenProcesses(workstation.id)}>
              Open Processes
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <ErrorBox message={error} onRetry={() => void load()} />
      ) : data === null ? (
        <Spinner label="Reading processes" />
      ) : processes.length === 0 ? (
        <p className="text-xs text-muted">No background processes running.</p>
      ) : (
        <ul className="space-y-1.5">
          {processes.slice(0, 3).map((proc) => (
            <li key={proc.procId} className="flex min-w-0 items-center gap-2 text-xs">
              <span className="shrink-0 font-mono tabular-nums text-muted">PID {proc.pid}</span>
              <Badge tone={PROC_STATUS_TONES[proc.status]}>{proc.status}</Badge>
              <span className="min-w-0 flex-1 truncate font-mono text-text" title={proc.command}>
                {proc.command}
              </span>
            </li>
          ))}
        </ul>
      )}

      <p className="text-xs text-muted">
        Full list, live output tails, and stop/kill controls live in the Processes view.
      </p>
    </Panel>
  );
}

function PermissionCard({
  title,
  description,
  icon: Icon,
  active,
  busy,
  tone,
  onSelect,
}: {
  title: string;
  description: string;
  icon: typeof ShieldCheck;
  active: boolean;
  busy: boolean;
  tone: "neutral" | "accent" | "danger";
  onSelect: () => void;
}) {
  const activeStyle =
    tone === "danger"
      ? "border-danger-border bg-danger-bg"
      : tone === "accent"
        ? "border-accent bg-accent-subtle"
        : "border-border-strong bg-surface-subtle";
  return (
    <button
      type="button"
      onClick={onSelect}
      disabled={active || busy}
      aria-pressed={active}
      className={cx(
        "flex h-full flex-col gap-2 rounded-lg border p-4 text-left transition-colors duration-150",
        active ? activeStyle : "border-border bg-surface hover:border-border-strong hover:bg-surface-subtle",
        FOCUS,
        busy && "opacity-60",
      )}
    >
      <span className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-sm font-semibold text-text">
          <Icon
            size={15}
            aria-hidden="true"
            className={tone === "danger" ? "text-danger" : tone === "accent" ? "text-accent" : "text-muted"}
          />
          {title}
        </span>
        {active ? (
          <Badge tone={tone === "danger" ? "danger" : tone === "accent" ? "accent" : "ok"}>active</Badge>
        ) : null}
      </span>
      <span className="text-xs leading-relaxed text-text-secondary">{description}</span>
    </button>
  );
}

function FullAccessModal({
  open,
  busy,
  error,
  onClose,
  onConfirm,
}: {
  open: boolean;
  busy: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const [phrase, setPhrase] = useState("");
  const [acknowledged, setAcknowledged] = useState(false);

  useEffect(() => {
    if (!open) return;
    setPhrase("");
    setAcknowledged(false);
  }, [open]);

  const ready = phrase === "ENABLE FULL ACCESS" && acknowledged;

  return (
    <Modal
      open={open}
      onClose={busy ? () => {} : onClose}
      dismissible={!busy}
      tone="critical"
      title={
        <span className="flex items-center gap-2 text-danger">
          <ShieldAlert size={16} aria-hidden="true" />
          Enable Full Access: removes review entirely
        </span>
      }
      description="Read the consequences before confirming. Intended only for short, supervised sessions."
      width="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" onClick={() => void onConfirm()} disabled={!ready || busy}>
            {busy ? "Enabling..." : "Enable Full Access"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error ? <ErrorBox message={error} /> : null}
        <ul className="space-y-2 rounded-md border border-danger-border bg-danger-bg p-3 text-xs leading-relaxed text-text-secondary">
          <li>
            <strong className="text-danger">No approval gate.</strong> Every request runs immediately with no
            console popup, no PC popup, and no AI review.
          </li>
          <li>
            <strong className="text-danger">Prompt injection is fully exposed.</strong> Content the assistant
            reads can turn into destructive local actions with no human check.
          </li>
          <li>
            <strong className="text-danger">Boundaries are the only remaining limit.</strong> Allowed
            directories, the QuickJS sandbox, and blocked-command patterns (when enabled) still apply.
          </li>
          <li>
            <strong className="text-danger">It stays on.</strong> The mode persists across agent restarts
            until switched back in this console.
          </li>
        </ul>

        <Field label='Type "ENABLE FULL ACCESS" to continue' htmlFor="full-access-phrase">
          <input
            id="full-access-phrase"
            value={phrase}
            onChange={(event) => setPhrase(event.target.value)}
            className={cx(inputCls, "font-mono text-xs")}
            placeholder="ENABLE FULL ACCESS"
            autoComplete="off"
            spellCheck={false}
            aria-describedby="full-access-hint"
          />
        </Field>

        <label className="flex items-start gap-2.5 text-xs text-text-secondary">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(event) => setAcknowledged(event.target.checked)}
            className="mt-0.5 size-4 rounded border-border-strong accent-danger"
          />
          <span id="full-access-hint">
            I understand that requests on this workstation will run without human or AI review, and that I am
            responsible for what the assistant runs while this mode is active.
          </span>
        </label>
      </div>
    </Modal>
  );
}

function FolderBrowserModal({
  open,
  title,
  workstationId,
  initialPath,
  onClose,
  onPick,
}: {
  open: boolean;
  title: string;
  workstationId: string;
  initialPath?: string;
  onClose: () => void;
  onPick: (path: string) => void;
}) {
  const [listing, setListing] = useState<DirListing | null>(null);
  const [currentPath, setCurrentPath] = useState<string | undefined>(initialPath);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeq = useRef(0);

  const load = useCallback(
    async (path?: string) => {
      const seq = requestSeq.current + 1;
      requestSeq.current = seq;
      setCurrentPath(path);
      setLoading(true);
      setError(null);
      try {
        const suffix = path ? `?path=${encodeURIComponent(path)}` : "";
        const data = await api.get<{ listing: DirListing }>(
          `/workstations/${encodeURIComponent(workstationId)}/browse${suffix}`,
        );
        if (seq !== requestSeq.current) return;
        setListing(data.listing);
        setCurrentPath(data.listing.path);
      } catch (caught) {
        if (seq !== requestSeq.current) return;
        setError(errorMessage(caught));
        setListing(null);
      } finally {
        if (seq === requestSeq.current) setLoading(false);
      }
    },
    [workstationId],
  );

  useEffect(() => {
    if (!open) return;
    setListing(null);
    void load(initialPath);
  }, [open, initialPath, load]);

  const entries = listing
    ? [...listing.entries].sort((left, right) => {
        if (left.isDir !== right.isDir) return left.isDir ? -1 : 1;
        return left.name.localeCompare(right.name);
      })
    : [];

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      description="Live listing from the connected PC agent."
      width="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!listing}
            onClick={() => {
              if (listing) onPick(listing.path);
              onClose();
            }}
          >
            Use this folder
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={loading}
            onClick={() => void load(undefined)}
            aria-label="Go to default home folder"
            title="Jump to the workstation's default home or root directory"
          >
            <Home size={14} aria-hidden="true" />
            Home
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={!listing?.parent || loading}
            onClick={() => listing?.parent && void load(listing.parent)}
            aria-label="Go to parent folder"
          >
            <ChevronUp size={14} aria-hidden="true" />
            Up
          </Button>
          <p
            className="min-w-0 flex-1 truncate rounded-md border border-border bg-code px-2.5 py-1.5 font-mono text-xs text-text"
            title={listing?.path ?? currentPath ?? ""}
          >
            {listing?.path ?? currentPath ?? "..."}
          </p>
          <Button size="sm" variant="ghost" disabled={loading} onClick={() => void load(listing?.path ?? currentPath)}>
            <RefreshCw size={13} aria-hidden="true" />
            Refresh
          </Button>
        </div>

        {error ? (
          <div className="space-y-2">
            <ErrorBox message={error} onRetry={() => void load(currentPath)} />
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface-subtle px-3 py-2 text-xs text-text-secondary">
              <span>This path may no longer exist or be inaccessible on the workstation.</span>
              <Button size="sm" variant="secondary" disabled={loading} onClick={() => void load(undefined)}>
                <Home size={13} aria-hidden="true" />
                Open home folder
              </Button>
            </div>
          </div>
        ) : null}

        {loading ? (
          <div className="py-6">
            <Spinner label="Reading directory" />
          </div>
        ) : error || !listing ? null : entries.length === 0 ? (
          <p className="rounded-md border border-dashed border-border-strong px-3 py-8 text-center text-xs text-muted">
            This folder is empty.
          </p>
        ) : (
          <ul className="max-h-80 divide-y divide-border overflow-y-auto rounded-md border border-border bg-surface">
            {entries.map((entry) => (
              <li key={entry.path}>
                {entry.isDir ? (
                  <button
                    type="button"
                    onClick={() => void load(entry.path)}
                    className={cx(
                      "flex min-h-11 sm:min-h-9 w-full items-center gap-2 px-3 py-2 text-left text-xs text-text transition-colors duration-150 hover:bg-surface-subtle",
                      FOCUS,
                    )}
                    title={entry.path}
                  >
                    <Folder size={14} className="shrink-0 text-accent" aria-hidden="true" />
                    <span className="truncate font-mono">{entry.name}</span>
                  </button>
                ) : (
                  <div className="flex items-center gap-2 px-3 py-2 text-xs text-muted" title={entry.path}>
                    <span className="size-3.5 shrink-0" aria-hidden="true" />
                    <span className="truncate font-mono">{entry.name}</span>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  );
}

function directoryRootProblem(directory: string, kind: "skills" | "MCP"): string | null {
  if (directory.trim() === "") return null;
  const normalized = normalizeFolderPath(directory);
  if (normalized === "" || /^[a-z]:$/.test(normalized)) {
    return `A drive or filesystem root cannot hold the ${kind} store. Pick a folder inside an allowed directory.`;
  }
  return null;
}

function isValidPattern(pattern: string): boolean {
  if (pattern.trim() === "") return false;
  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}
