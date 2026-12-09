import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Clock,
  Cpu,
  HardDrive,
  Plus,
  RefreshCw,
  ShieldAlert,
  Terminal,
  Trash2,
  Wifi,
  WifiOff,
} from "lucide-react";
import { api, errorMessage } from "./api.ts";
import { withTokenPlaceholder } from "./redact.ts";
import type { CreateWorkstationResponse, LiveWorkstation } from "./types.ts";
import {
  Badge,
  Button,
  CodeBlock,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorBox,
  Field,
  Modal,
  cx,
  formatDateTime,
  inputCls,
  pageTitleCls,
  permissionBadge,
  relativeTime,
  useToast,
} from "./ui.tsx";

export function Overview({
  workstations,
  error,
  connected,
  onRefresh,
  onConfigure,
  onSetDefault,
  onDelete,
  onCreated,
}: {
  workstations: LiveWorkstation[] | null;
  error: string | null;
  connected: boolean;
  onRefresh: () => void;
  onConfigure: (id: string) => void;
  onSetDefault: (id: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onCreated: () => void;
}) {
  const [addOpen, setAddOpen] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<LiveWorkstation | null>(null);
  const [deleting, setDeleting] = useState(false);

  const onlineCount = workstations?.filter((workstation) => workstation.online).length ?? 0;

  return (
    <section className="space-y-6" aria-labelledby="overview-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="overview-heading" className={pageTitleCls}>
            Workstations
          </h1>
          <p className="text-xs tabular-nums text-muted" role="status">
            {workstations === null
              ? "Loading workstations..."
              : `${workstations.length} enrolled, ${onlineCount} online, ${
                  connected ? "live updates" : "polling every 10s"
                }`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={onRefresh} aria-label="Refresh workstation list">
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button size="sm" variant="primary" onClick={() => setAddOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            Add workstation
          </Button>
        </div>
      </div>

      {error ? <ErrorBox message={error} onRetry={onRefresh} /> : null}

      {workstations === null ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3" aria-hidden="true">
          {[0, 1, 2].map((key) => (
            <div key={key} className="h-48 rounded-lg border border-border bg-surface p-4">
              <div className="h-4 w-36 rounded bg-surface-subtle" />
              <div className="mt-4 grid grid-cols-2 gap-3">
                <div className="h-8 rounded bg-surface-subtle" />
                <div className="h-8 rounded bg-surface-subtle" />
              </div>
              <div className="mt-4 h-8 rounded bg-surface-subtle" />
            </div>
          ))}
        </div>
      ) : workstations.length === 0 ? (
        <EmptyState
          title="No workstations enrolled yet."
          description="Create a workstation to generate its agent token, .env template, and manual start commands. The agent is never installed as a service."
          action={
            <Button variant="primary" onClick={() => setAddOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              Add workstation
            </Button>
          }
        />
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {workstations.map((workstation) => (
            <WorkstationCard
              key={workstation.id}
              workstation={workstation}
              onConfigure={() => onConfigure(workstation.id)}
              onSetDefault={() => void onSetDefault(workstation.id)}
              onDelete={() => setPendingDelete(workstation)}
            />
          ))}
        </div>
      )}

      <AddWorkstationModal
        open={addOpen}
        onClose={() => {
          setAddOpen(false);
          onCreated();
        }}
      />

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete workstation"
        body={
          <span>
            Delete <strong className="text-text">{pendingDelete?.name}</strong>? Its agent token stops working
            immediately; history rows are kept. This cannot be undone.
          </span>
        }
        confirmLabel="Delete workstation"
        busy={deleting}
        onClose={() => setPendingDelete(null)}
        onConfirm={async () => {
          if (!pendingDelete) return;
          setDeleting(true);
          try {
            await onDelete(pendingDelete.id);
            setPendingDelete(null);
          } finally {
            setDeleting(false);
          }
        }}
      />
    </section>
  );
}

function WorkstationCard({
  workstation,
  onConfigure,
  onSetDefault,
  onDelete,
}: {
  workstation: LiveWorkstation;
  onConfigure: () => void;
  onSetDefault: () => void;
  onDelete: () => void;
}) {
  const badge = permissionBadge(workstation.permissionMode);
  const fullAccess = workstation.permissionMode === "full_access";

  return (
    <article
      className={cx(
        "flex min-w-0 flex-col overflow-hidden rounded-lg border bg-surface p-4",
        fullAccess ? "border-danger-border" : "border-border",
      )}
    >
      <div className="flex min-w-0 items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <div className="flex min-w-0 items-center gap-2">
            <h2 className="truncate text-sm font-semibold text-text" title={workstation.name}>
              {workstation.name}
            </h2>
            {workstation.isDefault ? <Badge tone="accent">Default</Badge> : null}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge tone={workstation.online ? "ok" : "neutral"}>
              {workstation.online ? (
                <Wifi size={11} aria-hidden="true" />
              ) : (
                <WifiOff size={11} aria-hidden="true" />
              )}
              <span>{workstation.online ? "Online" : "Offline"}</span>
            </Badge>
            <Badge tone={badge.tone}>{badge.label}</Badge>
          </div>
        </div>
      </div>

      {fullAccess ? (
        <p className="mt-3 flex items-center gap-1.5 rounded border border-danger-border bg-danger-bg px-2.5 py-1.5 text-xs font-medium text-danger">
          <ShieldAlert size={13} className="shrink-0" aria-hidden="true" />
          <span>Full Access active: code runs without review.</span>
        </p>
      ) : null}

      <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
        <Meta icon={HardDrive} label="Host" value={workstation.hostname || "-"} />
        <Meta icon={Cpu} label="Platform" value={`${workstation.osPlatform || "-"} / ${workstation.arch || "-"}`} />
        <Meta icon={Terminal} label="Agent" value={workstation.agentVersion ?? "not reported"} />
        <Meta
          icon={Clock}
          label="Last seen"
          value={relativeTime(workstation.lastSeenAt)}
          title={formatDateTime(workstation.lastSeenAt)}
          tabular
        />
      </dl>

      <div className="mt-3 min-w-0 rounded-md border border-border bg-code px-2.5 py-1.5 text-xs">
        <p className="text-[11px] text-muted">Active folder</p>
        {workstation.activeFolder ? (
          <p className="truncate font-mono text-text" title={workstation.activeFolder}>
            {workstation.activeFolder}
          </p>
        ) : (
          <p className="font-medium text-warn">Not configured</p>
        )}
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-border pt-3">
        <Button size="sm" variant="secondary" onClick={onConfigure}>
          Configure
        </Button>
        {!workstation.isDefault ? (
          <Button size="sm" variant="ghost" onClick={onSetDefault}>
            Set default
          </Button>
        ) : null}
        <Button
          size="sm"
          variant="ghost"
          onClick={onDelete}
          className="ml-auto text-muted hover:text-danger"
          aria-label={`Delete workstation ${workstation.name}`}
        >
          <Trash2 size={13} aria-hidden="true" />
          Delete
        </Button>
      </div>
    </article>
  );
}

function Meta({
  icon: Icon,
  label,
  value,
  title,
  tabular = false,
}: {
  icon: typeof Clock;
  label: string;
  value: string;
  title?: string;
  tabular?: boolean;
}) {
  return (
    <div className="flex min-w-0 items-start gap-1.5">
      <Icon size={13} className="mt-0.5 shrink-0 text-muted" aria-hidden="true" />
      <div className="min-w-0">
        <dt className="text-[11px] leading-tight text-muted">{label}</dt>
        <dd className={cx("truncate leading-tight text-text", tabular && "tabular-nums")} title={title ?? value}>
          {value}
        </dd>
      </div>
    </div>
  );
}

function AddWorkstationModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [result, setResult] = useState<CreateWorkstationResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setName("");
    setResult(null);
    setError(null);
    setBusy(false);
  }, [open]);

  const create = async () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    try {
      const created = await api.post<CreateWorkstationResponse>("/workstations", { name: trimmed });
      setResult(created);
      toast("success", `Workstation "${created.workstation.name}" created.`);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  };

  const envText = result
    ? [
        `RELAY_URL=${result.envTemplate?.relayUrl ?? ""}`,
        `WORKSTATION_ID=${result.envTemplate?.workstationId ?? result.workstation.id}`,
        `AGENT_TOKEN=${result.envTemplate?.agentToken ?? result.agentToken}`,
      ].join("\n")
    : "";
  const startWindows = result
    ? withTokenPlaceholder(result.startScripts?.windows, result.agentToken, "$env:AGENT_TOKEN")
    : "";
  const startUnix = result
    ? withTokenPlaceholder(result.startScripts?.unix, result.agentToken, "$AGENT_TOKEN")
    : "";

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={result ? `"${result.workstation.name}" ready to pair` : "Add workstation"}
      description={
        result
          ? "Copy these values into the PC agent's .env. The token is shown once."
          : "Name the PC this agent will run on. A one-time agent token is generated on save."
      }
      width={result ? "lg" : "md"}
      footer={
        result ? (
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void create()} disabled={busy || !name.trim()}>
              {busy ? "Creating..." : "Create workstation"}
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-4">
          <div className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs leading-relaxed text-warn">
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>
              Agent token for <span className="font-mono">{result.workstation.name}</span> is shown{" "}
              <strong>once</strong>. Store it in the agent&apos;s .env now; if lost, rotate the token from
              the workstation page.
            </span>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-text-secondary">Agent token (shown once)</span>
              <CopyButton value={result.agentToken} label="Copy token" />
            </div>
            <p className="select-all break-all rounded-md border border-warn-border bg-code px-3 py-2 font-mono text-xs text-text">
              {result.agentToken}
            </p>
            <p className="mt-1.5 text-xs text-muted">
              Copy it now: this is the only time the console displays it. Rotate it from the workstation page
              if it is lost.
            </p>
          </div>

          <div>
            <p className="mb-1.5 text-xs font-medium text-text-secondary">.env template</p>
            <CodeBlock text={envText} label="Copy .env" maxHeight="max-h-40" caption=".env" />
          </div>

          <div className="grid gap-3">
            <div>
              <p className="mb-1.5 text-xs font-medium text-text-secondary">Start on Windows (PowerShell)</p>
              <CodeBlock text={startWindows} label="Copy command" maxHeight="max-h-28" caption="powershell" />
            </div>
            <div>
              <p className="mb-1.5 text-xs font-medium text-text-secondary">Start on Linux / macOS</p>
              <CodeBlock text={startUnix} label="Copy command" maxHeight="max-h-28" caption="sh" />
            </div>
            <p className="text-xs leading-relaxed text-muted">
              The token is not inlined in these commands. Export{" "}
              <span className="font-mono text-text">$env:AGENT_TOKEN</span> in PowerShell or{" "}
              <span className="font-mono text-text">$AGENT_TOKEN</span> in bash first, or let the start script
              prompt for it.
            </p>
          </div>

          <p className="rounded-md border border-border bg-surface-subtle px-3 py-2 text-xs leading-relaxed text-text-secondary">
            <strong className="text-text">The agent never auto-starts.</strong> There is no service, scheduled
            task, registry entry, systemd unit, or cron job. Run the start script manually in a foreground
            terminal and press Ctrl+C to stop it.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          <Field
            label="Workstation name"
            htmlFor="new-workstation-name"
            hint='Display name in the console, for example "dev-laptop" or "office-desktop".'
            error={error}
          >
            <input
              id="new-workstation-name"
              value={name}
              autoFocus
              maxLength={80}
              onChange={(event) => setName(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") void create();
              }}
              className={inputCls}
              placeholder="workstation-name"
              spellCheck={false}
            />
          </Field>
          <p className="text-xs leading-relaxed text-muted">
            Enrollment generates an agent token bound to this workstation. Start the PC agent manually after
            writing its .env file.
          </p>
        </div>
      )}
    </Modal>
  );
}
