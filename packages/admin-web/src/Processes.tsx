import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { RefreshCw, Search, X } from "lucide-react";
import { api, errorMessage } from "./api.ts";
import type {
  LiveWorkstation,
  ProcStatus,
  ProcessActionResult,
  ProcessDetailResponse,
  ProcessRow,
  ProcessesResponse,
} from "./types.ts";
import type { BadgeTone } from "./ui.tsx";
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorBox,
  Field,
  Modal,
  Select,
  Spinner,
  cx,
  formatBytes,
  formatDateTime,
  formatDuration,
  inputCls,
  pageTitleCls,
  relativeTime,
  useToast,
} from "./ui.tsx";

const STATUS_BADGES: Record<ProcStatus, { label: string; tone: BadgeTone }> = {
  running: { label: "running", tone: "ok" },
  stopping: { label: "stopping", tone: "warn" },
  exited: { label: "exited", tone: "neutral" },
  stopped: { label: "stopped", tone: "neutral" },
  killed: { label: "killed", tone: "danger" },
};

const FILTER_STATUSES: ProcStatus[] = ["running", "stopping", "exited", "stopped", "killed"];
const REFRESH_MS = 5_000;
const TAIL_LINES = 200;

function isEnded(status: ProcStatus): boolean {
  return status !== "running" && status !== "stopping";
}

function exitLabel(proc: { status: ProcStatus; exitCode: number | null; signal: string | null }): string {
  if (proc.exitCode !== null) return `code ${proc.exitCode}`;
  if (proc.signal) return `signal ${proc.signal}`;
  return isEnded(proc.status) ? "ended" : "-";
}

function matchesQuery(row: ProcessRow, needle: string): boolean {
  if (!needle) return true;
  return [row.command, row.cwd, row.ownerId, String(row.pid)].some((value) =>
    value.toLowerCase().includes(needle),
  );
}

function rowKey(row: ProcessRow): string {
  return `${row.workstationId}/${row.procId}`;
}

export function Processes({
  workstations,
  initialWorkstationId,
}: {
  workstations: LiveWorkstation[];
  initialWorkstationId?: string;
}): ReactNode {
  const toast = useToast();
  const [data, setData] = useState<ProcessesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastLoadedAt, setLastLoadedAt] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [workstationId, setWorkstationId] = useState(initialWorkstationId ?? "");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [inspecting, setInspecting] = useState<ProcessRow | null>(null);
  const [pendingKill, setPendingKill] = useState<ProcessRow | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [actionVersion, setActionVersion] = useState(0);

  const mounted = useRef(false);
  const inFlight = useRef(false);
  const queued = useRef(false);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    if (inFlight.current) {
      queued.current = true;
      return;
    }
    inFlight.current = true;
    setLoading(true);
    try {
      const next = await api.get<ProcessesResponse>("/processes");
      if (!mounted.current) return;
      setData(next);
      setError(null);
      setLastLoadedAt(new Date().toISOString());
    } catch (caught) {
      if (!mounted.current) return;
      setError(errorMessage(caught));
    } finally {
      inFlight.current = false;
      if (mounted.current) {
        setLoading(false);
        if (queued.current) {
          queued.current = false;
          void load();
        }
      }
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh, load]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (data?.processes ?? []).filter(
      (row) =>
        (workstationId === "" || row.workstationId === workstationId) &&
        (status === "" || row.status === status) &&
        matchesQuery(row, needle),
    );
  }, [data, workstationId, status, query]);

  const total = data?.processes.length ?? 0;
  const hasFilters = workstationId !== "" || status !== "" || query.trim() !== "";
  const failing = (data?.workstations ?? []).filter((source) => !source.online || source.error !== null);

  const clearFilters = () => {
    setWorkstationId("");
    setStatus("");
    setQuery("");
  };

  const stop = async (row: ProcessRow) => {
    setBusyKey(rowKey(row));
    try {
      const result = await api.post<ProcessActionResult>(
        `/workstations/${encodeURIComponent(row.workstationId)}/processes/${encodeURIComponent(row.procId)}/stop`,
        { graceMs: 5_000 },
      );
      if (result.stillRunning) {
        toast(
          "info",
          `pid ${row.pid} on ${row.workstationName} is still running; use Kill to force it.`,
        );
      } else {
        toast("success", result.message ?? `SIGTERM sent to pid ${row.pid} on ${row.workstationName}.`);
      }
      setActionVersion((current) => current + 1);
      await load();
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setBusyKey(null);
    }
  };

  const kill = async () => {
    const row = pendingKill;
    if (!row) return;
    setBusyKey(rowKey(row));
    try {
      const result = await api.post<ProcessActionResult>(
        `/workstations/${encodeURIComponent(row.workstationId)}/processes/${encodeURIComponent(row.procId)}/kill`,
        { signal: "SIGKILL" },
      );
      toast("success", result.message ?? `SIGKILL sent to pid ${row.pid} on ${row.workstationName}.`);
      setPendingKill(null);
      setActionVersion((current) => current + 1);
      await load();
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <section className="space-y-6" aria-labelledby="processes-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="processes-heading" className={pageTitleCls}>
            Processes
          </h1>
          <p className="text-xs text-muted">
            Background commands running on your connected workstations, with captured output tails.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs tabular-nums text-muted">
            {rows.length} of {total} shown
          </span>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void load()}
            disabled={loading}
            aria-label="Refresh processes"
          >
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button
            size="sm"
            variant={autoRefresh ? "primary" : "secondary"}
            aria-pressed={autoRefresh}
            onClick={() => setAutoRefresh((current) => !current)}
          >
            Auto-refresh (5s)
          </Button>
          {autoRefresh && lastLoadedAt ? (
            <span className="text-xs tabular-nums text-muted">updated {relativeTime(lastLoadedAt)}</span>
          ) : null}
        </div>
      </div>

      <div className="grid gap-3 rounded-lg border border-border bg-surface p-4 sm:grid-cols-2 lg:grid-cols-3">
        <Field label="Workstation" htmlFor="proc-workstation">
          <Select
            id="proc-workstation"
            value={workstationId}
            onChange={(event) => setWorkstationId(event.target.value)}
          >
            <option value="">All workstations</option>
            {workstations.map((workstation) => (
              <option key={workstation.id} value={workstation.id}>
                {workstation.online ? workstation.name : `${workstation.name} (offline)`}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Status" htmlFor="proc-status">
          <Select
            id="proc-status"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="">All statuses</option>
            {FILTER_STATUSES.map((value) => (
              <option key={value} value={value}>
                {STATUS_BADGES[value].label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Search" htmlFor="proc-search">
          <div className="relative">
            <Search
              size={14}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
              aria-hidden="true"
            />
            <input
              id="proc-search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className={cx(inputCls, "pl-9")}
              placeholder="command, cwd, owner, pid"
            />
          </div>
        </Field>
        {hasFilters ? (
          <div className="sm:col-span-2 lg:col-span-3">
            <Button size="sm" variant="ghost" onClick={clearFilters}>
              <X size={13} aria-hidden="true" />
              Clear filters
            </Button>
          </div>
        ) : null}
      </div>

      {error ? <ErrorBox message={error} onRetry={() => void load()} /> : null}

      {failing.length > 0 ? (
        <div className="rounded-lg border border-warn-border bg-warn-bg p-3">
          <p className="mb-2 text-xs font-medium text-warn">Workstations not reporting processes</p>
          <ul className="flex flex-wrap gap-2">
            {failing.map((source) => (
              <li
                key={source.workstationId}
                className="flex min-w-0 items-center gap-1.5 rounded border border-border bg-surface px-2.5 py-1 text-xs"
              >
                <Badge tone={source.online ? "warn" : "neutral"}>
                  {source.online ? "agent error" : "offline"}
                </Badge>
                <span className="truncate font-medium text-text" title={source.workstationName}>
                  {source.workstationName}
                </span>
                <span className="truncate text-muted" title={source.error ?? ""}>
                  {source.error ?? "no agent connected; processes unknown"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {data === null && loading ? (
        <div className="py-10">
          <Spinner label="Loading background processes" />
        </div>
      ) : data === null ? null : rows.length === 0 ? (
        <EmptyState
          title={
            total === 0
              ? "No background processes recorded across your workstations."
              : "No processes match the current filters."
          }
          description={
            total === 0
              ? "Background commands started through tools.procStart appear here while tracked by a workstation agent."
              : "Clear the workstation, status, or search filters to view the full list."
          }
          action={
            hasFilters ? (
              <Button variant="secondary" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : undefined
          }
        />
      ) : (
        <>
          <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
            <table className="w-full min-w-[64rem] border-collapse text-sm" aria-label="Background processes">
              <thead className="bg-surface-subtle text-left text-xs font-medium text-text-secondary">
                <tr>
                  <th scope="col" className="px-3 py-2.5">Workstation</th>
                  <th scope="col" className="px-3 py-2.5">PID</th>
                  <th scope="col" className="px-3 py-2.5">Status</th>
                  <th scope="col" className="px-3 py-2.5">Command</th>
                  <th scope="col" className="px-3 py-2.5">Working dir</th>
                  <th scope="col" className="px-3 py-2.5">Owner</th>
                  <th scope="col" className="px-3 py-2.5">Uptime</th>
                  <th scope="col" className="px-3 py-2.5">Exit</th>
                  <th scope="col" className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {rows.map((row) => (
                  <tr key={rowKey(row)} className="bg-surface align-top">
                    <td className="max-w-36 px-3 py-2.5">
                      <span className="block truncate font-medium text-text" title={row.workstationName}>
                        {row.workstationName}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-text-secondary">
                      {row.pid}
                    </td>
                    <td className="px-3 py-2.5">
                      <Badge tone={STATUS_BADGES[row.status].tone}>{STATUS_BADGES[row.status].label}</Badge>
                    </td>
                    <td className="max-w-64 px-3 py-2.5">
                      <span className="block truncate font-mono text-xs text-text" title={row.command}>
                        {row.command}
                      </span>
                    </td>
                    <td className="max-w-52 px-3 py-2.5">
                      <span className="block truncate font-mono text-xs text-muted" title={row.cwd}>
                        {row.cwd}
                      </span>
                    </td>
                    <td className="max-w-36 px-3 py-2.5">
                      <span className="block truncate font-mono text-xs text-muted" title={row.ownerId}>
                        {row.ownerId || "-"}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-muted">
                      {formatDuration(row.uptimeMs)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-muted">
                      {exitLabel(row)}
                    </td>
                    <td className="px-3 py-2.5">
                      <RowActions
                        row={row}
                        busy={busyKey === rowKey(row)}
                        onInspect={() => setInspecting(row)}
                        onStop={() => void stop(row)}
                        onKill={() => setPendingKill(row)}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="space-y-3 md:hidden">
            {rows.map((row) => (
              <article key={rowKey(row)} className="space-y-3 rounded-lg border border-border bg-surface p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-text" title={row.workstationName}>
                      {row.workstationName}
                    </p>
                    <p className="font-mono text-xs tabular-nums text-muted">
                      pid {row.pid}, started {formatDateTime(row.startedAt)}
                    </p>
                  </div>
                  <Badge tone={STATUS_BADGES[row.status].tone}>{STATUS_BADGES[row.status].label}</Badge>
                </div>
                <div className="space-y-1 rounded-md border border-border bg-code px-2.5 py-2 text-xs">
                  <p className="truncate font-mono text-text" title={row.command}>
                    {row.command}
                  </p>
                  <p className="truncate font-mono text-muted" title={row.cwd}>
                    {row.cwd}
                  </p>
                </div>
                <dl className="grid grid-cols-2 gap-2 text-xs">
                  <div>
                    <dt className="text-muted">Uptime</dt>
                    <dd className="font-mono tabular-nums text-text">{formatDuration(row.uptimeMs)}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">Exit</dt>
                    <dd className="font-mono tabular-nums text-text">{exitLabel(row)}</dd>
                  </div>
                  <div className="col-span-2 min-w-0">
                    <dt className="text-muted">Owner</dt>
                    <dd className="truncate font-mono text-text-secondary" title={row.ownerId}>
                      {row.ownerId || "-"}
                    </dd>
                  </div>
                </dl>
                <div className="border-t border-border pt-3">
                  <RowActions
                    row={row}
                    busy={busyKey === rowKey(row)}
                    onInspect={() => setInspecting(row)}
                    onStop={() => void stop(row)}
                    onKill={() => setPendingKill(row)}
                  />
                </div>
              </article>
            ))}
          </div>
        </>
      )}

      <InspectModal
        target={inspecting}
        version={actionVersion}
        busy={busyKey !== null}
        onClose={() => setInspecting(null)}
        onStop={(row) => void stop(row)}
        onKill={(row) => setPendingKill(row)}
      />

      <ConfirmDialog
        open={pendingKill !== null}
        title="Force-kill process"
        body={
          <span>
            Send <span className="font-mono">SIGKILL</span> to pid{" "}
            <strong className="text-text">{pendingKill?.pid}</strong> on{" "}
            <strong className="text-text">{pendingKill?.workstationName}</strong>?
            <span className="mt-2 block break-all rounded border border-border bg-code px-2.5 py-1.5 font-mono text-xs text-text">
              {pendingKill?.command}
            </span>
            <span className="mt-2 block text-xs text-muted">
              The process cannot clean up and output capture ends immediately. Working directory:{" "}
              <span className="break-all font-mono">{pendingKill?.cwd}</span>.
            </span>
          </span>
        }
        confirmLabel="Kill process"
        busy={pendingKill !== null && busyKey === rowKey(pendingKill)}
        onClose={() => setPendingKill(null)}
        onConfirm={() => void kill()}
      />
    </section>
  );
}

function RowActions({
  row,
  busy,
  onInspect,
  onStop,
  onKill,
}: {
  row: ProcessRow;
  busy: boolean;
  onInspect: () => void;
  onStop: () => void;
  onKill: () => void;
}): ReactNode {
  const ended = isEnded(row.status);
  return (
    <div className="flex flex-wrap items-center justify-end gap-1.5">
      <Button size="sm" variant="secondary" onClick={onInspect}>
        Inspect
      </Button>
      <Button
        size="sm"
        variant="ghost"
        disabled={ended || busy}
        title={ended ? "Process already ended" : "Send SIGTERM"}
        onClick={onStop}
      >
        Stop
      </Button>
      <Button
        size="sm"
        variant="ghost"
        className="hover:text-danger"
        disabled={ended || busy}
        title={ended ? "Process already ended" : "Send SIGKILL"}
        onClick={onKill}
      >
        Kill
      </Button>
    </div>
  );
}

function InspectModal({
  target,
  version,
  busy,
  onClose,
  onStop,
  onKill,
}: {
  target: ProcessRow | null;
  version: number;
  busy: boolean;
  onClose: () => void;
  onStop: (row: ProcessRow) => void;
  onKill: (row: ProcessRow) => void;
}): ReactNode {
  const [detail, setDetail] = useState<ProcessDetailResponse["process"] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"stdout" | "stderr">("stdout");
  const [fetchedAt, setFetchedAt] = useState<string | null>(null);

  const mounted = useRef(false);
  const inFlight = useRef(false);
  const queued = useRef(false);
  const current = useRef(target);
  current.current = target;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const reload = useCallback(async () => {
    const row = current.current;
    if (!row) return;
    if (inFlight.current) {
      queued.current = true;
      return;
    }
    inFlight.current = true;
    setLoading(true);
    try {
      const data = await api.get<ProcessDetailResponse>(
        `/workstations/${encodeURIComponent(row.workstationId)}/processes/${encodeURIComponent(row.procId)}?tailLines=${TAIL_LINES}`,
      );
      if (!mounted.current || current.current !== row) return;
      setDetail(data.process);
      setError(null);
      setFetchedAt(new Date().toISOString());
    } catch (caught) {
      if (!mounted.current || current.current !== row) return;
      setError(errorMessage(caught));
    } finally {
      inFlight.current = false;
      if (mounted.current) {
        setLoading(false);
        if (queued.current) {
          queued.current = false;
          void reload();
        }
      }
    }
  }, []);

  useEffect(() => {
    setDetail(null);
    setError(null);
    setTab("stdout");
    setFetchedAt(null);
  }, [target]);

  useEffect(() => {
    void reload();
  }, [reload, target, version]);

  useEffect(() => {
    if (!target) return;
    const timer = window.setInterval(() => void reload(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [target, reload]);

  const proc = detail ?? target;
  const badge = STATUS_BADGES[proc?.status ?? "exited"];
  const stream = detail ? (tab === "stdout" ? detail.stdout : detail.stderr) : "";
  const truncated = detail ? (tab === "stdout" ? detail.stdoutTruncated : detail.stderrTruncated) : false;

  const counts = useMemo(() => {
    const measure = (text: string) => ({
      lines: text === "" ? 0 : text.replace(/\n$/, "").split("\n").length,
      bytes: new TextEncoder().encode(text).byteLength,
    });
    return { stdout: measure(detail?.stdout ?? ""), stderr: measure(detail?.stderr ?? "") };
  }, [detail?.stdout, detail?.stderr]);

  return (
    <Modal
      open={target !== null}
      onClose={onClose}
      align="right"
      width="xl"
      title={target ? `${target.workstationName}: pid ${target.pid}` : "Process"}
      description={target ? target.command.split("\n")[0] : undefined}
      footer={
        <>
          <Button size="sm" variant="ghost" onClick={() => void reload()} disabled={loading}>
            <RefreshCw size={13} aria-hidden="true" />
            Refresh
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={!proc || isEnded(proc.status) || busy}
            title={proc && isEnded(proc.status) ? "Process already ended" : "Send SIGTERM"}
            onClick={() => target && onStop(target)}
          >
            Stop
          </Button>
          <Button
            size="sm"
            variant="danger"
            disabled={!proc || isEnded(proc.status) || busy}
            title={proc && isEnded(proc.status) ? "Process already ended" : "Send SIGKILL"}
            onClick={() => target && onKill(target)}
          >
            Kill
          </Button>
          <Button size="sm" variant="secondary" onClick={onClose}>
            Close
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          <Info label="Status">
            <Badge tone={badge.tone}>{badge.label}</Badge>
          </Info>
          <Info label="Uptime" tabular>{formatDuration(proc?.uptimeMs)}</Info>
          <Info label="Exit" tabular>{proc ? exitLabel(proc) : "-"}</Info>
          <Info label="Started" tabular>{formatDateTime(proc?.startedAt)}</Info>
          <Info label="Ended" tabular>{formatDateTime(proc?.endedAt)}</Info>
          <Info label="Owner">
            <span className="font-mono text-xs" title={proc?.ownerId ?? ""}>
              {proc?.ownerId || "-"}
            </span>
          </Info>
        </div>

        <div className="space-y-2">
          <div className="space-y-1">
            <p className="text-xs font-medium text-text-secondary">Command</p>
            <p className="whitespace-pre-wrap break-all rounded-md border border-border bg-code px-3 py-2 font-mono text-xs text-text">
              {proc?.command ?? "-"}
            </p>
          </div>
          <div className="space-y-1">
            <p className="text-xs font-medium text-text-secondary">Working directory</p>
            <p className="break-all font-mono text-xs text-muted">{proc?.cwd ?? "-"}</p>
          </div>
        </div>

        <section className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Output stream">
              {(["stdout", "stderr"] as const).map((key) => (
                <Button
                  key={key}
                  size="sm"
                  variant={tab === key ? "primary" : "secondary"}
                  aria-pressed={tab === key}
                  onClick={() => setTab(key)}
                >
                  <span className="font-mono">{key}</span>
                  <span className="tabular-nums opacity-85">
                    ({counts[key].lines} lines, {formatBytes(counts[key].bytes)})
                  </span>
                </Button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {truncated ? <Badge tone="warn">tail only (truncated)</Badge> : null}
              {fetchedAt ? (
                <span className="text-xs tabular-nums text-muted">updated {relativeTime(fetchedAt)}</span>
              ) : null}
              <CopyButton value={stream} label={`Copy ${tab}`} />
            </div>
          </div>

          {error ? <ErrorBox message={error} onRetry={() => void reload()} /> : null}

          {loading && !detail ? (
            <Spinner label="Loading output" />
          ) : detail ? (
            stream === "" ? (
              <p className="text-xs text-muted">No output captured.</p>
            ) : (
              <pre className="max-h-[48vh] overflow-auto rounded-lg border border-border bg-code p-3 font-mono text-xs leading-relaxed text-text">
                <code>{stream}</code>
              </pre>
            )
          ) : null}
        </section>
      </div>
    </Modal>
  );
}

function Info({
  label,
  tabular = false,
  children,
}: {
  label: string;
  tabular?: boolean;
  children: ReactNode;
}): ReactNode {
  return (
    <div className="min-w-0 rounded-md border border-border bg-surface px-3 py-2">
      <p className="text-xs text-muted">{label}</p>
      <div className={cx("mt-0.5 truncate text-xs font-medium text-text", tabular && "tabular-nums")}>
        {children}
      </div>
    </div>
  );
}
