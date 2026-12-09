import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { RefreshCw, Search, X } from "lucide-react";
import { api, errorMessage } from "./api.ts";
import { formatResultJson } from "./helpers.ts";
import type {
  CommandHistoryEntry,
  HistoryPage,
  LiveWorkstation,
  PermissionMode,
  ReviewStatus,
} from "./types.ts";
import {
  Badge,
  Button,
  CodeBlock,
  EmptyState,
  ErrorBox,
  Field,
  Modal,
  Select,
  Spinner,
  cx,
  exitBadge,
  formatDateTime,
  formatDuration,
  inputCls,
  pageTitleCls,
  permissionBadge,
  reviewBadge,
  useToast,
} from "./ui.tsx";

const REVIEW_STATUSES: ReviewStatus[] = [
  "approved",
  "rejected",
  "auto_approved",
  "auto_rejected",
  "full_access",
  "expired",
  "blocked",
];

const PERMISSION_MODES: PermissionMode[] = ["request_review", "auto", "full_access"];

interface Filters {
  workstationId: string;
  status: string;
  permissionMode: string;
  q: string;
  from: string;
  to: string;
  page: number;
  pageSize: number;
}

const initialFilters: Filters = {
  workstationId: "",
  status: "",
  permissionMode: "",
  q: "",
  from: "",
  to: "",
  page: 1,
  pageSize: 25,
};

export function HistoryScreen({ workstations }: { workstations: LiveWorkstation[] }) {
  const [filters, setFilters] = useState<Filters>(initialFilters);
  const [debouncedQ, setDebouncedQ] = useState("");
  const [data, setData] = useState<HistoryPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedQ(filters.q), 350);
    return () => window.clearTimeout(timer);
  }, [filters.q]);

  const query = useMemo(() => {
    const params = new URLSearchParams();
    if (filters.workstationId) params.set("workstationId", filters.workstationId);
    if (filters.status) params.set("status", filters.status);
    if (filters.permissionMode) params.set("permissionMode", filters.permissionMode);
    if (debouncedQ.trim()) params.set("q", debouncedQ.trim());
    if (filters.from) params.set("from", filters.from);
    if (filters.to) params.set("to", filters.to);
    params.set("page", String(filters.page));
    params.set("pageSize", String(filters.pageSize));
    return params.toString();
  }, [
    filters.workstationId,
    filters.status,
    filters.permissionMode,
    debouncedQ,
    filters.from,
    filters.to,
    filters.page,
    filters.pageSize,
  ]);

  const requestSeq = useRef(0);

  const load = useCallback(async () => {
    const seq = requestSeq.current + 1;
    requestSeq.current = seq;
    setLoading(true);
    setError(null);
    try {
      const page = await api.get<HistoryPage>(`/history?${query}`);
      if (seq !== requestSeq.current) return;
      setData(page);
    } catch (caught) {
      if (seq !== requestSeq.current) return;
      setError(errorMessage(caught));
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    void load();
  }, [load]);

  const update = (changes: Partial<Filters>) =>
    setFilters((current) => ({ ...current, ...changes, page: changes.page ?? 1 }));

  const reset = () => setFilters(initialFilters);

  const hasFilters = Boolean(
    filters.workstationId || filters.status || filters.permissionMode || filters.q.trim() || filters.from || filters.to,
  );
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / filters.pageSize));
  const firstRow = total === 0 ? 0 : (filters.page - 1) * filters.pageSize + 1;
  const lastRow = Math.min(total, filters.page * filters.pageSize);

  return (
    <section className="space-y-6" aria-labelledby="history-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="history-heading" className={pageTitleCls}>
            Command history
          </h1>
          <p className="text-xs text-muted">
            Every execution, skill mutation, and MCP call with its review verdict, tool calls, and output.
          </p>
        </div>
        <Button size="sm" variant="secondary" onClick={() => void load()} aria-label="Refresh history">
          <RefreshCw size={14} aria-hidden="true" />
          Refresh
        </Button>
      </div>

      <div className="grid gap-3 rounded-lg border border-border bg-surface p-4 sm:grid-cols-2 lg:grid-cols-6">
        <Field label="Workstation" htmlFor="filter-workstation">
          <Select
            id="filter-workstation"
            value={filters.workstationId}
            onChange={(event) => update({ workstationId: event.target.value })}
          >
            <option value="">All workstations</option>
            {workstations.map((workstation) => (
              <option key={workstation.id} value={workstation.id}>
                {workstation.name}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Review status" htmlFor="filter-status">
          <Select
            id="filter-status"
            value={filters.status}
            onChange={(event) => update({ status: event.target.value })}
          >
            <option value="">Any status</option>
            {REVIEW_STATUSES.map((status) => (
              <option key={status} value={status}>
                {reviewBadge(status).label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Permission mode" htmlFor="filter-permission">
          <Select
            id="filter-permission"
            value={filters.permissionMode}
            onChange={(event) => update({ permissionMode: event.target.value })}
          >
            <option value="">Any mode</option>
            {PERMISSION_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {permissionBadge(mode).label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Keyword" htmlFor="filter-keyword">
          <div className="relative">
            <input
              id="filter-keyword"
              value={filters.q}
              onChange={(event) => update({ q: event.target.value })}
              className={cx(inputCls, "pl-9")}
              placeholder="code, tool, folder"
            />
            <Search
              size={14}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
              aria-hidden="true"
            />
          </div>
        </Field>
        <Field label="From" htmlFor="filter-from">
          <input
            id="filter-from"
            type="date"
            value={filters.from}
            onChange={(event) => update({ from: event.target.value })}
            className={inputCls}
          />
        </Field>
        <Field label="To" htmlFor="filter-to">
          <input
            id="filter-to"
            type="date"
            value={filters.to}
            onChange={(event) => update({ to: event.target.value })}
            className={inputCls}
          />
        </Field>
        {hasFilters ? (
          <div className="flex items-end sm:col-span-2 lg:col-span-6">
            <Button size="sm" variant="ghost" onClick={reset}>
              <X size={13} aria-hidden="true" />
              Reset filters
            </Button>
          </div>
        ) : null}
      </div>

      {error ? <ErrorBox message={error} onRetry={() => void load()} /> : null}

      {loading && !data ? (
        <div className="py-10">
          <Spinner label="Loading command history" />
        </div>
      ) : data && data.entries.length === 0 ? (
        <EmptyState
          title={
            hasFilters
              ? "No history entries match the active filters."
              : "No executions or mutations recorded yet."
          }
          description={
            hasFilters
              ? "Clear or widen your filters to inspect earlier requests."
              : "Once an MCP client runs execute_code, mutates a skill, or calls an MCP tool, the full decision trail appears here."
          }
          action={
            hasFilters ? (
              <Button variant="secondary" onClick={reset}>
                Reset filters
              </Button>
            ) : undefined
          }
        />
      ) : data ? (
        <>
          <div
            className={cx("hidden overflow-x-auto rounded-lg border border-border md:block", loading && "opacity-60")}
            aria-busy={loading}
          >
            <table className="w-full min-w-[58rem] border-collapse text-sm" aria-label="Command history">
              <thead className="bg-surface-subtle text-left text-xs font-medium text-text-secondary">
                <tr>
                  <th scope="col" className="px-3 py-2.5">Time</th>
                  <th scope="col" className="px-3 py-2.5">Workstation</th>
                  <th scope="col" className="px-3 py-2.5">Tool</th>
                  <th scope="col" className="px-3 py-2.5">Review</th>
                  <th scope="col" className="px-3 py-2.5">Mode</th>
                  <th scope="col" className="px-3 py-2.5">Exit</th>
                  <th scope="col" className="px-3 py-2.5">Duration</th>
                  <th scope="col" className="px-3 py-2.5">Decision</th>
                  <th scope="col" className="px-3 py-2.5 text-right">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {data.entries.map((entry) => (
                  <tr
                    key={entry.id}
                    className="cursor-pointer bg-surface transition-colors duration-150 hover:bg-surface-subtle"
                    onClick={() => setDetailId(entry.id)}
                  >
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-muted">
                      {formatDateTime(entry.createdAt)}
                    </td>
                    <td className="max-w-40 px-3 py-2.5">
                      <span className="block truncate font-medium text-text" title={entry.workstationName ?? entry.workstationId}>
                        {entry.workstationName ?? entry.workstationId}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-xs text-text">{entry.toolName}</td>
                    <td className="px-3 py-2.5">
                      <Badge tone={reviewBadge(entry.reviewStatus).tone}>
                        {reviewBadge(entry.reviewStatus).label}
                      </Badge>
                    </td>
                    <td className="px-3 py-2.5 text-xs text-text-secondary">
                      {entry.permissionMode ? permissionBadge(entry.permissionMode).label : "-"}
                    </td>
                    <td className="px-3 py-2.5">
                      <Badge tone={exitBadge(entry.exitStatus).tone}>{exitBadge(entry.exitStatus).label}</Badge>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-muted">
                      {formatDuration(entry.durationMs)}
                    </td>
                    <td className="max-w-40 px-3 py-2.5 text-xs text-text-secondary">
                      <span className="block truncate" title={entry.humanDecisionBy ?? entry.aiReviewVerdict ?? ""}>
                        {entry.humanDecisionBy ?? entry.aiReviewVerdict ?? "-"}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={(event) => {
                          event.stopPropagation();
                          setDetailId(entry.id);
                        }}
                        aria-label={`Open execution ${entry.id}`}
                      >
                        View
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className={cx("space-y-3 md:hidden", loading && "opacity-60")} aria-busy={loading}>
            {data.entries.map((entry) => (
              <article key={entry.id} className="space-y-2.5 rounded-lg border border-border bg-surface p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate font-mono text-xs font-semibold text-text">{entry.toolName}</p>
                    <p className="truncate text-xs text-text-secondary">
                      {entry.workstationName ?? entry.workstationId}
                    </p>
                  </div>
                  <Badge tone={reviewBadge(entry.reviewStatus).tone}>
                    {reviewBadge(entry.reviewStatus).label}
                  </Badge>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs tabular-nums text-muted">
                  <Badge tone={exitBadge(entry.exitStatus).tone}>{exitBadge(entry.exitStatus).label}</Badge>
                  <span className="font-mono">{formatDuration(entry.durationMs)}</span>
                  <span className="font-mono">{formatDateTime(entry.createdAt)}</span>
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-border pt-2.5 text-xs">
                  <span className="truncate text-muted">
                    {entry.humanDecisionBy ?? entry.aiReviewVerdict ?? "No decision note"}
                  </span>
                  <Button size="sm" variant="secondary" onClick={() => setDetailId(entry.id)}>
                    View detail
                  </Button>
                </div>
              </article>
            ))}
          </div>
        </>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3 text-xs tabular-nums text-muted">
        <span>
          {total === 0 ? "No results" : `${firstRow}-${lastRow} of ${total}`}, page {filters.page} of{" "}
          {pageCount}
        </span>
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="page-size" className="text-text-secondary">
            Rows
          </label>
          <Select
            id="page-size"
            value={filters.pageSize}
            onChange={(event) => update({ pageSize: Number(event.target.value) })}
            className="w-20 min-h-10 sm:min-h-8 py-1 text-xs tabular-nums"
          >
            {[10, 25, 50, 100].map((size) => (
              <option key={size} value={size}>
                {size}
              </option>
            ))}
          </Select>
          <Button
            size="sm"
            variant="secondary"
            disabled={filters.page <= 1 || loading}
            onClick={() => update({ page: filters.page - 1 })}
          >
            Previous
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={filters.page >= pageCount || loading}
            onClick={() => update({ page: filters.page + 1 })}
          >
            Next
          </Button>
        </div>
      </div>

      <HistoryDetail id={detailId} onClose={() => setDetailId(null)} />
    </section>
  );
}

function HistoryDetail({ id, onClose }: { id: string | null; onClose: () => void }) {
  const [entry, setEntry] = useState<CommandHistoryEntry | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const toast = useToast();

  useEffect(() => {
    setEntry(null);
    setError(null);
    if (!id) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    void (async () => {
      try {
        const data = await api.get<{ entry: CommandHistoryEntry }>(
          `/history/${encodeURIComponent(id)}`,
        );
        if (!cancelled) setEntry(data.entry);
      } catch (caught) {
        if (!cancelled) {
          setError(errorMessage(caught));
          toast("error", errorMessage(caught));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [id, toast]);

  const exit = exitBadge(entry?.exitStatus ?? null);
  const review = entry ? reviewBadge(entry.reviewStatus) : null;

  return (
    <Modal
      open={id !== null}
      onClose={onClose}
      align="right"
      width="xl"
      title={entry ? `${entry.toolName}: ${entry.workstationName ?? entry.workstationId}` : "Execution detail"}
      description={entry ? formatDateTime(entry.createdAt) : error ? "Could not load execution" : "Loading..."}
      footer={
        <Button variant="secondary" onClick={onClose}>
          Close
        </Button>
      }
    >
      {loading && !entry ? (
        <Spinner label="Loading execution" />
      ) : error && !entry ? (
        <ErrorBox message={error} />
      ) : entry ? (
        <div className="space-y-4">
          <div className="grid gap-2.5 sm:grid-cols-2">
            <Detail label="Review status">
              {review ? <Badge tone={review.tone}>{review.label}</Badge> : "-"}
            </Detail>
            <Detail label="Exit status">
              <Badge tone={exit.tone}>{exit.label}</Badge>
            </Detail>
            <Detail label="Permission mode">
              {entry.permissionMode ? permissionBadge(entry.permissionMode).label : "-"}
            </Detail>
            <Detail label="Duration" tabular>{formatDuration(entry.durationMs)}</Detail>
            <Detail label="Active folder">
              <span className="truncate font-mono text-xs" title={entry.activeFolder ?? ""}>
                {entry.activeFolder ?? "-"}
              </span>
            </Detail>
            <Detail label="OAuth client">
              <span className="truncate font-mono text-xs" title={entry.oauthClientId ?? ""}>
                {entry.oauthClientId ?? "-"}
              </span>
            </Detail>
            <Detail label="MCP session">
              <span className="truncate font-mono text-xs" title={entry.mcpSessionId ?? ""}>
                {entry.mcpSessionId ?? "-"}
              </span>
            </Detail>
            <Detail label="Human decision">
              {entry.humanDecisionBy
                ? `${entry.humanDecisionBy} via ${entry.humanDecisionVia ?? "unknown"}`
                : "-"}
            </Detail>
          </div>

          <section className="space-y-1.5">
            <h3 className="text-xs font-medium text-text-secondary">Code / payload</h3>
            <CodeBlock text={entry.codeSnippet} label="Copy code" maxHeight="max-h-64" caption="payload" />
          </section>

          <section className="space-y-2">
            <h3 className="text-xs font-medium text-text-secondary tabular-nums">
              Tool calls ({entry.toolCalls.length})
            </h3>
            {entry.toolCalls.length === 0 ? (
              <p className="text-xs text-muted">No sandbox tool calls recorded.</p>
            ) : (
              <ol className="space-y-2">
                {entry.toolCalls.map((call, index) => (
                  <li key={`${call.name}-${index}`} className="rounded-md border border-border bg-code p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs font-medium text-text">{call.name}</span>
                      <span className="flex items-center gap-2">
                        <Badge tone={call.ok ? "ok" : "danger"}>{call.ok ? "ok" : "failed"}</Badge>
                        <span className="font-mono text-xs tabular-nums text-muted">
                          {formatDuration(call.durationMs)}
                        </span>
                      </span>
                    </div>
                    <p className="mt-1 truncate font-mono text-xs text-text-secondary" title={call.argsJson}>
                      args: {call.argsJson}
                    </p>
                    {call.error ? <p className="mt-1 text-xs text-danger">{call.error}</p> : null}
                    {call.resultPreview ? (
                      <p className="mt-1 truncate font-mono text-xs text-muted" title={call.resultPreview}>
                        result: {call.resultPreview}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ol>
            )}
          </section>

          <div className="grid gap-3 lg:grid-cols-2">
            <section className="space-y-1.5">
              <h3 className="text-xs font-medium text-text-secondary">stdout</h3>
              <CodeBlock text={entry.stdoutText} label="Copy stdout" maxHeight="max-h-56" empty="(empty)" caption="stdout" />
            </section>
            <section className="space-y-1.5">
              <h3 className="text-xs font-medium text-text-secondary">stderr</h3>
              <CodeBlock text={entry.stderrText} label="Copy stderr" maxHeight="max-h-56" empty="(empty)" caption="stderr" />
            </section>
            <section className="space-y-1.5 lg:col-span-2">
              <h3 className="text-xs font-medium text-text-secondary">Return value (JSON)</h3>
              <CodeBlock
                text={formatResultJson(entry.resultJson)}
                label="Copy return value"
                maxHeight="max-h-56"
                empty="(no return value)"
                caption="json"
              />
            </section>
          </div>

          <section className="space-y-2 rounded-lg border border-border bg-surface p-3.5">
            <h3 className="text-xs font-semibold text-text">Review trail</h3>
            <p className="text-xs text-text-secondary">
              <span className="text-muted">AI verdict: </span>
              {entry.aiReviewVerdict ?? "not reviewed"}
            </p>
            <p className="text-xs text-text-secondary">
              <span className="text-muted">AI reason: </span>
              {entry.aiReviewReason ?? "-"}
            </p>
            <p className="text-xs text-text-secondary">
              <span className="text-muted">Human decision: </span>
              {entry.humanDecisionBy
                ? `${entry.humanDecisionBy} (${entry.humanDecisionVia ?? "unknown"})`
                : "not decided by a person"}
            </p>
          </section>
        </div>
      ) : null}
    </Modal>
  );
}

function Detail({
  label,
  tabular = false,
  children,
}: {
  label: string;
  tabular?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="min-w-0 rounded-md border border-border bg-surface px-3 py-2">
      <p className="text-xs text-muted">{label}</p>
      <div className={cx("mt-0.5 truncate text-xs font-medium text-text", tabular && "tabular-nums")}>
        {children}
      </div>
    </div>
  );
}
