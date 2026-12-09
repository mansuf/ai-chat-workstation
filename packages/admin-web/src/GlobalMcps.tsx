import { useCallback, useEffect, useRef, useState } from "react";
import type { MouseEvent, ReactNode } from "react";
import { Eye, Info, Pencil, Plus, RefreshCw, SlidersHorizontal, Trash2, X } from "lucide-react";
import { isModifiedClick } from "./router.ts";
import {
  ApiError,
  addGlobalMcp,
  errorMessage,
  listGlobalMcps,
  readGlobalMcp,
  removeGlobalMcp,
  updateGlobalMcp,
} from "./api.ts";
import {
  DEFAULT_MCP_FORM_DRAFT,
  describeMcpQuota,
  findDuplicateSkillPaths,
  formDraftToManifest,
  isMcpManifestFileName,
  isPristineMcpFormDraft,
  manifestToFormDraft,
  normalizeSkillFilePath,
  parseRawMcpManifest,
  reconcileSkillDeleteFiles,
} from "./helpers.ts";
import type { McpFormDraft, McpKvRow } from "./helpers.ts";
import type {
  GlobalMcpsListResponse,
  McpDetail,
  McpFileMap,
  McpSummary,
  McpTransport,
} from "./types.ts";
import {
  Badge,
  Button,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  ErrorBox,
  FOCUS,
  Field,
  IconButton,
  Input,
  Modal,
  Select,
  Spinner,
  Textarea,
  cardCls,
  cx,
  formatDateTime,
  labelCls,
  pageTitleCls,
  relativeTime,
  useToast,
} from "./ui.tsx";

function describeApiError(caught: unknown): string {
  return caught instanceof ApiError ? `${caught.code}: ${caught.message}` : errorMessage(caught);
}

function versionLabel(version: string | null): string {
  if (!version) return "-";
  return version.startsWith("v") ? version : `v${version}`;
}

function fileCountLabel(files: string[]): string {
  return `${files.length} ${files.length === 1 ? "file" : "files"}`;
}

function endpointPreview(mcp: McpSummary): string {
  if (mcp.transport === "http") return mcp.manifest.url ?? "-";
  const cmd = mcp.manifest.command ?? "";
  const args = (mcp.manifest.args ?? []).join(" ");
  return args ? `${cmd} ${args}` : cmd || "-";
}

function matchesQuery(mcp: McpSummary, needle: string): boolean {
  if (needle === "") return true;
  return (
    mcp.name.toLowerCase().includes(needle) ||
    mcp.transport.toLowerCase().includes(needle) ||
    (mcp.description ?? "").toLowerCase().includes(needle) ||
    mcp.tags.some((tag) => tag.toLowerCase().includes(needle)) ||
    endpointPreview(mcp).toLowerCase().includes(needle)
  );
}

function QuotaBar({
  label,
  value,
  title,
  pct,
  over,
}: {
  label: string;
  value: string;
  title: string;
  pct: number;
  over: boolean;
}): ReactNode {
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-xs font-medium text-text-secondary">{label}</span>
        <span className="shrink-0 font-mono text-xs tabular-nums text-text" title={title}>
          {value}
        </span>
      </div>
      <div
        role="progressbar"
        aria-label={`${label} used`}
        aria-valuenow={pct}
        aria-valuemin={0}
        aria-valuemax={100}
        title={title}
        className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-surface-subtle"
      >
        <div
          className={cx(
            "h-full rounded-full transition-[width] duration-150",
            over ? "bg-danger-fill" : pct >= 80 ? "bg-warn" : "bg-accent",
          )}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

export function GlobalMcps({
  onConfigureLimits,
}: {
  onConfigureLimits?: () => void;
} = {}): ReactNode {
  const toast = useToast();
  const [data, setData] = useState<GlobalMcpsListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [viewing, setViewing] = useState<McpSummary | null>(null);
  const [editor, setEditor] = useState<{ mode: "create" } | { mode: "edit"; mcp: McpSummary } | null>(null);
  const [pendingDelete, setPendingDelete] = useState<McpSummary | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await listGlobalMcps());
      setError(null);
      setLoadFailed(false);
    } catch (caught) {
      setError(describeApiError(caught));
      setLoadFailed(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const remove = async () => {
    if (!pendingDelete) return;
    const target = pendingDelete;
    setDeleting(true);
    try {
      await removeGlobalMcp(target.name);
      toast("success", `${target.name} deleted.`);
      setPendingDelete(null);
      await load();
    } catch (caught) {
      toast("error", describeApiError(caught));
    } finally {
      setDeleting(false);
    }
  };

  const openEditor = (target: McpSummary) => {
    setViewing(null);
    setEditor({ mode: "edit", mcp: target });
  };

  const mcps = data?.mcps ?? [];
  const needle = query.trim().toLowerCase();
  const filtered = mcps.filter((mcp) => matchesQuery(mcp, needle));
  const quota = data ? describeMcpQuota(data.usage) : null;

  return (
    <section className="space-y-6" aria-labelledby="global-mcps-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="global-mcps-heading" className={pageTitleCls}>
            Global MCPs
          </h1>
          <p className="text-xs text-muted">
            Your personal relay-stored MCP server definitions, available to all of your workstations.
          </p>
          <p className="text-xs tabular-nums text-muted">
            {data
              ? `${data.mcps.length} MCP server${data.mcps.length === 1 ? "" : "s"}`
              : loadFailed
                ? "Unable to load global MCP servers."
                : "Loading..."}
            {data && needle !== "" ? `, ${filtered.length} matching "${query.trim()}"` : ""}
          </p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
          <Input
            type="search"
            aria-label="Search global MCP servers by name, transport, description, or tags"
            placeholder="Search name, transport, tags..."
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-full sm:w-56"
          />
          <Button size="sm" variant="secondary" onClick={() => void load()} aria-label="Refresh global MCPs">
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button variant="primary" size="sm" onClick={() => setEditor({ mode: "create" })}>
            <Plus size={14} aria-hidden="true" />
            New MCP
          </Button>
        </div>
      </div>

      <div className="flex items-start gap-2 rounded-lg border border-border bg-surface-subtle px-3.5 py-2.5 text-xs leading-relaxed text-text-secondary">
        <Info size={15} className="mt-0.5 shrink-0 text-accent" aria-hidden="true" />
        <span>
          Stored per user on the relay; executed strictly on your connected PC-Agent (never on the relay host).
          Stdio commands run inside your workstation&apos;s allowed boundaries with filtered environment
          variables and blocked-command checks.
        </span>
      </div>

      {quota && data ? (
        <div className={cx(cardCls, "space-y-3 p-4")}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-text-secondary">Account quota</span>
            <a
              href="/app/settings#storage-limits"
              onClick={(event: MouseEvent<HTMLAnchorElement>) => {
                if (!onConfigureLimits || isModifiedClick(event)) return;
                event.preventDefault();
                onConfigureLimits();
              }}
              className={cx(
                "inline-flex min-h-11 sm:min-h-7 items-center gap-1.5 rounded-md px-2 text-xs font-medium text-accent transition-colors duration-150 hover:bg-accent-subtle hover:underline",
                FOCUS,
              )}
            >
              <SlidersHorizontal size={13} aria-hidden="true" />
              <span>Configure limits</span>
            </a>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <QuotaBar
              label="Folders"
              value={quota.foldersLabel}
              title={`${data.usage.folders} of ${data.usage.maxFolders} folders`}
              pct={quota.foldersPct}
              over={quota.foldersOver}
            />
            <QuotaBar
              label="Storage"
              value={quota.bytesLabel}
              title={`${data.usage.bytes} of ${data.usage.maxBytes} bytes`}
              pct={quota.bytesPct}
              over={quota.bytesOver}
            />
          </div>
        </div>
      ) : null}

      {error ? <ErrorBox message={error} onRetry={() => void load()} /> : null}

      {data === null ? (
        loading && !loadFailed ? (
          <div className="py-10">
            <Spinner label="Loading global MCP servers" />
          </div>
        ) : null
      ) : loadFailed && mcps.length === 0 ? null : mcps.length === 0 ? (
        <EmptyState
          title="No global MCP servers configured yet."
          description="Create a global MCP folder (mcp.json plus optional supporting files). Global MCPs are stored per user on the relay and executed strictly on your connected PC-Agent."
          action={
            <Button variant="primary" onClick={() => setEditor({ mode: "create" })}>
              <Plus size={14} aria-hidden="true" />
              New MCP
            </Button>
          }
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          title={`No MCP servers match "${query.trim()}".`}
          description="Try a different keyword or clear the search filter."
          action={
            <Button variant="secondary" onClick={() => setQuery("")}>
              Clear search
            </Button>
          }
        />
      ) : (
        <ul aria-label="Global MCP servers" className={cx(cardCls, "divide-y divide-border overflow-hidden")}>
          {filtered.map((mcp) => (
            <li
              key={mcp.name}
              title={mcp.path}
              className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <p className="truncate font-mono text-sm font-semibold text-text">{mcp.name}</p>
                  <Badge tone={mcp.transport === "http" ? "accent" : "neutral"}>{mcp.transport}</Badge>
                  {mcp.version ? <Badge tone="neutral">{versionLabel(mcp.version)}</Badge> : null}
                  {mcp.tags.map((tag) => (
                    <Badge key={tag} tone="accent">
                      {tag}
                    </Badge>
                  ))}
                </div>
                <p className="line-clamp-2 text-xs leading-relaxed text-text-secondary" title={mcp.description ?? ""}>
                  {mcp.description || "No description."}
                </p>
                <p className="truncate font-mono text-xs text-muted" title={endpointPreview(mcp)}>
                  {endpointPreview(mcp)}
                </p>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums text-muted">
                  <span>{fileCountLabel(mcp.files)}</span>
                  <span title={formatDateTime(mcp.updatedAt)}>updated {relativeTime(mcp.updatedAt)}</span>
                </div>
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                <Button size="sm" variant="secondary" onClick={() => setViewing(mcp)}>
                  <Eye size={13} aria-hidden="true" />
                  View
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setEditor({ mode: "edit", mcp })}>
                  <Pencil size={13} aria-hidden="true" />
                  Edit
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="hover:text-danger"
                  onClick={() => setPendingDelete(mcp)}
                >
                  <Trash2 size={13} aria-hidden="true" />
                  Delete
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}

      {viewing ? (
        <McpDetailModal mcp={viewing} onClose={() => setViewing(null)} onEdit={openEditor} />
      ) : null}

      {editor ? (
        <McpEditorModal
          mode={editor.mode}
          mcp={editor.mode === "edit" ? editor.mcp : null}
          onClose={() => setEditor(null)}
          onSaved={async (message) => {
            setEditor(null);
            toast("success", message);
            await load();
          }}
        />
      ) : null}

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete global MCP server"
        body={
          <span>
            Delete the global MCP folder{" "}
            <strong className="font-mono text-text">{pendingDelete?.name}</strong>? Its{" "}
            <span className="font-mono">mcp.json</span> and supporting files are removed from your relay store
            and its quota is released.
          </span>
        }
        confirmLabel="Delete MCP"
        busy={deleting}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => void remove()}
      />
    </section>
  );
}

function McpDetailModal({
  mcp,
  onClose,
  onEdit,
}: {
  mcp: McpSummary;
  onClose: () => void;
  onEdit: (mcp: McpSummary) => void;
}): ReactNode {
  const [detail, setDetail] = useState<McpDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [file, setFile] = useState<{ loading: boolean; content: string | null; error: string | null }>({
    loading: false,
    content: null,
    error: null,
  });
  const requestToken = useRef(0);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setDetail(null);
    void (async () => {
      try {
        const payload = await readGlobalMcp(mcp.name);
        if (!cancelled) setDetail(payload);
      } catch (caught) {
        if (!cancelled) setError(describeApiError(caught));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [mcp.name, attempt]);

  const loadFile = useCallback(
    async (path: string) => {
      const token = requestToken.current + 1;
      requestToken.current = token;
      setSelected(path);
      setFile({ loading: true, content: null, error: null });
      try {
        const payload = await readGlobalMcp(mcp.name, path);
        if (requestToken.current !== token) return;
        setFile({ loading: false, content: payload.fileContent ?? "", error: null });
      } catch (caught) {
        if (requestToken.current !== token) return;
        setFile({ loading: false, content: null, error: describeApiError(caught) });
      }
    },
    [mcp.name],
  );

  const supporting = (detail?.files ?? []).filter((entry) => entry !== "mcp.json");

  return (
    <Modal
      open
      onClose={onClose}
      title={<span className="font-mono">{mcp.name}</span>}
      description={`${mcp.transport}, ${versionLabel(mcp.version)}, ${fileCountLabel(mcp.files)}`}
      width="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button variant="primary" onClick={() => onEdit(mcp)}>
            <Pencil size={13} aria-hidden="true" />
            Edit
          </Button>
        </>
      }
    >
      {error ? (
        <ErrorBox
          message={error}
          onRetry={() => {
            setError(null);
            setAttempt((value) => value + 1);
          }}
        />
      ) : detail === null ? (
        <Spinner label="Loading MCP server" />
      ) : (
        <div className="space-y-4">
          <div className="grid gap-2.5 sm:grid-cols-3">
            <div className="rounded-md border border-border bg-surface px-3 py-2">
              <p className="text-xs text-muted">Transport</p>
              <p className="mt-0.5 font-mono text-xs font-medium text-text">{detail.manifest.transport}</p>
            </div>
            <div className="rounded-md border border-border bg-surface px-3 py-2 sm:col-span-2">
              <p className="text-xs text-muted">
                {detail.manifest.transport === "http" ? "Endpoint URL" : "Command"}
              </p>
              <p className="mt-0.5 truncate font-mono text-xs font-medium text-text" title={endpointPreview(detail)}>
                {endpointPreview(detail)}
              </p>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-[minmax(0,13rem)_minmax(0,1fr)]">
            <div className="min-w-0 space-y-1.5">
              <p className={labelCls} title={detail.path}>
                Files
              </p>
              <ul className="space-y-1">
                <li>
                  <button
                    type="button"
                    aria-current={selected === null ? "true" : undefined}
                    onClick={() => {
                      requestToken.current += 1;
                      setSelected(null);
                      setFile({ loading: false, content: null, error: null });
                    }}
                    className={cx(
                      "min-h-10 sm:min-h-8 w-full truncate rounded-md px-2.5 py-1.5 text-left font-mono text-xs transition-colors duration-150",
                      selected === null
                        ? "bg-accent-subtle font-medium text-accent"
                        : "text-text-secondary hover:bg-surface-subtle hover:text-text",
                      FOCUS,
                    )}
                  >
                    mcp.json
                  </button>
                </li>
                {supporting.map((path) => (
                  <li key={path}>
                    <button
                      type="button"
                      aria-current={selected === path ? "true" : undefined}
                      title={path}
                      onClick={() => void loadFile(path)}
                      className={cx(
                        "min-h-10 sm:min-h-8 w-full truncate rounded-md px-2.5 py-1.5 text-left font-mono text-xs transition-colors duration-150",
                        selected === path
                          ? "bg-accent-subtle font-medium text-accent"
                          : "text-text-secondary hover:bg-surface-subtle hover:text-text",
                        FOCUS,
                      )}
                    >
                      {path}
                    </button>
                  </li>
                ))}
              </ul>
              {supporting.length === 0 ? (
                <p className="px-2 text-xs text-muted">No supporting files.</p>
              ) : null}
            </div>

            <div className="min-w-0">
              {selected === null ? (
                <CodeBlock text={detail.manifestRaw} label="Copy mcp.json" maxHeight="max-h-[26rem]" caption="mcp.json" />
              ) : file.loading ? (
                <Spinner label={`Loading ${selected}`} />
              ) : file.error ? (
                <ErrorBox message={file.error} onRetry={() => void loadFile(selected)} />
              ) : (
                <CodeBlock
                  text={file.content}
                  label={`Copy ${selected}`}
                  maxHeight="max-h-[26rem]"
                  empty="This file is empty."
                  caption={selected}
                />
              )}
            </div>
          </div>
        </div>
      )}
    </Modal>
  );
}

interface FileDraft {
  id: number;
  path: string;
  content: string;
  original: string;
  existing: boolean;
  loading: boolean;
  error: string | null;
}

let nextMcpDraftId = 0;

function emptyFileDraft(): FileDraft {
  nextMcpDraftId += 1;
  return { id: nextMcpDraftId, path: "", content: "", original: "", existing: false, loading: false, error: null };
}

function McpEditorModal({
  mode,
  mcp,
  onClose,
  onSaved,
}: {
  mode: "create" | "edit";
  mcp: McpSummary | null;
  onClose: () => void;
  onSaved: (message: string) => Promise<void>;
}): ReactNode {
  const toast = useToast();
  const [name, setName] = useState(mcp?.name ?? "");
  const [editorMode, setEditorMode] = useState<"form" | "raw">("form");
  const [form, setForm] = useState<McpFormDraft>(() =>
    mcp ? manifestToFormDraft(mcp.manifest) : { ...DEFAULT_MCP_FORM_DRAFT, envRows: [], headerRows: [] },
  );
  const [rawJson, setRawJson] = useState("");
  const [rows, setRows] = useState<FileDraft[]>([]);
  const [removed, setRemoved] = useState<string[]>([]);
  const [loading, setLoading] = useState(mode === "edit");
  const [loadFailed, setLoadFailed] = useState(false);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (mode !== "edit" || !mcp) return;
    let cancelled = false;
    const target = mcp.name;
    setLoading(true);
    setLoadFailed(false);
    setError(null);
    setRemoved([]);
    void (async () => {
      try {
        const detail = await readGlobalMcp(target);
        if (cancelled) return;
        setForm(manifestToFormDraft(detail.manifest));
        setRawJson(detail.manifestRaw);
        const files = detail.files.filter((entry) => entry !== "mcp.json");
        setRows(files.map((entry) => ({ ...emptyFileDraft(), path: entry, existing: true, loading: true })));
        await Promise.all(
          files.map(async (entry) => {
            try {
              const payload = await readGlobalMcp(target, entry);
              if (cancelled) return;
              const text = payload.fileContent ?? "";
              setRows((current) =>
                current.map((row) =>
                  row.existing && row.path === entry
                    ? { ...row, content: text, original: text, loading: false }
                    : row,
                ),
              );
            } catch (caught) {
              if (cancelled) return;
              setRows((current) =>
                current.map((row) =>
                  row.existing && row.path === entry
                    ? { ...row, loading: false, error: describeApiError(caught) }
                    : row,
                ),
              );
            }
          }),
        );
        if (!cancelled) setLoading(false);
      } catch (caught) {
        if (cancelled) return;
        setError(describeApiError(caught));
        setLoadFailed(true);
        setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [mode, mcp, loadAttempt]);

  const filesLoading = rows.some((row) => row.loading);
  const duplicatePaths = findDuplicateSkillPaths(rows.map((row) => row.path));
  const duplicateSet = new Set(duplicatePaths);
  const shadowedManifest = rows.some((row) => row.path.trim() !== "" && isMcpManifestFileName(row.path));

  const patchForm = (changes: Partial<McpFormDraft>) => {
    setError(null);
    setForm((current) => ({ ...current, ...changes }));
  };

  const switchMode = (next: "form" | "raw") => {
    if (next === editorMode) return;
    setError(null);
    if (next === "raw") {
      const built = formDraftToManifest(form);
      if (built.ok) {
        setRawJson(built.raw);
        setEditorMode("raw");
        return;
      }
      if (mode === "create" && isPristineMcpFormDraft(form) && !rawJson.trim()) {
        setRawJson(
          `${JSON.stringify(
            { transport: "stdio", command: "bun", args: ["run", "./server.ts"] },
            null,
            2,
          )}\n`,
        );
        setEditorMode("raw");
        return;
      }
      setError(`Cannot switch to Raw mcp.json: ${built.error}`);
      return;
    }
    const parsed = parseRawMcpManifest(rawJson);
    if (!parsed.ok) {
      setError(`Cannot switch to Structured form: ${parsed.error}`);
      return;
    }
    setForm(manifestToFormDraft(parsed.manifest));
    setEditorMode("form");
  };

  const patchKvRow = (field: "envRows" | "headerRows", index: number, changes: Partial<McpKvRow>) => {
    setForm((current) => ({
      ...current,
      [field]: current[field].map((item, idx) => (idx === index ? { ...item, ...changes } : item)),
    }));
  };

  const addKvRow = (field: "envRows" | "headerRows") => {
    setForm((current) => ({
      ...current,
      [field]: [...current[field], { key: "", value: "" }],
    }));
  };

  const removeKvRow = (field: "envRows" | "headerRows", index: number) => {
    setForm((current) => ({
      ...current,
      [field]: current[field].filter((_, idx) => idx !== index),
    }));
  };

  const patchFileRow = (index: number, changes: Partial<FileDraft>) => {
    setRows((current) => current.map((row, idx) => (idx === index ? { ...row, ...changes } : row)));
  };

  const removeFileRow = (index: number) => {
    const row = rows[index];
    if (!row) return;
    if (row.existing && row.path.trim() !== "" && !removed.includes(row.path)) {
      setRemoved([...removed, row.path]);
    }
    setRows(rows.filter((_, idx) => idx !== index));
  };

  const submit = async () => {
    if (loading || loadFailed || filesLoading) return;
    const trimmedName = name.trim();
    if (mode === "create" && trimmedName === "") {
      setError("MCP server slug is required.");
      return;
    }
    if (duplicatePaths.length > 0) {
      setError(`Duplicate supporting file paths: ${duplicatePaths.join(", ")}.`);
      return;
    }
    if (shadowedManifest) {
      setError('Supporting files cannot overwrite "mcp.json". Edit the manifest section instead.');
      return;
    }

    let manifestText: string;
    if (editorMode === "form") {
      const built = formDraftToManifest(form);
      if (!built.ok) {
        setError(built.error);
        return;
      }
      manifestText = built.raw;
    } else {
      const parsed = parseRawMcpManifest(rawJson);
      if (!parsed.ok) {
        setError(parsed.error);
        return;
      }
      manifestText = rawJson;
    }

    const files: McpFileMap = {};
    for (const row of rows) {
      if (row.loading || row.error) continue;
      const path = row.path.trim();
      if (path === "") continue;
      if (mode === "edit" && row.existing && row.content === row.original) continue;
      files[path] = row.content;
    }
    const deleteFiles = reconcileSkillDeleteFiles(removed, files);

    setBusy(true);
    setError(null);
    try {
      if (mode === "create") {
        await addGlobalMcp({
          name: trimmedName,
          manifest: manifestText,
          ...(Object.keys(files).length > 0 ? { files } : {}),
        });
        await onSaved(`${trimmedName} created.`);
      } else if (mcp) {
        await updateGlobalMcp(mcp.name, {
          manifest: manifestText,
          ...(Object.keys(files).length > 0 ? { files } : {}),
          ...(deleteFiles.length > 0 ? { deleteFiles } : {}),
        });
        await onSaved(`${mcp.name} updated.`);
      }
    } catch (caught) {
      const message = describeApiError(caught);
      setError(message);
      toast("error", message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={busy ? () => {} : onClose}
      dismissible={!busy}
      title={mode === "create" ? "Create global MCP server" : `Edit ${mcp?.name ?? "global MCP"}`}
      description={
        mode === "create"
          ? "Define mcp.json and optional supporting files. Execution always happens on your connected PC-Agent."
          : "Edit mcp.json or supporting files. Removed files are deleted from your relay store on save."
      }
      width="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            disabled={busy || loading || loadFailed || filesLoading || duplicatePaths.length > 0 || shadowedManifest}
          >
            {busy ? "Saving..." : mode === "create" ? "Create MCP" : "Save changes"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {loadFailed && error ? (
          <ErrorBox message={error} onRetry={() => setLoadAttempt((value) => value + 1)} />
        ) : error ? (
          <ErrorBox message={error} />
        ) : null}
        {loading ? (
          <Spinner label="Loading MCP server" />
        ) : loadFailed ? null : (
          <>
            <div className="flex flex-wrap items-end justify-between gap-3">
              <Field
                label="MCP slug"
                htmlFor="mcp-name"
                className="min-w-0 flex-1"
                hint={
                  mode === "edit"
                    ? "The folder slug is fixed for an existing MCP server."
                    : "Lowercase letters, digits, hyphens, or underscores ([a-z0-9-_])."
                }
              >
                <Input
                  id="mcp-name"
                  value={name}
                  readOnly={mode === "edit"}
                  onChange={(event) => setName(event.target.value)}
                  className="font-mono text-xs"
                  spellCheck={false}
                  maxLength={64}
                  placeholder="local-docs-mcp"
                  autoFocus={mode === "create"}
                />
              </Field>
              <div className="flex items-center gap-1 rounded-md border border-border bg-surface p-1" role="group" aria-label="Manifest editor mode">
                <Button
                  size="sm"
                  variant={editorMode === "form" ? "primary" : "ghost"}
                  aria-pressed={editorMode === "form"}
                  onClick={() => switchMode("form")}
                >
                  Structured form
                </Button>
                <Button
                  size="sm"
                  variant={editorMode === "raw" ? "primary" : "ghost"}
                  aria-pressed={editorMode === "raw"}
                  onClick={() => switchMode("raw")}
                >
                  Raw mcp.json
                </Button>
              </div>
            </div>

            {editorMode === "form" ? (
              <div className="space-y-4 rounded-lg border border-border bg-surface p-4">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <Field label="Transport" htmlFor="mcp-transport">
                    <Select
                      id="mcp-transport"
                      value={form.transport}
                      onChange={(event) => patchForm({ transport: event.target.value as McpTransport })}
                    >
                      <option value="stdio">stdio (local process on PC-Agent)</option>
                      <option value="http">http (Streamable HTTP via PC-Agent)</option>
                    </Select>
                  </Field>
                  <Field label="Version" htmlFor="mcp-version">
                    <Input
                      id="mcp-version"
                      value={form.version}
                      onChange={(event) => patchForm({ version: event.target.value })}
                      placeholder="1.0.0"
                      className="font-mono text-xs"
                    />
                  </Field>
                  <Field label="Timeout (ms)" htmlFor="mcp-timeout" hint="1000 to 120000 ms">
                    <Input
                      id="mcp-timeout"
                      type="number"
                      min={1000}
                      max={120000}
                      step={1000}
                      value={form.timeoutMs}
                      onChange={(event) => patchForm({ timeoutMs: event.target.value })}
                      className="font-mono text-xs tabular-nums"
                    />
                  </Field>
                  <Field label="Tags" htmlFor="mcp-tags" hint="Comma separated">
                    <Input
                      id="mcp-tags"
                      value={form.tags}
                      onChange={(event) => patchForm({ tags: event.target.value })}
                      placeholder="docs, local"
                    />
                  </Field>
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field
                    label="Display name (optional)"
                    htmlFor="mcp-display-name"
                    hint='Optional "name" field stored inside mcp.json.'
                  >
                    <Input
                      id="mcp-display-name"
                      value={form.name ?? ""}
                      onChange={(event) => patchForm({ name: event.target.value })}
                      placeholder="Local Docs MCP"
                      maxLength={128}
                    />
                  </Field>
                  <Field label="Description" htmlFor="mcp-description">
                    <Input
                      id="mcp-description"
                      value={form.description}
                      onChange={(event) => patchForm({ description: event.target.value })}
                      placeholder="What tools this MCP server provides"
                      maxLength={1000}
                    />
                  </Field>
                </div>

                {form.transport === "stdio" ? (
                  <div className="space-y-3 border-t border-border pt-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field
                        label="Command"
                        htmlFor="mcp-command"
                        hint="Executable on PATH or relative path inside this MCP folder (for example ./server.ts)."
                      >
                        <Input
                          id="mcp-command"
                          value={form.command}
                          onChange={(event) => patchForm({ command: event.target.value })}
                          className="font-mono text-xs"
                          placeholder="bun"
                          spellCheck={false}
                        />
                      </Field>
                      <Field
                        label="Working directory (optional)"
                        htmlFor="mcp-cwd"
                        hint='Use ".", "active_folder", or an allowed path.'
                      >
                        <Input
                          id="mcp-cwd"
                          value={form.cwd}
                          onChange={(event) => patchForm({ cwd: event.target.value })}
                          className="font-mono text-xs"
                          placeholder="."
                          spellCheck={false}
                        />
                      </Field>
                    </div>
                    <Field
                      label="Arguments (optional)"
                      htmlFor="mcp-args"
                      hint="One argument per line (preserves spaces inside an argument)."
                    >
                      <Textarea
                        id="mcp-args"
                        rows={3}
                        value={form.argsText}
                        onChange={(event) => patchForm({ argsText: event.target.value })}
                        placeholder={"run\n./server.ts"}
                        spellCheck={false}
                      />
                    </Field>
                    <KvListEditor
                      label="Environment variables (optional)"
                      hint="Filtered through childEnv() on PC-Agent; credential and loader variables are stripped."
                      keyPlaceholder="API_MODE"
                      valuePlaceholder="readonly"
                      rows={form.envRows}
                      onAdd={() => addKvRow("envRows")}
                      onChange={(index, changes) => patchKvRow("envRows", index, changes)}
                      onRemove={(index) => removeKvRow("envRows", index)}
                    />
                  </div>
                ) : (
                  <div className="space-y-3 border-t border-border pt-3">
                    <Field
                      label="Endpoint URL"
                      htmlFor="mcp-url"
                      hint="Must use http:// or https://. Dialed strictly from your connected PC-Agent."
                    >
                      <Input
                        id="mcp-url"
                        value={form.url}
                        onChange={(event) => patchForm({ url: event.target.value })}
                        className="font-mono text-xs"
                        placeholder="http://127.0.0.1:8787/mcp"
                        spellCheck={false}
                      />
                    </Field>
                    <KvListEditor
                      label="HTTP headers (optional)"
                      hint="Sent by PC-Agent on Streamable HTTP requests."
                      keyPlaceholder="X-Workspace-Profile"
                      valuePlaceholder="dev"
                      rows={form.headerRows}
                      onAdd={() => addKvRow("headerRows")}
                      onChange={(index, changes) => patchKvRow("headerRows", index, changes)}
                      onRemove={(index) => removeKvRow("headerRows", index)}
                    />
                  </div>
                )}
              </div>
            ) : (
              <Field
                label="mcp.json"
                htmlFor="mcp-raw-json"
                hint='Valid JSON object with "transport" ("stdio" or "http") and matching transport fields.'
              >
                <Textarea
                  id="mcp-raw-json"
                  rows={14}
                  value={rawJson}
                  onChange={(event) => setRawJson(event.target.value)}
                  spellCheck={false}
                  placeholder={'{\n  "transport": "stdio",\n  "command": "bun",\n  "args": ["run", "./server.ts"]\n}'}
                />
              </Field>
            )}

            <div className="space-y-3 rounded-lg border border-border bg-surface p-3.5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <p className={labelCls}>Supporting files</p>
                  <p className="text-xs text-muted">
                    Optional scripts or configs bundled with this MCP folder (for example{" "}
                    <span className="font-mono text-text">server.ts</span>). Materialized in an isolated temp
                    directory on your PC-Agent at runtime.
                  </p>
                </div>
                <Button size="sm" variant="secondary" onClick={() => setRows([...rows, emptyFileDraft()])}>
                  <Plus size={13} aria-hidden="true" />
                  Add file
                </Button>
              </div>

              {duplicatePaths.length > 0 ? (
                <p role="alert" className="text-xs text-danger">
                  Duplicate supporting file paths: <span className="font-mono">{duplicatePaths.join(", ")}</span>.
                </p>
              ) : null}

              {shadowedManifest ? (
                <p role="alert" className="text-xs text-danger">
                  Supporting files cannot be named <span className="font-mono">mcp.json</span>.
                </p>
              ) : null}

              {rows.length === 0 ? (
                <p className="text-xs text-muted">No supporting files.</p>
              ) : (
                <ul className="space-y-2.5">
                  {rows.map((row, index) => {
                    const normalizedPath = normalizeSkillFilePath(row.path);
                    const isDuplicate = normalizedPath !== "" && duplicateSet.has(normalizedPath);
                    const isManifest = row.path.trim() !== "" && isMcpManifestFileName(row.path);
                    return (
                      <li
                        key={row.id}
                        className="space-y-2 rounded-md border border-border bg-surface-elevated p-2.5"
                      >
                        <div className="flex items-center gap-2">
                          <Input
                            aria-label={`Supporting file path ${index + 1}`}
                            aria-invalid={isDuplicate || isManifest || undefined}
                            value={row.path}
                            readOnly={row.existing}
                            onChange={(event) => patchFileRow(index, { path: event.target.value })}
                            className={cx(
                              "min-w-0 flex-1 font-mono text-xs",
                              (isDuplicate || isManifest) && "border-danger-border focus-visible:ring-danger",
                            )}
                            spellCheck={false}
                            placeholder="server.ts"
                          />
                          <IconButton
                            label={`Remove ${row.path.trim() === "" ? "file" : row.path}`}
                            onClick={() => removeFileRow(index)}
                            className="shrink-0 hover:text-danger"
                          >
                            <Trash2 size={14} aria-hidden="true" />
                          </IconButton>
                        </div>
                        {row.error ? (
                          <ErrorBox message={row.error} />
                        ) : row.loading ? (
                          <Spinner label="Loading file" />
                        ) : (
                          <Textarea
                            aria-label={`Content of ${row.path.trim() === "" ? `file ${index + 1}` : row.path}`}
                            rows={5}
                            value={row.content}
                            onChange={(event) => patchFileRow(index, { content: event.target.value })}
                            spellCheck={false}
                            placeholder="File contents..."
                          />
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}

function KvListEditor({
  label,
  hint,
  keyPlaceholder,
  valuePlaceholder,
  rows,
  onAdd,
  onChange,
  onRemove,
}: {
  label: string;
  hint: string;
  keyPlaceholder: string;
  valuePlaceholder: string;
  rows: McpKvRow[];
  onAdd: () => void;
  onChange: (index: number, changes: Partial<McpKvRow>) => void;
  onRemove: (index: number) => void;
}): ReactNode {
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className={labelCls}>{label}</p>
          <p className="text-xs text-muted">{hint}</p>
        </div>
        <Button size="sm" variant="secondary" onClick={onAdd}>
          <Plus size={13} aria-hidden="true" />
          Add entry
        </Button>
      </div>
      {rows.length > 0 ? (
        <div className="space-y-2">
          {rows.map((row, index) => (
            <div key={index} className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
              <Input
                value={row.key}
                onChange={(event) => onChange(index, { key: event.target.value })}
                aria-label={`${label} key ${index + 1}`}
                placeholder={keyPlaceholder}
                className="min-w-0 flex-1 font-mono text-xs"
                spellCheck={false}
              />
              <Input
                value={row.value}
                onChange={(event) => onChange(index, { value: event.target.value })}
                aria-label={`${label} value ${index + 1}`}
                placeholder={valuePlaceholder}
                className="min-w-0 flex-1 font-mono text-xs"
                spellCheck={false}
              />
              <IconButton
                label={`Remove ${label} row ${index + 1}`}
                onClick={() => onRemove(index)}
                className="shrink-0 hover:text-danger"
              >
                <X size={14} aria-hidden="true" />
              </IconButton>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
