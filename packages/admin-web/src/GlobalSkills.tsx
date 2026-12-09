import { useCallback, useEffect, useRef, useState } from "react";
import type { MouseEvent, ReactNode } from "react";
import { Eye, Pencil, Plus, RefreshCw, SlidersHorizontal, Trash2 } from "lucide-react";
import { isModifiedClick } from "./router.ts";
import {
  ApiError,
  addGlobalSkill,
  deleteGlobalSkill,
  errorMessage,
  listGlobalSkills,
  readGlobalSkill,
  updateGlobalSkill,
} from "./api.ts";
import {
  describeQuota,
  findDuplicateSkillPaths,
  normalizeSkillFilePath,
  reconcileSkillDeleteFiles,
} from "./helpers.ts";
import type {
  GlobalSkillDetail,
  GlobalSkillsListResponse,
  SkillFileMap,
  SkillSummary,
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

function matchesQuery(skill: SkillSummary, needle: string): boolean {
  if (needle === "") return true;
  return (
    skill.name.toLowerCase().includes(needle) ||
    (skill.description ?? "").toLowerCase().includes(needle) ||
    skill.tags.some((tag) => tag.toLowerCase().includes(needle))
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

export function GlobalSkills({
  onConfigureLimits,
}: {
  onConfigureLimits?: () => void;
} = {}): ReactNode {
  const toast = useToast();
  const [data, setData] = useState<GlobalSkillsListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [viewing, setViewing] = useState<SkillSummary | null>(null);
  const [editor, setEditor] = useState<{ mode: "create" } | { mode: "edit"; skill: SkillSummary } | null>(
    null,
  );
  const [pendingDelete, setPendingDelete] = useState<SkillSummary | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await listGlobalSkills());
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
      await deleteGlobalSkill(target.name);
      toast("success", `${target.name} deleted.`);
      setPendingDelete(null);
      await load();
    } catch (caught) {
      toast("error", describeApiError(caught));
    } finally {
      setDeleting(false);
    }
  };

  const openEditor = (target: SkillSummary) => {
    setViewing(null);
    setEditor({ mode: "edit", skill: target });
  };

  const skills = data?.skills ?? [];
  const needle = query.trim().toLowerCase();
  const filtered = skills.filter((skill) => matchesQuery(skill, needle));
  const quota = data ? describeQuota(data.usage) : null;

  return (
    <section className="space-y-6" aria-labelledby="global-skills-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="global-skills-heading" className={pageTitleCls}>
            Global skills
          </h1>
          <p className="text-xs text-muted">
            Your personal relay-stored skill library, shared across all of your workstations. Local skills stay
            on their individual workstation.
          </p>
          <p className="text-xs tabular-nums text-muted">
            {data
              ? `${data.skills.length} ${data.skills.length === 1 ? "skill" : "skills"}`
              : loadFailed
                ? "Unable to load global skills."
                : "Loading..."}
            {data && needle !== "" ? `, ${filtered.length} matching "${query.trim()}"` : ""}
          </p>
        </div>
        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
          <Input
            type="search"
            aria-label="Search global skills by name, description, or tags"
            placeholder="Search name, tags..."
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-full sm:w-56"
          />
          <Button size="sm" variant="secondary" onClick={() => void load()} aria-label="Refresh global skills">
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button variant="primary" size="sm" onClick={() => setEditor({ mode: "create" })}>
            <Plus size={14} aria-hidden="true" />
            New skill
          </Button>
        </div>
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
            <Spinner label="Loading global skills" />
          </div>
        ) : null
      ) : loadFailed && skills.length === 0 ? null : skills.length === 0 ? (
        <EmptyState
          title="No global skills stored yet."
          description="A global skill is a folder on the relay containing SKILL.md plus optional supporting files, available across all of your workstations."
          action={
            <Button variant="primary" onClick={() => setEditor({ mode: "create" })}>
              <Plus size={14} aria-hidden="true" />
              New skill
            </Button>
          }
        />
      ) : filtered.length === 0 ? (
        <EmptyState
          title={`No skills match "${query.trim()}".`}
          description="Try a different keyword or clear the search filter."
          action={
            <Button variant="secondary" onClick={() => setQuery("")}>
              Clear search
            </Button>
          }
        />
      ) : (
        <ul aria-label="Global skills" className={cx(cardCls, "divide-y divide-border overflow-hidden")}>
          {filtered.map((skill) => (
            <li
              key={skill.name}
              title={skill.path}
              className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <p className="truncate font-mono text-sm font-semibold text-text">{skill.name}</p>
                  <Badge tone="neutral">{versionLabel(skill.version)}</Badge>
                  {skill.tags.map((tag) => (
                    <Badge key={tag} tone="accent">
                      {tag}
                    </Badge>
                  ))}
                </div>
                <p className="line-clamp-2 text-xs leading-relaxed text-text-secondary" title={skill.description ?? ""}>
                  {skill.description || "No description."}
                </p>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs tabular-nums text-muted">
                  <span>{fileCountLabel(skill.files)}</span>
                  <span title={formatDateTime(skill.updatedAt)}>
                    updated {relativeTime(skill.updatedAt)}
                  </span>
                </div>
              </div>
              <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                <Button size="sm" variant="secondary" onClick={() => setViewing(skill)}>
                  <Eye size={13} aria-hidden="true" />
                  View
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setEditor({ mode: "edit", skill })}>
                  <Pencil size={13} aria-hidden="true" />
                  Edit
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="hover:text-danger"
                  onClick={() => setPendingDelete(skill)}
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
        <SkillDetailModal skill={viewing} onClose={() => setViewing(null)} onEdit={openEditor} />
      ) : null}

      {editor ? (
        <SkillEditor
          mode={editor.mode}
          skill={editor.mode === "edit" ? editor.skill : null}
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
        title="Delete global skill"
        body={
          <span>
            Delete the global skill folder{" "}
            <strong className="font-mono text-text">{pendingDelete?.name}</strong>? Every file inside the
            folder is removed from your relay skills store and its quota is released.
          </span>
        }
        confirmLabel="Delete skill"
        busy={deleting}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => void remove()}
      />
    </section>
  );
}

function SkillDetailModal({
  skill,
  onClose,
  onEdit,
}: {
  skill: SkillSummary;
  onClose: () => void;
  onEdit: (skill: SkillSummary) => void;
}): ReactNode {
  const [detail, setDetail] = useState<GlobalSkillDetail | null>(null);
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
        const payload = await readGlobalSkill(skill.name);
        if (!cancelled) setDetail(payload);
      } catch (caught) {
        if (!cancelled) setError(describeApiError(caught));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [skill.name, attempt]);

  const loadFile = useCallback(
    async (path: string) => {
      const token = requestToken.current + 1;
      requestToken.current = token;
      setSelected(path);
      setFile({ loading: true, content: null, error: null });
      try {
        const payload = await readGlobalSkill(skill.name, path);
        if (requestToken.current !== token) return;
        setFile({ loading: false, content: payload.fileContent ?? "", error: null });
      } catch (caught) {
        if (requestToken.current !== token) return;
        setFile({ loading: false, content: null, error: describeApiError(caught) });
      }
    },
    [skill.name],
  );

  const supporting = (detail?.files ?? []).filter((entry) => entry !== "SKILL.md");

  return (
    <Modal
      open
      onClose={onClose}
      title={<span className="font-mono">{skill.name}</span>}
      description={`${versionLabel(skill.version)}, ${fileCountLabel(skill.files)}`}
      width="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button variant="primary" onClick={() => onEdit(skill)}>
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
        <Spinner label="Loading skill" />
      ) : (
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
                  SKILL.md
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
              <CodeBlock text={detail.content} label="Copy SKILL.md" maxHeight="max-h-[26rem]" caption="SKILL.md" />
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

let nextDraftId = 0;

function emptyDraft(): FileDraft {
  nextDraftId += 1;
  return { id: nextDraftId, path: "", content: "", original: "", existing: false, loading: false, error: null };
}

function SkillEditor({
  mode,
  skill,
  onClose,
  onSaved,
}: {
  mode: "create" | "edit";
  skill: SkillSummary | null;
  onClose: () => void;
  onSaved: (message: string) => Promise<void>;
}): ReactNode {
  const toast = useToast();
  const [name, setName] = useState(skill?.name ?? "");
  const [content, setContent] = useState("");
  const [rows, setRows] = useState<FileDraft[]>([]);
  const [removed, setRemoved] = useState<string[]>([]);
  const [loading, setLoading] = useState(mode === "edit");
  const [loadFailed, setLoadFailed] = useState(false);
  const [loadAttempt, setLoadAttempt] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (mode !== "edit" || !skill) return;
    let cancelled = false;
    const target = skill.name;
    setLoading(true);
    setLoadFailed(false);
    setError(null);
    setRemoved([]);
    void (async () => {
      try {
        const detail = await readGlobalSkill(target);
        if (cancelled) return;
        setContent(detail.content);
        const files = detail.files.filter((entry) => entry !== "SKILL.md");
        setRows(files.map((entry) => ({ ...emptyDraft(), path: entry, existing: true, loading: true })));
        await Promise.all(
          files.map(async (entry) => {
            try {
              const payload = await readGlobalSkill(target, entry);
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
  }, [mode, skill, loadAttempt]);

  const filesLoading = rows.some((row) => row.loading);
  const duplicatePaths = findDuplicateSkillPaths(rows.map((row) => row.path));
  const duplicateSet = new Set(duplicatePaths);

  const patchRow = (index: number, changes: Partial<FileDraft>) => {
    setRows((current) => current.map((row, item) => (item === index ? { ...row, ...changes } : row)));
  };

  const removeRow = (index: number) => {
    const row = rows[index];
    if (!row) return;
    if (row.existing && row.path.trim() !== "" && !removed.includes(row.path)) {
      setRemoved([...removed, row.path]);
    }
    setRows(rows.filter((_, item) => item !== index));
  };

  const submit = async () => {
    if (loading || loadFailed || filesLoading) return;
    const trimmedName = name.trim();
    if (mode === "create" && trimmedName === "") {
      setError("Skill name is required.");
      return;
    }
    if (content.trim() === "") {
      setError("SKILL.md content is required.");
      return;
    }
    if (duplicatePaths.length > 0) {
      setError(
        `Duplicate supporting file path${duplicatePaths.length === 1 ? "" : "s"}: ${duplicatePaths.join(", ")}. Rename or remove duplicate entries before saving.`,
      );
      return;
    }
    const files: SkillFileMap = {};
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
        await addGlobalSkill({
          name: trimmedName,
          content,
          ...(Object.keys(files).length > 0 ? { files } : {}),
        });
        await onSaved(`${trimmedName} created.`);
      } else if (skill) {
        await updateGlobalSkill(skill.name, {
          content,
          ...(Object.keys(files).length > 0 ? { files } : {}),
          ...(deleteFiles.length > 0 ? { deleteFiles } : {}),
        });
        await onSaved(`${skill.name} updated.`);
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
      title={mode === "create" ? "Create global skill" : `Edit ${skill?.name ?? "global skill"}`}
      description={
        mode === "create"
          ? "One folder per skill: SKILL.md plus optional supporting files."
          : "SKILL.md and its supporting files. Removed files are deleted from your relay store on save."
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
            disabled={busy || loading || loadFailed || filesLoading || duplicatePaths.length > 0}
          >
            {busy ? "Saving..." : mode === "create" ? "Create skill" : "Save changes"}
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
          <Spinner label="Loading skill" />
        ) : loadFailed ? null : (
          <>
            <Field
              label="Name"
              htmlFor="skill-name"
              hint={
                mode === "edit"
                  ? "The folder slug is fixed for an existing skill."
                  : "Slug: lowercase letters, digits, hyphens, or underscores ([a-z0-9-_])."
              }
            >
              <Input
                id="skill-name"
                value={name}
                readOnly={mode === "edit"}
                onChange={(event) => setName(event.target.value)}
                className="font-mono text-xs"
                spellCheck={false}
                maxLength={64}
                placeholder="my-skill"
                autoFocus={mode === "create"}
              />
            </Field>
            <Field
              label="SKILL.md"
              htmlFor="skill-content"
              hint="Markdown with YAML frontmatter (name, description, tags, version)."
            >
              <Textarea
                id="skill-content"
                rows={12}
                value={content}
                onChange={(event) => setContent(event.target.value)}
                spellCheck={false}
                placeholder={"---\nname: my-skill\ndescription: When to use this skill.\n---\n"}
              />
            </Field>

            <div className="space-y-3 rounded-lg border border-border bg-surface p-3.5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <p className={labelCls}>Supporting files</p>
                  <p className="text-xs text-muted">
                    Relative paths inside the skill folder, for example{" "}
                    <span className="font-mono text-text">reference/notes.md</span>.
                  </p>
                </div>
                <Button size="sm" variant="secondary" onClick={() => setRows([...rows, emptyDraft()])}>
                  <Plus size={13} aria-hidden="true" />
                  Add file
                </Button>
              </div>

              {duplicatePaths.length > 0 ? (
                <p role="alert" className="text-xs text-danger">
                  Duplicate supporting file path{duplicatePaths.length === 1 ? "" : "s"}:{" "}
                  <span className="font-mono">{duplicatePaths.join(", ")}</span>. Each file must have a
                  unique path.
                </p>
              ) : null}

              {rows.length === 0 ? (
                <p className="text-xs text-muted">No supporting files.</p>
              ) : (
                <ul className="space-y-2.5">
                  {rows.map((row, index) => {
                    const normalizedPath = normalizeSkillFilePath(row.path);
                    const isDuplicate = normalizedPath !== "" && duplicateSet.has(normalizedPath);
                    return (
                      <li
                        key={row.id}
                        className="space-y-2 rounded-md border border-border bg-surface-elevated p-2.5"
                      >
                        <div className="flex items-center gap-2">
                          <Input
                            aria-label={`File path ${index + 1}`}
                            aria-invalid={isDuplicate || undefined}
                            value={row.path}
                            readOnly={row.existing}
                            onChange={(event) => patchRow(index, { path: event.target.value })}
                            className={cx(
                              "min-w-0 flex-1 font-mono text-xs",
                              isDuplicate && "border-danger-border focus-visible:ring-danger",
                            )}
                            spellCheck={false}
                            placeholder="reference/notes.md"
                          />
                          <IconButton
                            label={`Remove ${row.path.trim() === "" ? "file" : row.path}`}
                            onClick={() => removeRow(index)}
                            className="shrink-0 hover:text-danger"
                          >
                            <Trash2 size={14} aria-hidden="true" />
                          </IconButton>
                        </div>
                        {isDuplicate ? (
                          <p role="alert" className="text-xs text-danger">
                            Duplicate file path <span className="font-mono">{normalizedPath}</span>. Choose a
                            unique path or remove the duplicate row.
                          </p>
                        ) : null}
                        {row.error ? (
                          <ErrorBox message={row.error} />
                        ) : row.loading ? (
                          <Spinner label="Loading file" />
                        ) : (
                          <Textarea
                            aria-label={`Content of ${row.path.trim() === "" ? `file ${index + 1}` : row.path}`}
                            rows={5}
                            value={row.content}
                            onChange={(event) => patchRow(index, { content: event.target.value })}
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
