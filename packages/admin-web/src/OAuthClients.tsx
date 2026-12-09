import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  KeyRound,
  Link2,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Trash2,
  X,
} from "lucide-react";
import { api, errorMessage } from "./api.ts";
import {
  DEFAULT_OAUTH_GRANT_TYPES,
  GEMINI_WEB_REDIRECT_URI_PRESET,
  OAUTH_GRANT_TYPES,
  OAUTH_REDIRECT_URI_PRESETS,
  appendRedirectUriPreset,
  describeOAuthRevocationNotice,
  oauthClientPayload,
} from "./helpers.ts";
import type { OAuthRevocationNotice } from "./helpers.ts";
import type {
  DeleteOAuthClientResponse,
  OAuthClient,
  OAuthGrantType,
  RotateSecretResponse,
  UpdateOAuthClientResponse,
} from "./types.ts";
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorBox,
  FOCUS,
  Field,
  IconButton,
  Modal,
  Spinner,
  Textarea,
  cx,
  formatDateTime,
  inputCls,
  labelCls,
  pageTitleCls,
  useToast,
} from "./ui.tsx";

interface ClientForm {
  name: string;
  description: string;
  redirectUris: string;
  scopes: string;
  grantTypes: OAuthGrantType[];
  isActive: boolean;
}

const GRANT_TYPE_INFO: Record<OAuthGrantType, { label: string; hint: string }> = {
  authorization_code: {
    label: "authorization_code",
    hint: "Interactive browser login + PKCE S256 consent (required for web AI chat clients).",
  },
  refresh_token: {
    label: "refresh_token",
    hint: "Allows rotating refresh tokens to renew expired access tokens.",
  },
  client_credentials: {
    label: "client_credentials",
    hint: "Machine-to-machine tokens without a human login (read-only on /mcp).",
  },
};

const emptyForm: ClientForm = {
  name: "",
  description: "",
  redirectUris: "",
  scopes: "mcp",
  grantTypes: [...DEFAULT_OAUTH_GRANT_TYPES],
  isActive: true,
};

function toForm(client: OAuthClient): ClientForm {
  return {
    name: client.name,
    description: client.description ?? "",
    redirectUris: client.redirectUris.join("\n"),
    scopes: client.scopes.join(" "),
    grantTypes: OAUTH_GRANT_TYPES.filter((grant) => client.grantTypes.includes(grant)),
    isActive: client.isActive,
  };
}

export function OAuthClients() {
  const toast = useToast();
  const [clients, setClients] = useState<OAuthClient[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sessionWarning, setSessionWarning] = useState<string | null>(null);
  const [editing, setEditing] = useState<OAuthClient | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [secret, setSecret] = useState<{
    title: string;
    clientId: string;
    secret: string;
    warning?: string | null;
  } | null>(null);
  const [pendingDelete, setPendingDelete] = useState<OAuthClient | null>(null);
  const [pendingRotate, setPendingRotate] = useState<OAuthClient | null>(null);
  const [pendingDeactivate, setPendingDeactivate] = useState<OAuthClient | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [deactivating, setDeactivating] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await api.get<{ clients: OAuthClient[] }>("/oauth-clients");
      setClients(data.clients);
      setError(null);
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const reportRevocation = (notice: OAuthRevocationNotice) => {
    if (notice.banner) {
      setSessionWarning(notice.banner);
    }
    toast(notice.kind === "warning" ? "error" : "success", notice.toast);
  };

  const setActiveState = async (client: OAuthClient, nextActive: boolean) => {
    setBusyId(client.id);
    if (!nextActive) setDeactivating(true);
    try {
      const data = await api.patch<UpdateOAuthClientResponse>(
        `/oauth-clients/${encodeURIComponent(client.id)}`,
        { isActive: nextActive },
      );
      setClients((current) =>
        current ? current.map((item) => (item.id === data.client.id ? data.client : item)) : current,
      );
      if (!nextActive) {
        setPendingDeactivate(null);
        reportRevocation(
          describeOAuthRevocationNotice({
            action: "deactivate",
            clientName: data.client.name,
            sessionsClosed: data.sessionsClosed,
            closedSessions: data.closedSessions,
          }),
        );
      } else {
        toast("success", `${data.client.name} is now active.`);
      }
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setBusyId(null);
      if (!nextActive) setDeactivating(false);
    }
  };

  const toggleActive = (client: OAuthClient) => {
    if (client.isActive) {
      setPendingDeactivate(client);
      return;
    }
    void setActiveState(client, true);
  };

  const rotate = async () => {
    if (!pendingRotate) return;
    const client = pendingRotate;
    setRotating(true);
    setBusyId(client.id);
    try {
      const data = await api.post<RotateSecretResponse>(
        `/oauth-clients/${encodeURIComponent(client.id)}/rotate-secret`,
      );
      const notice = describeOAuthRevocationNotice({
        action: "rotate",
        clientName: client.name,
        revokedTokens: data.revokedTokens,
        usedAuthCodes: data.usedAuthCodes,
        sessionsClosed: data.sessionsClosed,
        closedSessions: data.closedSessions,
      });
      setSecret({
        title: `New secret for "${client.name}"`,
        clientId: client.clientId,
        secret: data.clientSecret,
        warning: notice.banner,
      });
      setPendingRotate(null);
      reportRevocation(notice);
      await load();
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setRotating(false);
      setBusyId(null);
    }
  };

  const remove = async () => {
    if (!pendingDelete) return;
    const target = pendingDelete;
    setDeleting(true);
    try {
      const data = await api.del<DeleteOAuthClientResponse | undefined>(
        `/oauth-clients/${encodeURIComponent(target.id)}`,
      );
      reportRevocation(
        describeOAuthRevocationNotice({
          action: "delete",
          clientName: target.name,
          sessionsClosed: data?.sessionsClosed,
          closedSessions: data?.closedSessions,
        }),
      );
      setPendingDelete(null);
      await load();
    } catch (caught) {
      toast("error", errorMessage(caught));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <section className="space-y-6" aria-labelledby="oauth-heading">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h1 id="oauth-heading" className={pageTitleCls}>
            OAuth clients
          </h1>
          <p className="text-xs text-muted">
            MCP connectors authorized against the relay (OAuth 2.1 + PKCE S256).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button size="sm" variant="primary" onClick={() => setCreateOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            New OAuth client
          </Button>
        </div>
      </div>

      {sessionWarning ? (
        <div
          role="alert"
          className="flex items-start justify-between gap-2 rounded-lg border border-warn-border bg-warn-bg px-3.5 py-2.5 text-xs text-warn"
        >
          <span className="flex items-start gap-2">
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>{sessionWarning}</span>
          </span>
          <IconButton
            label="Dismiss warning"
            onClick={() => setSessionWarning(null)}
            className="shrink-0 text-warn hover:text-text"
          >
            <X size={14} aria-hidden="true" />
          </IconButton>
        </div>
      ) : null}

      {error ? <ErrorBox message={error} onRetry={() => void load()} /> : null}

      {clients === null ? (
        error === null ? (
          <div className="py-10">
            <Spinner label="Loading OAuth clients" />
          </div>
        ) : null
      ) : clients.length === 0 ? (
        <EmptyState
          title="No OAuth clients registered yet."
          description="Create a client to connect Gemini Web, Claude, ChatGPT, or another MCP client, then copy its client_id and one-time secret."
          action={
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New OAuth client
            </Button>
          }
        />
      ) : (
        <>
          <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
            <table className="w-full min-w-[58rem] border-collapse text-sm" aria-label="OAuth clients">
              <thead className="bg-surface-subtle text-left text-xs font-medium text-text-secondary">
                <tr>
                  <th scope="col" className="px-3 py-2.5">Client</th>
                  <th scope="col" className="px-3 py-2.5">client_id</th>
                  <th scope="col" className="px-3 py-2.5">Redirect URIs</th>
                  <th scope="col" className="px-3 py-2.5">Grants</th>
                  <th scope="col" className="px-3 py-2.5">Scopes</th>
                  <th scope="col" className="px-3 py-2.5">Active</th>
                  <th scope="col" className="px-3 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {clients.map((client) => (
                  <tr key={client.id} className="bg-surface align-top">
                    <td className="max-w-56 px-3 py-2.5">
                      <p className="truncate font-medium text-text" title={client.name}>
                        {client.name}
                      </p>
                      <p className="truncate text-xs text-muted" title={client.description ?? ""}>
                        {client.description || "No description"}
                      </p>
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="flex items-center gap-1">
                        <span className="max-w-36 truncate font-mono text-xs text-text" title={client.clientId}>
                          {client.clientId}
                        </span>
                        <CopyButton value={client.clientId} label="Copy" />
                      </span>
                    </td>
                    <td className="max-w-56 px-3 py-2.5 text-xs">
                      {client.redirectUris.length === 0 ? (
                        <span className="text-muted">none</span>
                      ) : (
                        <ul className="space-y-0.5">
                          {client.redirectUris.slice(0, 2).map((uri) => (
                            <li key={uri} className="truncate font-mono text-text-secondary" title={uri}>
                              {uri}
                            </li>
                          ))}
                          {client.redirectUris.length > 2 ? (
                            <li className="tabular-nums text-muted">
                              +{client.redirectUris.length - 2} more
                            </li>
                          ) : null}
                        </ul>
                      )}
                    </td>
                    <td className="max-w-44 px-3 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {client.grantTypes.length === 0 ? (
                          <span className="text-xs text-muted">none</span>
                        ) : (
                          client.grantTypes.map((grant) => (
                            <Badge key={grant} tone={grant === "client_credentials" ? "warn" : "neutral"}>
                              {grant}
                            </Badge>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="max-w-36 px-3 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        {client.scopes.length === 0 ? (
                          <span className="text-xs text-muted">none</span>
                        ) : (
                          client.scopes.map((scope) => (
                            <Badge key={scope} tone="neutral">
                              {scope}
                            </Badge>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={client.isActive}
                        aria-label={`${client.name} active`}
                        disabled={busyId === client.id}
                        onClick={() => toggleActive(client)}
                        className={cx(
                          "inline-flex min-h-8 items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium transition-colors duration-150",
                          client.isActive
                            ? "border-ok-border bg-ok-bg text-ok"
                            : "border-border-strong bg-surface-subtle text-text-secondary",
                          FOCUS,
                        )}
                      >
                        {client.isActive ? "Active" : "Inactive"}
                      </button>
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex items-center justify-end gap-1">
                        <Button size="sm" variant="ghost" onClick={() => setEditing(client)}>
                          <Pencil size={13} aria-hidden="true" />
                          Edit
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={busyId === client.id}
                          onClick={() => setPendingRotate(client)}
                        >
                          <RotateCw size={13} aria-hidden="true" />
                          Rotate
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="hover:text-danger"
                          onClick={() => setPendingDelete(client)}
                        >
                          <Trash2 size={13} aria-hidden="true" />
                          Delete
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="space-y-3 md:hidden">
            {clients.map((client) => (
              <article key={client.id} className="space-y-3 rounded-lg border border-border bg-surface p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-text">{client.name}</p>
                    <p className="truncate text-xs text-muted">{client.description || "No description"}</p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={client.isActive}
                    aria-label={`${client.name} active`}
                    disabled={busyId === client.id}
                    onClick={() => toggleActive(client)}
                    className={cx(
                      "inline-flex min-h-10 items-center rounded border px-2.5 py-1 text-xs font-medium transition-colors duration-150",
                      client.isActive
                        ? "border-ok-border bg-ok-bg text-ok"
                        : "border-border-strong bg-surface-subtle text-text-secondary",
                      FOCUS,
                    )}
                  >
                    {client.isActive ? "Active" : "Inactive"}
                  </button>
                </div>
                <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-code px-2.5 py-1.5">
                  <span className="min-w-0 truncate font-mono text-xs text-text">{client.clientId}</span>
                  <CopyButton value={client.clientId} label="Copy" />
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {client.grantTypes.map((grant) => (
                    <Badge key={grant} tone={grant === "client_credentials" ? "warn" : "neutral"}>
                      {grant}
                    </Badge>
                  ))}
                  {client.scopes.map((scope) => (
                    <Badge key={scope} tone="neutral">
                      {scope}
                    </Badge>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
                  <Button size="sm" variant="secondary" onClick={() => setEditing(client)}>
                    <Pencil size={13} aria-hidden="true" />
                    Edit
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busyId === client.id}
                    onClick={() => setPendingRotate(client)}
                  >
                    <RotateCw size={13} aria-hidden="true" />
                    Rotate secret
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto text-muted hover:text-danger"
                    onClick={() => setPendingDelete(client)}
                  >
                    <Trash2 size={13} aria-hidden="true" />
                    Delete
                  </Button>
                </div>
              </article>
            ))}
          </div>
        </>
      )}

      <ClientFormModal
        open={createOpen || editing !== null}
        mode={editing ? "edit" : "create"}
        client={editing}
        onClose={() => {
          setCreateOpen(false);
          setEditing(null);
        }}
        onSaved={async ({ client, clientSecret, deactivated, sessionsClosed, closedSessions }) => {
          setCreateOpen(false);
          setEditing(null);
          await load();
          if (clientSecret) {
            setSecret({
              title: `Client secret for "${client.name}"`,
              clientId: client.clientId,
              secret: clientSecret,
            });
          } else if (deactivated) {
            reportRevocation(
              describeOAuthRevocationNotice({
                action: "deactivate",
                clientName: client.name,
                sessionsClosed,
                closedSessions,
              }),
            );
          } else {
            toast("success", `${client.name} updated.`);
          }
        }}
      />

      <Modal
        open={secret !== null}
        onClose={() => setSecret(null)}
        title={secret?.title ?? "Client secret"}
        description="Shown once. Store it in your AI chat or MCP client's connector configuration now."
        width="md"
        footer={
          <Button variant="primary" onClick={() => setSecret(null)}>
            Done
          </Button>
        }
      >
        <div className="space-y-3">
          {secret?.warning ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-md border border-danger-border bg-danger-bg px-3 py-2 text-xs text-danger"
            >
              <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{secret.warning}</span>
            </div>
          ) : null}
          <div className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn">
            <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>Secrets are stored as Argon2id hashes; this value cannot be recovered. Rotate to issue a new one.</span>
          </div>
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-xs font-medium text-text-secondary">client_id</span>
              <CopyButton value={secret?.clientId ?? ""} label="Copy" />
            </div>
            <p className="select-all break-all rounded-md border border-border bg-code px-3 py-2 font-mono text-xs text-text">
              {secret?.clientId}
            </p>
          </div>
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-xs font-medium text-text-secondary">client_secret</span>
              <CopyButton value={secret?.secret ?? ""} label="Copy" />
            </div>
            <p className="select-all break-all rounded-md border border-border bg-code px-3 py-2 font-mono text-xs text-text">
              {secret?.secret}
            </p>
          </div>
        </div>
      </Modal>

      <ConfirmDialog
        open={pendingDeactivate !== null}
        title="Deactivate OAuth client"
        body={
          <span>
            Deactivate <strong className="text-text">{pendingDeactivate?.name}</strong>? This takes effect
            immediately: <strong className="text-text">all active access and refresh tokens</strong> are
            revoked, <strong className="text-text">unused authorization codes</strong> are invalidated, and{" "}
            <strong className="text-text">live MCP sessions</strong> using this client are terminated.
          </span>
        }
        confirmLabel="Deactivate client"
        busy={deactivating}
        onClose={() => setPendingDeactivate(null)}
        onConfirm={() => {
          if (pendingDeactivate) void setActiveState(pendingDeactivate, false);
        }}
      />

      <ConfirmDialog
        open={pendingRotate !== null}
        title="Rotate client secret"
        body={
          <span>
            Rotate the secret for <strong className="text-text">{pendingRotate?.name}</strong>? This takes
            effect immediately: <strong className="text-text">every active access and refresh token</strong>{" "}
            issued to this client is revoked, and any live AI chat session using it is disconnected. MCP
            clients must re-register with the new secret; your AI chat client loses access until you paste it into
            its connector settings. You will see the new secret once.
          </span>
        }
        confirmLabel="Rotate secret"
        busy={rotating}
        onClose={() => setPendingRotate(null)}
        onConfirm={() => void rotate()}
      />

      <ConfirmDialog
        open={pendingDelete !== null}
        title="Delete OAuth client"
        body={
          <span>
            Delete <strong className="text-text">{pendingDelete?.name}</strong>? All access and refresh tokens
            issued to this client are revoked immediately, and connected AI chat clients will need to authorize again.
          </span>
        }
        confirmLabel="Delete client"
        busy={deleting}
        onClose={() => setPendingDelete(null)}
        onConfirm={() => void remove()}
      />
    </section>
  );
}

function ClientFormModal({
  open,
  mode,
  client,
  onClose,
  onSaved,
}: {
  open: boolean;
  mode: "create" | "edit";
  client: OAuthClient | null;
  onClose: () => void;
  onSaved: (result: {
    client: OAuthClient;
    clientSecret?: string;
    deactivated?: boolean;
    sessionsClosed?: boolean;
    closedSessions?: number | null;
  }) => Promise<void>;
}) {
  const toast = useToast();
  const [form, setForm] = useState<ClientForm>(emptyForm);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmDeactivateOpen, setConfirmDeactivateOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    setForm(client ? toForm(client) : emptyForm);
    setError(null);
    setBusy(false);
    setConfirmDeactivateOpen(false);
  }, [open, client]);

  const deactivatingActiveClient = mode === "edit" && Boolean(client?.isActive) && !form.isActive;
  const hasClientCredentials = form.grantTypes.includes("client_credentials");

  const toggleGrantType = (grant: OAuthGrantType) => {
    setForm((current) => {
      const has = current.grantTypes.includes(grant);
      const next = has
        ? current.grantTypes.filter((item) => item !== grant)
        : OAUTH_GRANT_TYPES.filter((item) => item === grant || current.grantTypes.includes(item));
      return { ...current, grantTypes: next };
    });
  };

  const applyRedirectPreset = (uri: string) => {
    setForm((current) => ({
      ...current,
      redirectUris: appendRedirectUriPreset(current.redirectUris, uri),
    }));
  };

  const persist = async () => {
    setBusy(true);
    setError(null);
    try {
      if (mode === "create") {
        const data = await api.post<{ client: OAuthClient; clientSecret: string }>(
          "/oauth-clients",
          oauthClientPayload(form),
        );
        await onSaved({ client: data.client, clientSecret: data.clientSecret });
      } else if (client) {
        const data = await api.patch<UpdateOAuthClientResponse>(
          `/oauth-clients/${encodeURIComponent(client.id)}`,
          oauthClientPayload(form),
        );
        setConfirmDeactivateOpen(false);
        await onSaved({
          client: data.client,
          deactivated: deactivatingActiveClient,
          sessionsClosed: data.sessionsClosed,
          closedSessions: data.closedSessions,
        });
      }
    } catch (caught) {
      setConfirmDeactivateOpen(false);
      setError(errorMessage(caught));
      toast("error", errorMessage(caught));
    } finally {
      setBusy(false);
    }
  };

  const submit = async () => {
    if (!form.name.trim()) {
      setError("Name is required.");
      return;
    }
    if (form.grantTypes.length === 0) {
      setError("Select at least one grant type.");
      return;
    }
    if (deactivatingActiveClient) {
      setConfirmDeactivateOpen(true);
      return;
    }
    await persist();
  };

  return (
    <>
      <Modal
        open={open}
        onClose={onClose}
        title={mode === "create" ? "Create OAuth client" : "Edit OAuth client"}
        description={
          mode === "create"
            ? "The client secret is generated on save and shown once."
            : `Editing ${client?.clientId ?? ""}. Redirect URIs must match exactly.`
        }
        width="md"
        footer={
          <>
            <Button variant="ghost" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button variant="primary" onClick={() => void submit()} disabled={busy}>
              {busy ? "Saving..." : mode === "create" ? "Create client" : "Save changes"}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {error ? <ErrorBox message={error} /> : null}
          <Field label="Name" htmlFor="client-name">
            <input
              id="client-name"
              value={form.name}
              onChange={(event) => setForm({ ...form, name: event.target.value })}
              className={inputCls}
              maxLength={80}
              autoFocus
              aria-invalid={error !== null && !form.name.trim() ? true : undefined}
              placeholder="ai-chat-connector"
            />
          </Field>
          <Field label="Description" htmlFor="client-description">
            <input
              id="client-description"
              value={form.description}
              onChange={(event) => setForm({ ...form, description: event.target.value })}
              className={inputCls}
              maxLength={200}
            />
          </Field>
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="client-redirects" className={labelCls}>
                Redirect URIs
              </label>
              <div className="flex flex-wrap items-center gap-1.5">
                {OAUTH_REDIRECT_URI_PRESETS.map((preset) => (
                  <Button
                    key={preset.id}
                    size="sm"
                    variant="secondary"
                    onClick={() => applyRedirectPreset(preset.uri)}
                    title={`Insert ${preset.uri}`}
                  >
                    <Link2 size={13} aria-hidden="true" />
                    {preset.label}
                  </Button>
                ))}
              </div>
            </div>
            <Textarea
              id="client-redirects"
              rows={3}
              value={form.redirectUris}
              onChange={(event) => setForm({ ...form, redirectUris: event.target.value })}
              placeholder={`${GEMINI_WEB_REDIRECT_URI_PRESET}<connector-id>`}
            />
            <p className="text-xs leading-relaxed text-muted">
              One per line, exact match (no wildcards). Pick a preset above for Gemini Web, Claude Web,
              ChatGPT, or a localhost MCP client, and adjust the path/port to match your client.
            </p>
          </div>
          <Field label="Scopes" htmlFor="client-scopes" hint="Space or comma separated.">
            <input
              id="client-scopes"
              value={form.scopes}
              onChange={(event) => setForm({ ...form, scopes: event.target.value })}
              className={inputCls}
              placeholder="mcp"
            />
          </Field>
          <fieldset className="space-y-2.5 rounded-lg border border-border bg-surface p-3.5">
            <legend className="flex items-center gap-1.5 px-1 text-xs font-medium text-text-secondary">
              <KeyRound size={12} aria-hidden="true" />
              Grant types
            </legend>
            <div className="space-y-2">
              {OAUTH_GRANT_TYPES.map((grant) => {
                const info = GRANT_TYPE_INFO[grant];
                const checked = form.grantTypes.includes(grant);
                return (
                  <label key={grant} className="flex items-start gap-2.5 text-xs text-text-secondary">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleGrantType(grant)}
                      className="mt-0.5 size-4 rounded border-border-strong accent-accent"
                    />
                    <span className="min-w-0">
                      <span className="block font-mono font-medium text-text">{info.label}</span>
                      <span className="block text-xs text-muted">{info.hint}</span>
                    </span>
                  </label>
                );
              })}
            </div>
            {hasClientCredentials ? (
              <div
                role="status"
                className="flex items-start gap-2 rounded-md border border-warn-border bg-warn-bg px-3 py-2 text-xs text-warn"
              >
                <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
                <span>
                  <strong className="font-semibold">client_credentials enabled:</strong> machine-to-machine
                  tokens bypass interactive human consent and cannot run <span className="font-mono">execute_code</span>,
                  mutate skills, or run MCP tools. Leave off unless trusted automation specifically needs
                  read-only MCP access.
                </span>
              </div>
            ) : null}
          </fieldset>
          <div className="space-y-1.5">
            <label className="flex min-h-10 items-center gap-2.5 text-xs text-text-secondary">
              <input
                type="checkbox"
                checked={form.isActive}
                onChange={(event) => setForm({ ...form, isActive: event.target.checked })}
                className="size-4 rounded border-border-strong accent-accent"
              />
              <span>Active (inactive clients cannot authorize or refresh tokens)</span>
            </label>
            {deactivatingActiveClient ? (
              <p className="flex items-start gap-1.5 rounded-md border border-warn-border bg-warn-bg px-2.5 py-2 text-xs text-warn">
                <AlertTriangle size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
                <span>
                  Saving with Active unchecked immediately revokes active tokens, unused auth codes, and live
                  MCP sessions.
                </span>
              </p>
            ) : null}
          </div>
          {mode === "edit" && client ? (
            <p className="text-xs tabular-nums text-muted">
              Created {formatDateTime(client.createdAt)}, updated {formatDateTime(client.updatedAt)}
            </p>
          ) : null}
        </div>
      </Modal>

      <ConfirmDialog
        open={confirmDeactivateOpen}
        title="Deactivate OAuth client"
        body={
          <span>
            Save changes and deactivate <strong className="text-text">{client?.name}</strong>? This
            immediately revokes <strong className="text-text">all active access and refresh tokens</strong>,
            invalidates <strong className="text-text">unused authorization codes</strong>, and terminates{" "}
            <strong className="text-text">live MCP sessions</strong> using this client.
          </span>
        }
        confirmLabel="Save and deactivate"
        busy={busy}
        onClose={() => setConfirmDeactivateOpen(false)}
        onConfirm={() => void persist()}
      />
    </>
  );
}
