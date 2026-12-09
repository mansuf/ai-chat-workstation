import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent, MouseEvent, ReactNode } from "react";
import {
  ExternalLink,
  Menu,
  Moon,
  Sun,
  Terminal,
  X,
} from "lucide-react";
import { isModifiedClick } from "./router.ts";
import type { Theme } from "./theme.ts";
import type { ConsoleSession, PublicBootstrapResponse } from "./types.ts";
import { Badge, Button, CodeBlock, CopyButton, FOCUS, IconButton, cx, modalStack } from "./ui.tsx";

const FALLBACK_MCP_URL = "https://relay.example.com/mcp";
const FALLBACK_WS_URL = "wss://relay.example.com/ws/agent";
const GITHUB_REPO_URL = "https://github.com/mansuf/ai-chat-workstation";
const BYTES_PER_MIB = 1024 * 1024;

type BoundaryId = "relay" | "agent" | "console" | "mysql";
type SurfaceTabId = "mcp" | "sandbox" | "bundles";

interface BoundarySpec {
  id: BoundaryId;
  label: string;
  tag: string;
  exposure: string;
  protocol: string;
  role: string;
  hardLimit: string;
}

const BOUNDARIES: readonly BoundarySpec[] = [
  {
    id: "relay",
    label: "MCP Relay",
    tag: ":8120",
    exposure: "Public HTTPS behind a reverse proxy (/internal blocked at proxy)",
    protocol: "OAuth 2.1 + PKCE S256, Streamable HTTP /mcp, WebSocket /ws/agent",
    role: "Authenticates chat clients, runs permission gates, stores per-user global skills and MCP bundles, and dispatches RPCs to paired agents.",
    hardLimit: "Never spawns, imports, or dials any MCP server on the relay host.",
  },
  {
    id: "agent",
    label: "PC Agent",
    tag: "foreground",
    exposure: "Outbound WSS only; opens zero inbound listening ports on your PC",
    protocol: "Authenticated WebSocket client + QuickJS WASM sandbox + local MCP runtime",
    role: "Executes approved TypeScript with 19 scoped tools, enforces path and shell rules, and runs local or materialized global MCP servers.",
    hardLimit: "Manual foreground process only. No OS service, scheduled task, Run key, or cron entry.",
  },
  {
    id: "console",
    label: "Control Console",
    tag: ":8121",
    exposure: "Separate server process and origin from the relay",
    protocol: "HttpOnly session cookies, per-session CSRF, SSE live events, HMAC-SHA256 internal API",
    role: "Manages workstations, live approval modals, background processes, global libraries, OAuth clients, audit history, and account policy.",
    hardLimit: "Every API query and SSE stream binds strictly to the signed-in owner_user_id.",
  },
  {
    id: "mysql",
    label: "MySQL 8",
    tag: "state store",
    exposure: "Internal database reachable only by the relay and admin server",
    protocol: "Pooled SQL with optional TLS and append-only schema migrations",
    role: "Stores accounts, workstations, OAuth credentials, pending approval rows, command history, and per-user settings.",
    hardLimit: "Approval decisions run an atomic pending-status update so desktop and web popups never double-commit.",
  },
];

const PIPELINE_STEPS = [
  {
    step: "01",
    title: "OAuth 2.1 bearer check",
    detail:
      "The relay verifies the PKCE-issued access token on /mcp and binds the session to your owner_user_id.",
  },
  {
    step: "02",
    title: "Permission gate",
    detail:
      "Depending on the workstation setting, the call opens a human review popup, queries your Jev reviewer endpoint, or continues directly.",
  },
  {
    step: "03",
    title: "Outbound WebSocket RPC",
    detail:
      "The relay sends the approved payload over /ws/agent to the foreground agent already connected from your machine.",
  },
  {
    step: "04",
    title: "Sandbox execution and audit",
    detail:
      "QuickJS runs the code under memory and timeout limits while path and shell guards check every call. MySQL stores the verdict, stdout, stderr, and exit status.",
  },
] as const;

const MCP_TOOL_GROUPS = [
  {
    label: "Execution and discovery (3)",
    tools: ["execute_code", "get_workspace_info", "list_workstations"],
  },
  {
    label: "Skills (5)",
    tools: ["list_skills", "read_skill", "add_skill", "update_skill", "remove_skill"],
  },
  {
    label: "Local and global MCPs (7)",
    tools: [
      "list_mcps",
      "read_mcp",
      "add_mcp",
      "update_mcp",
      "remove_mcp",
      "list_mcp_tools",
      "call_mcp_tool",
    ],
  },
] as const;

const SANDBOX_API_GROUPS = [
  {
    label: "Files (9)",
    tools: [
      "readFile",
      "writeFile",
      "editFile",
      "multiEdit",
      "deleteFile",
      "moveFile",
      "mkdir",
      "listDir",
      "stat",
    ],
  },
  {
    label: "Search (2)",
    tools: ["glob", "grep"],
  },
  {
    label: "Shell and background processes (8)",
    tools: [
      "bash",
      "procStart",
      "procList",
      "procStatus",
      "procOutput",
      "procInput",
      "procStop",
      "procKill",
    ],
  },
] as const;

const PERMISSION_MODES = [
  {
    mode: "Request Review",
    code: "request_review",
    tone: "neutral" as const,
    decisionPath:
      "Every execute_code run, skill write, or MCP call opens a native desktop dialog on your PC and a live modal in this console. Whichever popup you answer first commits atomically.",
    failureBehavior:
      "Unanswered requests expire after your approval timeout (default 120s) and never execute.",
    bestFit: "Sensitive repositories, production config folders, or initial pairing.",
  },
  {
    mode: "Auto (AI Review)",
    code: "auto",
    tone: "accent" as const,
    decisionPath:
      "The relay submits fenced code and the caller description to a Jev decision model endpoint (/v1/systemone by default, or any custom endpoint path set in Settings) under your personal policy.",
    failureBehavior:
      "High or critical risk, all 7 hard concern classes, timeouts, and network errors reject. Ambiguous intent or confidence below your floor (60% to 99%) escalates to a human popup.",
    bestFit:
      "Routine local edits and test runs where dependency installs, git pushes, and secret reads still escalate.",
  },
  {
    mode: "Full Access",
    code: "full_access",
    tone: "danger" as const,
    decisionPath:
      "Requests execute directly without a review popup or AI decision call. Enabling this mode requires typing a confirmation phrase in Workstation Config.",
    failureBehavior:
      "Directory scope and enabled blocked-command rules still reject out-of-bounds calls.",
    bestFit: "Disposable scratch folders where unattended local execution is intentional.",
  },
] as const;

const HARD_BOUNDARIES = [
  {
    title: "Manual foreground agent",
    detail:
      "The PC agent installs no Windows service, scheduled task, registry Run key, systemd unit, launchd plist, or cron entry. Pressing Ctrl+C or closing the terminal stops every background job and spawned MCP child process.",
  },
  {
    title: "Scoped path guard",
    detail:
      "Every file and search tool validates caller paths through resolveScopedPath or resolveAllowedPath. Upward traversal, symlinks leaving allowed directories, NUL bytes, and Windows device namespaces throw before touching disk.",
  },
  {
    title: "67 blocked-command presets",
    detail:
      "Enabled by default per workstation alongside a structural shell guard. The rule set blocks destructive wipes, autostart persistence commands, reverse shells, and encoded inline eval shims. Invalid custom regex patterns fail closed.",
  },
  {
    title: "Per-user tenant isolation",
    detail:
      "Every self-registered account has equal permissions and strict owner_user_id scoping across workstations, OAuth clients, live processes, SSE streams, audit history, global libraries, and AI reviewer credentials.",
  },
] as const;

const NAV_ANCHORS = [
  { href: "#architecture", label: "Architecture" },
  { href: "#security", label: "Permissions" },
  { href: "#setup", label: "Setup" },
] as const;

function formatMibCap(bytes: number): string {
  const mib = Math.max(1, Math.round(bytes / BYTES_PER_MIB));
  return `${mib} MiB`;
}

export function Landing({
  session,
  bootstrap,
  theme,
  onToggleTheme,
  onNavigate,
  onSignOut,
}: {
  session: ConsoleSession | null;
  bootstrap: PublicBootstrapResponse | null;
  theme: Theme;
  onToggleTheme: () => void;
  onNavigate: (path: string) => void;
  onSignOut: () => Promise<void>;
}): ReactNode {
  const [selectedBoundary, setSelectedBoundary] = useState<BoundaryId>("relay");
  const [surfaceTab, setSurfaceTab] = useState<SurfaceTabId>("mcp");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const menuTriggerRef = useRef<HTMLButtonElement>(null);

  const registrationEnabled = bootstrap ? bootstrap.registrationEnabled : true;
  const relayMcpUrl = bootstrap?.relayMcpUrl || FALLBACK_MCP_URL;
  const relayWsUrl = bootstrap?.relayWsUrl || FALLBACK_WS_URL;
  const skillsDefaultMaxFolders = bootstrap?.defaultLimits.globalSkills.maxFolders ?? 200;
  const skillsDefaultMaxBytes = bootstrap?.defaultLimits.globalSkills.maxBytes ?? 64 * BYTES_PER_MIB;
  const mcpsDefaultMaxFolders = bootstrap?.defaultLimits.globalMcps.maxFolders ?? 100;
  const mcpsDefaultMaxBytes = bootstrap?.defaultLimits.globalMcps.maxBytes ?? 64 * BYTES_PER_MIB;

  const activeBoundary = BOUNDARIES.find((item) => item.id === selectedBoundary) ?? BOUNDARIES[0];

  const handleInternalLink = (path: string) => (event: MouseEvent<HTMLAnchorElement>) => {
    if (isModifiedClick(event)) return;
    event.preventDefault();
    setDrawerOpen(false);
    onNavigate(path);
  };

  const handleBoundaryKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = BOUNDARIES.findIndex((item) => item.id === selectedBoundary);
    if (index === -1) return;
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      nextIndex = (index + 1) % BOUNDARIES.length;
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      nextIndex = (index - 1 + BOUNDARIES.length) % BOUNDARIES.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = BOUNDARIES.length - 1;
    }
    if (nextIndex === null) return;
    event.preventDefault();
    const target = BOUNDARIES[nextIndex];
    setSelectedBoundary(target.id);
    document.getElementById(`boundary-tab-${target.id}`)?.focus();
  };

  const surfaceOrder: readonly SurfaceTabId[] = ["mcp", "sandbox", "bundles"];
  const handleSurfaceKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const index = surfaceOrder.indexOf(surfaceTab);
    if (index === -1) return;
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % surfaceOrder.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + surfaceOrder.length) % surfaceOrder.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = surfaceOrder.length - 1;
    }
    if (nextIndex === null) return;
    event.preventDefault();
    const target = surfaceOrder[nextIndex];
    setSurfaceTab(target);
    document.getElementById(`surface-tab-${target}`)?.focus();
  };

  const agentStartSnippet = [
    `export RELAY_URL="${relayWsUrl}"`,
    `export WORKSTATION_ID="<workstation-uuid>"`,
    `export AGENT_TOKEN="$AGENT_TOKEN"`,
    `bunx @mansuf/ai-chat-workstation-agent`,
  ].join("\n");

  const primaryCtaHref = session ? "/app" : registrationEnabled ? "/register" : "/login";
  const primaryCtaLabel = session
    ? "Open control console"
    : registrationEnabled
      ? "Create workspace account"
      : "Sign in to console";

  return (
    <div className="flex min-h-full flex-col bg-bg text-text">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[70] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-accent-fg"
      >
        Skip to main content
      </a>

      <header className="sticky top-0 z-30 border-b border-border bg-surface">
        <div className="mx-auto flex h-14 w-full max-w-6xl items-center justify-between gap-2 px-4 sm:px-6 xl:px-8">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              ref={menuTriggerRef}
              type="button"
              aria-expanded={drawerOpen}
              aria-controls="landing-nav-drawer"
              onClick={() => setDrawerOpen(true)}
              className={cx(
                "inline-flex min-h-11 items-center gap-2 rounded-md border border-border-strong bg-surface-elevated px-3 text-xs font-medium text-text transition-colors duration-150 hover:bg-surface-subtle lg:hidden",
                FOCUS,
              )}
            >
              <Menu size={16} aria-hidden="true" />
              <span>Menu</span>
            </button>

            <a
              href="/"
              onClick={handleInternalLink("/")}
              className={cx("flex min-h-11 sm:min-h-9 min-w-0 items-center gap-2.5 rounded-md py-1", FOCUS)}
            >
              <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-subtle text-accent">
                <Terminal size={15} aria-hidden="true" />
              </span>
              <span className="truncate text-sm font-semibold leading-tight text-text">
                AI Chat Workstation
              </span>
            </a>

            <nav aria-label="Page sections" className="ml-6 hidden items-center gap-1 lg:flex">
              {NAV_ANCHORS.map((item) => (
                <a
                  key={item.href}
                  href={item.href}
                  className={cx(
                    "inline-flex min-h-9 items-center rounded-md px-3 text-sm text-text-secondary transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                    FOCUS,
                  )}
                >
                  {item.label}
                </a>
              ))}
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <IconButton
              label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              aria-pressed={theme === "dark"}
              onClick={onToggleTheme}
            >
              {theme === "dark" ? (
                <Sun size={16} aria-hidden="true" />
              ) : (
                <Moon size={16} aria-hidden="true" />
              )}
            </IconButton>

            {session ? (
              <>
                <span
                  className="hidden max-w-36 truncate text-xs font-medium text-muted md:inline-block"
                  title={session.email ? `${session.username} (${session.email})` : session.username}
                >
                  {session.username}
                </span>
                <a
                  href="/app"
                  onClick={handleInternalLink("/app")}
                  className={cx(
                    "hidden min-h-9 items-center justify-center rounded-md border border-transparent bg-accent px-3.5 py-2 text-sm font-medium text-accent-fg transition-colors duration-150 hover:bg-accent-hover sm:inline-flex",
                    FOCUS,
                  )}
                >
                  Open console
                </a>
              </>
            ) : (
              <>
                <a
                  href="/login"
                  onClick={handleInternalLink("/login")}
                  className={cx(
                    "hidden min-h-9 items-center justify-center rounded-md border border-border-strong bg-surface-elevated px-3.5 py-1.5 text-sm font-medium text-text transition-colors duration-150 hover:bg-surface-subtle sm:inline-flex",
                    FOCUS,
                  )}
                >
                  Sign in
                </a>
                {registrationEnabled ? (
                  <a
                    href="/register"
                    onClick={handleInternalLink("/register")}
                    className={cx(
                      "hidden min-h-9 items-center justify-center rounded-md border border-transparent bg-accent px-3.5 py-2 text-sm font-medium text-accent-fg transition-colors duration-150 hover:bg-accent-hover sm:inline-flex",
                      FOCUS,
                    )}
                  >
                    Create account
                  </a>
                ) : null}
              </>
            )}
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1} className="flex-1 outline-none">
        {/* Band 1: Asymmetric split hero + interactive process boundary inspector */}
        <section className="mx-auto w-full max-w-6xl px-4 py-10 sm:px-6 sm:py-14 lg:py-16 xl:px-8">
          <div className="grid items-start gap-8 lg:grid-cols-12 lg:gap-10">
            <div className="min-w-0 space-y-6 lg:col-span-7">
              <div className="space-y-4">
                <h1 className="text-[clamp(1.75rem,1.35rem+1.8vw,2.75rem)] font-semibold leading-[1.12] tracking-[-0.02em] text-text">
                  Connect web AI chats to your PC behind a review gate
                </h1>
                <p className="max-w-2xl text-sm leading-relaxed text-text-secondary sm:text-base">
                  Gemini Web, Claude Web, ChatGPT, and other OAuth 2.1 MCP clients send tool calls through
                  the public relay. A foreground agent you start manually on your machine runs each approved
                  call in a QuickJS WASM sandbox scoped to your chosen folders.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <a
                  href={primaryCtaHref}
                  onClick={handleInternalLink(primaryCtaHref)}
                  className={cx(
                    "inline-flex min-h-11 sm:min-h-10 items-center justify-center rounded-md border border-transparent bg-accent px-4 py-2 text-sm font-medium text-accent-fg transition-colors duration-150 hover:bg-accent-hover",
                    FOCUS,
                  )}
                >
                  {primaryCtaLabel}
                </a>
                <a
                  href="#setup"
                  className={cx(
                    "inline-flex min-h-11 sm:min-h-10 items-center justify-center rounded-md border border-border-strong bg-surface-elevated px-4 py-2 text-sm font-medium text-text transition-colors duration-150 hover:bg-surface-subtle",
                    FOCUS,
                  )}
                >
                  Read setup steps
                </a>
                {!session && registrationEnabled ? (
                  <a
                    href="/login"
                    onClick={handleInternalLink("/login")}
                    className={cx(
                      "inline-flex min-h-11 sm:min-h-10 items-center rounded-md px-2 text-sm font-medium text-accent hover:underline sm:hidden",
                      FOCUS,
                    )}
                  >
                    Sign in
                  </a>
                ) : null}
              </div>

              <div className="rounded-lg border border-border bg-surface p-3.5 sm:p-4">
                <p className="text-xs font-medium text-text-secondary">Relay endpoints on this instance</p>
                <div className="mt-2.5 divide-y divide-border">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5">
                    <div className="min-w-0">
                      <p className="text-[11px] font-medium text-muted">MCP Streamable HTTP URL</p>
                      <p className="break-all font-mono text-xs text-text">{relayMcpUrl}</p>
                    </div>
                    <CopyButton value={relayMcpUrl} label="Copy MCP URL" />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5">
                    <div className="min-w-0">
                      <p className="text-[11px] font-medium text-muted">PC Agent WebSocket URL</p>
                      <p className="break-all font-mono text-xs text-text">{relayWsUrl}</p>
                    </div>
                    <CopyButton value={relayWsUrl} label="Copy WSS URL" />
                  </div>
                </div>
              </div>
            </div>

            <aside
              aria-label="Process boundaries"
              className="min-w-0 rounded-lg border border-border bg-surface lg:col-span-5"
            >
              <div className="flex items-center justify-between gap-2 border-b border-border px-4 py-3">
                <h2 className="text-sm font-semibold text-text">Process boundaries</h2>
                <span className="font-mono text-xs tabular-nums text-muted">4 components</span>
              </div>

              <div
                role="tablist"
                aria-label="System components"
                onKeyDown={handleBoundaryKeyDown}
                className="grid grid-cols-2 gap-1 border-b border-border bg-surface-subtle p-1.5"
              >
                {BOUNDARIES.map((item) => {
                  const active = item.id === selectedBoundary;
                  return (
                    <button
                      key={item.id}
                      id={`boundary-tab-${item.id}`}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      aria-controls={`boundary-panel-${item.id}`}
                      tabIndex={active ? 0 : -1}
                      onClick={() => setSelectedBoundary(item.id)}
                      className={cx(
                        "flex min-h-11 sm:min-h-9 items-center justify-between gap-1.5 rounded px-2.5 py-1.5 text-left text-xs font-medium transition-colors duration-150",
                        active
                          ? "border border-border-strong bg-surface-elevated text-text"
                          : "border border-transparent text-text-secondary hover:bg-surface hover:text-text",
                        FOCUS,
                      )}
                    >
                      <span className="truncate">{item.label}</span>
                      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted">
                        {item.tag}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div
                id={`boundary-panel-${activeBoundary.id}`}
                role="tabpanel"
                aria-labelledby={`boundary-tab-${activeBoundary.id}`}
                className="space-y-3 p-4"
              >
                <dl className="space-y-3 text-xs">
                  <div>
                    <dt className="font-medium text-muted">Network exposure</dt>
                    <dd className="mt-0.5 leading-relaxed text-text">{activeBoundary.exposure}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted">Protocol</dt>
                    <dd className="mt-0.5 font-mono leading-relaxed text-text">{activeBoundary.protocol}</dd>
                  </div>
                  <div>
                    <dt className="font-medium text-muted">Responsibility</dt>
                    <dd className="mt-0.5 leading-relaxed text-text-secondary">{activeBoundary.role}</dd>
                  </div>
                  <div className="rounded-md border border-border bg-code px-3 py-2">
                    <dt className="font-medium text-text">Hard boundary</dt>
                    <dd className="mt-0.5 leading-relaxed text-text-secondary">
                      {activeBoundary.hardLimit}
                    </dd>
                  </div>
                </dl>
              </div>
            </aside>
          </div>
        </section>

        {/* Band 2: Request flow ledger + interactive tool surface explorer */}
        <section
          id="architecture"
          aria-labelledby="architecture-heading"
          className="border-t border-border py-10 sm:py-14 lg:py-16"
        >
          <div className="mx-auto w-full max-w-6xl space-y-8 px-4 sm:px-6 xl:px-8">
            <div className="max-w-2xl space-y-2">
              <h2
                id="architecture-heading"
                className="text-[clamp(1.25rem,1.05rem+0.7vw,1.625rem)] font-semibold leading-snug tracking-[-0.015em] text-text"
              >
                How a tool call reaches your machine
              </h2>
              <p className="text-sm leading-relaxed text-text-secondary">
                Four checkpoints sit between a chat prompt and your local disk.
              </p>
            </div>

            <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {PIPELINE_STEPS.map((item) => (
                <li key={item.step} className="rounded-lg border border-border bg-surface p-4">
                  <span className="font-mono text-xs font-semibold tabular-nums text-accent">
                    {item.step}
                  </span>
                  <h3 className="mt-2 text-sm font-semibold text-text">{item.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">{item.detail}</p>
                </li>
              ))}
            </ol>

            <div className="rounded-lg border border-border bg-surface">
              <div className="flex flex-col gap-3 border-b border-border px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-text">Exposed tools and runtime scope</h3>
                  <p className="text-xs text-muted">
                    Exact MCP tool names, QuickJS sandbox APIs, and per-user library limits.
                  </p>
                </div>

                <div
                  role="tablist"
                  aria-label="Tool surface categories"
                  onKeyDown={handleSurfaceKeyDown}
                  className="flex flex-wrap gap-1 rounded-md border border-border bg-surface-subtle p-1"
                >
                  {(
                    [
                      { id: "mcp", label: "15 MCP tools" },
                      { id: "sandbox", label: "19 Sandbox APIs" },
                      { id: "bundles", label: "Skills and MCP bundles" },
                    ] as const
                  ).map((tab) => {
                    const active = tab.id === surfaceTab;
                    return (
                      <button
                        key={tab.id}
                        id={`surface-tab-${tab.id}`}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        aria-controls={`surface-panel-${tab.id}`}
                        tabIndex={active ? 0 : -1}
                        onClick={() => setSurfaceTab(tab.id)}
                        className={cx(
                          "min-h-11 sm:min-h-8 rounded px-3 py-1.5 text-xs font-medium transition-colors duration-150",
                          active
                            ? "bg-surface-elevated text-text"
                            : "text-text-secondary hover:text-text",
                          FOCUS,
                        )}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div
                id={`surface-panel-${surfaceTab}`}
                role="tabpanel"
                aria-labelledby={`surface-tab-${surfaceTab}`}
                className="p-4 sm:p-5"
              >
                {surfaceTab === "mcp" ? (
                  <div className="space-y-4">
                    <p className="text-xs leading-relaxed text-text-secondary">
                      Connected AI clients see 15 Streamable HTTP tools on <code className="rounded bg-code px-1 py-0.5 font-mono text-text">/mcp</code>.
                      Read-only discovery calls inspect configured workstations and folders; code runs,
                      skill mutations, and MCP server calls pass the workstation permission gate first.
                    </p>
                    <div className="grid gap-4 md:grid-cols-3">
                      {MCP_TOOL_GROUPS.map((group) => (
                        <div key={group.label} className="space-y-2">
                          <p className="text-xs font-semibold text-text">{group.label}</p>
                          <div className="flex flex-wrap gap-1.5">
                            {group.tools.map((name) => (
                              <code
                                key={name}
                                className="rounded border border-border bg-code px-2 py-0.5 font-mono text-xs text-text"
                              >
                                {name}
                              </code>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {surfaceTab === "sandbox" ? (
                  <div className="space-y-4">
                    <p className="text-xs leading-relaxed text-text-secondary">
                      Submitted TypeScript runs inside an isolated QuickJS WASM VM with a 64 MiB default
                      memory cap and a 60s default deadline. Node, Bun, fetch, require, and raw fs globals do
                      not exist inside the VM; scripts call only the async <code className="rounded bg-code px-1 py-0.5 font-mono text-text">tools</code> bridge.
                    </p>
                    <div className="grid gap-4 md:grid-cols-3">
                      {SANDBOX_API_GROUPS.map((group) => (
                        <div key={group.label} className="space-y-2">
                          <p className="text-xs font-semibold text-text">{group.label}</p>
                          <div className="flex flex-wrap gap-1.5">
                            {group.tools.map((name) => (
                              <code
                                key={name}
                                className="rounded border border-border bg-code px-2 py-0.5 font-mono text-xs text-text"
                              >
                                {name}
                              </code>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {surfaceTab === "bundles" ? (
                  <div className="grid gap-4 md:grid-cols-2">
                    <div className="space-y-2 rounded-md border border-border bg-bg p-3.5">
                      <h4 className="text-xs font-semibold text-text">Local and global libraries</h4>
                      <p className="text-xs leading-relaxed text-text-secondary">
                        Local skills (<code className="rounded bg-code px-1 py-0.5 font-mono text-text">.skills</code>)
                        and local MCP servers (<code className="rounded bg-code px-1 py-0.5 font-mono text-text">.mcps</code>)
                        stay inside each workstation&apos;s allowed directories. Global libraries live per
                        account on the relay host and share across all of your paired machines.
                      </p>
                      <p className="text-xs leading-relaxed tabular-nums text-muted">
                        Host defaults allow up to {skillsDefaultMaxFolders} global skills (
                        {formatMibCap(skillsDefaultMaxBytes)}) and {mcpsDefaultMaxFolders} global MCP
                        bundles ({formatMibCap(mcpsDefaultMaxBytes)}). Each account can set lower or
                        custom ceilings in Settings up to the host cap, with 256 KiB and 50 files max per
                        entry.
                      </p>
                    </div>

                    <div className="space-y-2 rounded-md border border-border bg-bg p-3.5">
                      <h4 className="text-xs font-semibold text-text">PC-only MCP execution</h4>
                      <p className="text-xs leading-relaxed text-text-secondary">
                        The relay stores and SHA-256 hashes global MCP bundles and streams them over WSS
                        only when invoked. Your PC agent extracts the bundle into a 0700 temp directory,
                        verifies the content hash before launch, and runs stdio or HTTP MCP calls locally
                        with 1 MiB response caps.
                      </p>
                      <p className="text-xs leading-relaxed text-muted">
                        Manifest secrets in env and headers are redacted before AI or human review, and
                        all spawned stdio servers terminate when the agent disconnects.
                      </p>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>
          </div>
        </section>

        {/* Band 3: Permission modes comparison table + 4 hard boundaries */}
        <section
          id="security"
          aria-labelledby="security-heading"
          className="border-t border-border py-10 sm:py-14 lg:py-16"
        >
          <div className="mx-auto w-full max-w-6xl space-y-6 px-4 sm:px-6 xl:px-8">
            <div className="max-w-2xl space-y-2">
              <h2
                id="security-heading"
                className="text-[clamp(1.25rem,1.05rem+0.7vw,1.625rem)] font-semibold leading-snug tracking-[-0.015em] text-text"
              >
                Permission modes and workstation limits
              </h2>
              <p className="text-sm leading-relaxed text-text-secondary">
                Choose how each workstation gates execution, then enforce directory scope and blocked
                commands on the agent itself.
              </p>
            </div>

            {/* Desktop table */}
            <div className="hidden overflow-x-auto rounded-lg border border-border md:block">
              <table className="w-full border-collapse text-left text-xs" aria-label="Permission modes">
                <thead className="bg-surface-subtle text-text-secondary">
                  <tr>
                    <th scope="col" className="w-44 px-4 py-3 font-medium">Mode</th>
                    <th scope="col" className="px-4 py-3 font-medium">Decision path</th>
                    <th scope="col" className="px-4 py-3 font-medium">Failure behavior</th>
                    <th scope="col" className="w-56 px-4 py-3 font-medium">Best fit</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border bg-surface align-top">
                  {PERMISSION_MODES.map((row) => (
                    <tr key={row.code}>
                      <td className="px-4 py-3.5">
                        <Badge tone={row.tone}>{row.mode}</Badge>
                        <p className="mt-1.5 font-mono text-[11px] text-muted">{row.code}</p>
                      </td>
                      <td className="px-4 py-3.5 leading-relaxed text-text">{row.decisionPath}</td>
                      <td className="px-4 py-3.5 leading-relaxed text-text-secondary">
                        {row.failureBehavior}
                      </td>
                      <td className="px-4 py-3.5 leading-relaxed text-text-secondary">{row.bestFit}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked mode cards */}
            <div className="space-y-3 md:hidden">
              {PERMISSION_MODES.map((row) => (
                <article key={row.code} className="space-y-3 rounded-lg border border-border bg-surface p-4">
                  <div className="flex items-center justify-between gap-2">
                    <Badge tone={row.tone}>{row.mode}</Badge>
                    <span className="font-mono text-[11px] text-muted">{row.code}</span>
                  </div>
                  <dl className="space-y-2 text-xs">
                    <div>
                      <dt className="font-medium text-muted">Decision path</dt>
                      <dd className="mt-0.5 leading-relaxed text-text">{row.decisionPath}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted">Failure behavior</dt>
                      <dd className="mt-0.5 leading-relaxed text-text-secondary">{row.failureBehavior}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted">Best fit</dt>
                      <dd className="mt-0.5 leading-relaxed text-text-secondary">{row.bestFit}</dd>
                    </div>
                  </dl>
                </article>
              ))}
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              {HARD_BOUNDARIES.map((item) => (
                <div key={item.title} className="rounded-lg border border-border bg-surface p-4">
                  <h3 className="text-sm font-semibold text-text">{item.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">{item.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Band 4: Four-step setup workflow + self-hosting bar */}
        <section
          id="setup"
          aria-labelledby="setup-heading"
          className="border-t border-border py-10 sm:py-14 lg:py-16"
        >
          <div className="mx-auto w-full max-w-6xl space-y-6 px-4 sm:px-6 xl:px-8">
            <div className="max-w-2xl space-y-2">
              <h2
                id="setup-heading"
                className="text-[clamp(1.25rem,1.05rem+0.7vw,1.625rem)] font-semibold leading-snug tracking-[-0.015em] text-text"
              >
                Connect a workstation in four steps
              </h2>
              <p className="text-sm leading-relaxed text-text-secondary">
                Pair a Linux, macOS, or Windows machine using Bun or a standalone release binary.
              </p>
            </div>

            <ol className="space-y-4">
              <li className="rounded-lg border border-border bg-surface p-4 sm:p-5">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0 space-y-1.5">
                    <p className="font-mono text-xs font-semibold tabular-nums text-accent">Step 01</p>
                    <h3 className="text-sm font-semibold text-text">Create a workspace account</h3>
                    <p className="max-w-2xl text-xs leading-relaxed text-text-secondary">
                      {registrationEnabled
                        ? "Register with a username, email address, and a password of at least 12 characters. Each account receives an isolated workspace for its own machines, OAuth clients, libraries, and review policy."
                        : "Account registration is closed on this host. Sign in with an existing account to manage your workstations and OAuth clients."}
                    </p>
                  </div>
                  <div className="shrink-0">
                    <a
                      href={primaryCtaHref}
                      onClick={handleInternalLink(primaryCtaHref)}
                      className={cx(
                        "inline-flex min-h-11 sm:min-h-9 items-center justify-center rounded-md border border-border-strong bg-surface-elevated px-3.5 py-1.5 text-xs font-medium text-text transition-colors duration-150 hover:bg-surface-subtle",
                        FOCUS,
                      )}
                    >
                      {session
                        ? "Open console"
                        : registrationEnabled
                          ? "Create account"
                          : "Sign in"}
                    </a>
                  </div>
                </div>
              </li>

              <li className="space-y-3 rounded-lg border border-border bg-surface p-4 sm:p-5">
                <div className="space-y-1.5">
                  <p className="font-mono text-xs font-semibold tabular-nums text-accent">Step 02</p>
                  <h3 className="text-sm font-semibold text-text">
                    Enroll a workstation and start the PC agent
                  </h3>
                  <p className="max-w-3xl text-xs leading-relaxed text-text-secondary">
                    Add a workstation inside the console to get its{" "}
                    <code className="rounded bg-code px-1 py-0.5 font-mono text-text">WORKSTATION_ID</code>{" "}
                    and one-time{" "}
                    <code className="rounded bg-code px-1 py-0.5 font-mono text-text">AGENT_TOKEN</code>,
                    then start the foreground agent with Bun or download the Linux or Windows x64 release
                    archive. Omit{" "}
                    <code className="rounded bg-code px-1 py-0.5 font-mono text-text">AGENT_TOKEN</code> in
                    an interactive shell to enter it via a hidden prompt.
                  </p>
                </div>
                <CodeBlock text={agentStartSnippet} label="Copy command" caption="shell" />
              </li>

              <li className="rounded-lg border border-border bg-surface p-4 sm:p-5">
                <div className="space-y-1.5">
                  <p className="font-mono text-xs font-semibold tabular-nums text-accent">Step 03</p>
                  <h3 className="text-sm font-semibold text-text">Register an OAuth 2.1 client</h3>
                  <p className="max-w-3xl text-xs leading-relaxed text-text-secondary">
                    Open OAuth Clients in the console, pick a built-in redirect preset for Gemini Web,
                    Claude Web, ChatGPT, or Localhost MCP, and copy the generated{" "}
                    <code className="rounded bg-code px-1 py-0.5 font-mono text-text">client_id</code> and
                    one-time{" "}
                    <code className="rounded bg-code px-1 py-0.5 font-mono text-text">client_secret</code>.
                  </p>
                </div>
              </li>

              <li className="rounded-lg border border-border bg-surface p-4 sm:p-5">
                <div className="space-y-1.5">
                  <p className="font-mono text-xs font-semibold tabular-nums text-accent">Step 04</p>
                  <h3 className="text-sm font-semibold text-text">Point your chat client to /mcp</h3>
                  <p className="max-w-3xl text-xs leading-relaxed text-text-secondary">
                    Paste{" "}
                    <code className="break-all rounded bg-code px-1 py-0.5 font-mono text-text">
                      {relayMcpUrl}
                    </code>{" "}
                    into your AI chat client&apos;s custom MCP connector settings, complete the OAuth 2.1
                    with PKCE S256 login flow using your console account, and approve your first tool call.
                  </p>
                </div>
              </li>
            </ol>

            <div className="flex flex-col gap-3 rounded-lg border border-border bg-surface p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-1">
                <p className="text-sm font-semibold text-text">Self-host with Docker Compose</p>
                <p className="text-xs leading-relaxed text-text-secondary">
                  Run the relay, control console, and MySQL 8 on your own host under the MIT license.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex min-h-11 sm:min-h-9 items-center gap-1 rounded-md border border-border bg-code pl-3 pr-1">
                  <code className="font-mono text-xs text-text">docker compose up -d</code>
                  <CopyButton value="docker compose up -d" label="Copy" />
                </div>
                <a
                  href={GITHUB_REPO_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className={cx(
                    "inline-flex min-h-11 sm:min-h-9 items-center gap-1.5 rounded-md border border-border-strong bg-surface-elevated px-3.5 py-2 text-xs font-medium text-text transition-colors duration-150 hover:bg-surface-subtle",
                    FOCUS,
                  )}
                >
                  <span>View source on GitHub</span>
                  <ExternalLink size={13} aria-hidden="true" />
                </a>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-border bg-surface">
        <div className="mx-auto flex w-full max-w-6xl flex-col gap-4 px-4 py-6 sm:flex-row sm:items-center sm:justify-between sm:px-6 xl:px-8">
          <div className="space-y-0.5">
            <p className="text-xs font-semibold text-text">AI Chat Workstation</p>
            <p className="text-xs text-muted">MIT license. Built with Bun and MySQL 8.</p>
          </div>
          <nav
            aria-label="Footer navigation"
            className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs sm:gap-x-5 sm:gap-y-2"
          >
            {NAV_ANCHORS.map((item) => (
              <a
                key={item.href}
                href={item.href}
                className={cx(
                  "inline-flex min-h-11 items-center rounded px-1.5 text-text-secondary hover:text-text sm:min-h-0 sm:px-0 sm:py-1",
                  FOCUS,
                )}
              >
                {item.label}
              </a>
            ))}
            <a
              href={session ? "/app" : "/login"}
              onClick={handleInternalLink(session ? "/app" : "/login")}
              className={cx(
                "inline-flex min-h-11 items-center rounded px-1.5 font-medium text-accent hover:underline sm:min-h-0 sm:px-0 sm:py-1",
                FOCUS,
              )}
            >
              {session ? "Open console" : "Sign in"}
            </a>
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className={cx(
                "inline-flex min-h-11 items-center gap-1 rounded px-1.5 text-text-secondary hover:text-text sm:min-h-0 sm:px-0 sm:py-1",
                FOCUS,
              )}
            >
              <span>GitHub</span>
              <ExternalLink size={12} aria-hidden="true" />
            </a>
          </nav>
        </div>
      </footer>

      <LandingNavDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        returnFocusRef={menuTriggerRef}
        session={session}
        registrationEnabled={registrationEnabled}
        onNavigate={(path) => {
          setDrawerOpen(false);
          onNavigate(path);
        }}
        onSignOut={() => {
          setDrawerOpen(false);
          void onSignOut();
        }}
      />
    </div>
  );
}

function LandingNavDrawer({
  open,
  onClose,
  returnFocusRef,
  session,
  registrationEnabled,
  onNavigate,
  onSignOut,
}: {
  open: boolean;
  onClose: () => void;
  returnFocusRef: React.RefObject<HTMLButtonElement | null>;
  session: ConsoleSession | null;
  registrationEnabled: boolean;
  onNavigate: (path: string) => void;
  onSignOut: () => void;
}): ReactNode {
  const drawerRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const token = Symbol("landing-nav-drawer");
    modalStack.open(token);
    drawerRef.current?.focus();

    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (!modalStack.isTop(token)) return;
      if (event.key === "Escape") {
        event.stopPropagation();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !drawerRef.current) return;
      const focusable = drawerRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) return;
      if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      } else if (
        event.shiftKey &&
        (document.activeElement === first || document.activeElement === drawerRef.current)
      ) {
        event.preventDefault();
        last.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      const wasTop = modalStack.isTop(token);
      modalStack.close(token);
      if (wasTop) returnFocusRef.current?.focus();
    };
  }, [open, returnFocusRef]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[45] flex bg-scrim lg:hidden"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        id="landing-nav-drawer"
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-label="Site navigation"
        tabIndex={-1}
        className="flex h-full w-[min(17.5rem,85vw)] flex-col border-r border-border-strong bg-surface-elevated shadow-elevated outline-none"
      >
        <div className="flex h-14 items-center justify-between gap-2 border-b border-border px-4">
          <div className="flex min-w-0 items-center gap-2">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-subtle text-accent">
              <Terminal size={15} aria-hidden="true" />
            </span>
            <span className="truncate text-sm font-semibold text-text">AI Chat Workstation</span>
          </div>
          <IconButton label="Close site menu" onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </IconButton>
        </div>

        <nav aria-label="Mobile sections" className="min-h-0 flex-1 overflow-y-auto px-3 py-3">
          <ul className="space-y-1">
            {NAV_ANCHORS.map((item) => (
              <li key={item.href}>
                <a
                  href={item.href}
                  onClick={onClose}
                  className={cx(
                    "flex min-h-11 items-center rounded-md px-3 py-2 text-sm text-text-secondary transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                    FOCUS,
                  )}
                >
                  {item.label}
                </a>
              </li>
            ))}
            <li>
              <a
                href={GITHUB_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                onClick={onClose}
                className={cx(
                  "flex min-h-11 items-center justify-between rounded-md px-3 py-2 text-sm text-text-secondary transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
                  FOCUS,
                )}
              >
                <span>GitHub repository</span>
                <ExternalLink size={14} aria-hidden="true" />
              </a>
            </li>
          </ul>
        </nav>

        <div className="space-y-2 border-t border-border p-4">
          {session ? (
            <>
              <div className="min-w-0 pb-1">
                <p className="truncate text-xs font-semibold text-text">{session.username}</p>
                {session.email ? (
                  <p className="truncate text-[11px] text-muted">{session.email}</p>
                ) : null}
              </div>
              <Button variant="primary" className="w-full" onClick={() => onNavigate("/app")}>
                Open control console
              </Button>
              <Button variant="secondary" className="w-full" onClick={onSignOut}>
                Sign out
              </Button>
            </>
          ) : (
            <>
              {registrationEnabled ? (
                <Button variant="primary" className="w-full" onClick={() => onNavigate("/register")}>
                  Create account
                </Button>
              ) : null}
              <Button
                variant={registrationEnabled ? "secondary" : "primary"}
                className="w-full"
                onClick={() => onNavigate("/login")}
              >
                Sign in
              </Button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
